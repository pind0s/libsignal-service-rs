mod proxy;

use std::{error::Error as _, time::Duration};

use base64::prelude::*;
use hyper_util::client::proxy::matcher::Matcher;
use prost::Message;
use tonic::{
    codegen::GrpcMethod,
    metadata::{Ascii, MetadataValue},
    service::{interceptor::InterceptedService, Interceptor},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
    Code, Request, Status,
};

use crate::{
    configuration::{self, ServiceConfiguration},
    push_service::{response::retry_after_seconds, HttpAuth, ServiceError},
};
use proxy::{ProxyConnector, CONNECT_TIMEOUT};

pub use libsignal_net_grpc::proto;

pub type ChatChannel = InterceptedService<Channel, ChatInterceptor>;

/// Adds Basic auth on the authenticated channel and logs every call.
#[derive(Clone)]
pub struct ChatInterceptor {
    authorization: Option<MetadataValue<Ascii>>,
}

impl Interceptor for ChatInterceptor {
    fn call(
        &mut self,
        mut request: Request<()>,
    ) -> Result<Request<()>, Status> {
        if let Some(method) = request.extensions().get::<GrpcMethod>() {
            tracing::debug!(
                service = method.service(),
                method = method.method(),
                authenticated = self.authorization.is_some(),
                "gRPC call"
            );
        }
        if let Some(authorization) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", authorization.clone());
        }
        Ok(request)
    }
}

impl ChatInterceptor {
    fn unauthenticated() -> Self {
        Self {
            authorization: None,
        }
    }

    fn authenticated(auth: &HttpAuth) -> Result<Self, ServiceError> {
        let token = BASE64_STANDARD
            .encode(format!("{}:{}", auth.username, auth.password));
        let value = format!("Basic {token}").parse().map_err(|_| {
            ServiceError::InvalidFrame {
                reason: "credentials are not valid header characters",
            }
        })?;
        Ok(Self {
            authorization: Some(value),
        })
    }
}

/// Lazily-connected HTTP/2 channels to the chat server's gRPC endpoint.
///
/// Authenticated and unauthenticated calls use separate connections, as libsignal does.
#[derive(Clone)]
pub struct GrpcChannels {
    authenticated: Option<ChatChannel>,
    unauthenticated: ChatChannel,
}

impl GrpcChannels {
    pub fn new(
        cfg: &ServiceConfiguration,
        credentials: Option<&HttpAuth>,
        user_agent: &str,
    ) -> Result<Self, ServiceError> {
        Self::through(&Matcher::from_system(), cfg, credentials, user_agent)
    }

    fn through(
        proxies: &Matcher,
        cfg: &ServiceConfiguration,
        credentials: Option<&HttpAuth>,
        user_agent: &str,
    ) -> Result<Self, ServiceError> {
        let endpoint = endpoint(cfg, user_agent)?;
        let connector = ProxyConnector::new(proxies.intercept(endpoint.uri()));
        let unauthenticated = InterceptedService::new(
            endpoint.connect_with_connector_lazy(connector.clone()),
            ChatInterceptor::unauthenticated(),
        );
        let authenticated = credentials
            .map(|auth| {
                Ok::<_, ServiceError>(InterceptedService::new(
                    endpoint.connect_with_connector_lazy(connector),
                    ChatInterceptor::authenticated(auth)?,
                ))
            })
            .transpose()?;

        Ok(Self {
            authenticated,
            unauthenticated,
        })
    }

    pub fn authenticated(&self) -> Result<ChatChannel, ServiceError> {
        self.authenticated.clone().ok_or(ServiceError::Unauthorized)
    }

    pub fn unauthenticated(&self) -> ChatChannel {
        self.unauthenticated.clone()
    }
}

fn endpoint(
    cfg: &ServiceConfiguration,
    user_agent: &str,
) -> Result<Endpoint, ServiceError> {
    let url = configuration::Endpoint::Grpc.into_url(cfg)?;
    let host = url.host_str().ok_or(ServiceError::InvalidFrame {
        reason: "gRPC URL has no host",
    })?;
    let tls = ClientTlsConfig::new()
        .ca_certificates(
            cfg.certificate_authorities
                .iter()
                .map(Certificate::from_pem),
        )
        .domain_name(host)
        .timeout(CONNECT_TIMEOUT);
    Ok(Endpoint::from_shared(url.to_string())?
        .tls_config(tls)?
        .user_agent(user_agent)?
        // Up to the start of the answer, so a streamed one may take longer.
        .timeout(Duration::from_secs(30))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_while_idle(true))
}

const RETRY_INFO_TYPE_URL: &str = "type.googleapis.com/google.rpc.RetryInfo";

impl From<Status> for ServiceError {
    fn from(status: Status) -> Self {
        // The message is the server's, but the source is from this side.
        tracing::debug!(code = ?status.code(), source = ?status.source(), "gRPC call failed");
        match status.code() {
            Code::Unauthenticated | Code::PermissionDenied => {
                ServiceError::Unauthorized
            },
            Code::InvalidArgument => ServiceError::ServerRejected,
            Code::NotFound => ServiceError::NotFoundError,
            Code::ResourceExhausted => ServiceError::RateLimitExceeded {
                retry_after: retry_after(&status),
            },
            _ => ServiceError::Grpc(Box::new(status)),
        }
    }
}

fn retry_after(status: &Status) -> Option<chrono::Duration> {
    let details = proto::google::rpc::Status::decode(status.details()).ok()?;
    let info = details
        .details
        .iter()
        .find(|any| any.type_url == RETRY_INFO_TYPE_URL)?;
    let delay = proto::google::rpc::RetryInfo::decode(info.value.as_slice())
        .ok()?
        .retry_delay?;
    // Rounded up, as a bit too early is too early.
    retry_after_seconds(delay.seconds.saturating_add((delay.nanos > 0).into()))
}

#[cfg(test)]
mod tests {
    use proto::chat::account::{
        accounts_anonymous_client::AccountsAnonymousClient,
        LookupUsernameHashRequest,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };
    use tonic::Response;

    use super::*;
    use crate::configuration::SignalServers;

    const HOST: &str = "grpc.chat.staging.signal.org";

    async fn listen() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        (listener, address)
    }

    fn call<T: Send + 'static>(
        proxies: Matcher,
        cfg: &ServiceConfiguration,
        answer: impl FnOnce(Result<(), Status>) -> T + Send + 'static,
    ) -> JoinHandle<T> {
        let channels =
            GrpcChannels::through(&proxies, cfg, None, "test").unwrap();
        tokio::spawn(async move {
            let result =
                AccountsAnonymousClient::new(channels.unauthenticated())
                    .lookup_username_hash(LookupUsernameHashRequest::default())
                    .await;
            answer(result.map(|_: Response<_>| ()))
        })
    }

    /// Calls Signal through the proxy at `address`, which is the test itself.
    async fn call_through(listener: &TcpListener, proxy: String) -> TcpStream {
        let proxies = Matcher::builder().all(proxy).build();
        let cfg = ServiceConfiguration::from(SignalServers::Staging);
        call(proxies, &cfg, drop);
        listener.accept().await.unwrap().0
    }

    async fn read<const LENGTH: usize>(socket: &mut TcpStream) -> [u8; LENGTH] {
        let mut bytes = [0; LENGTH];
        socket.read_exact(&mut bytes).await.unwrap();
        bytes
    }

    /// The proxy only sees the start of a TLS connection with Signal.
    async fn assert_tls_with_signal(socket: &mut TcpStream) {
        let [kind, _, _, high, low] = read(socket).await;
        assert_eq!(kind, 22, "a handshake");
        let mut hello = vec![0; u16::from_be_bytes([high, low]).into()];
        socket.read_exact(&mut hello).await.unwrap();
        assert!(hello
            .windows(HOST.len())
            .any(|part| part == HOST.as_bytes()));
    }

    #[tokio::test]
    async fn calls_go_through_an_http_proxy() {
        let (listener, address) = listen().await;
        let proxy = format!("http://user:password@{address}");
        let mut socket = call_through(&listener, proxy).await;

        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with(&format!("CONNECT {HOST}:443 HTTP/1.1")));
        let login = BASE64_STANDARD.encode("user:password");
        assert!(request.contains(&format!("Basic {login}\r\n")));
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert_tls_with_signal(&mut socket).await;
    }

    #[tokio::test]
    async fn calls_go_through_a_socks_proxy() {
        for scheme in ["socks5", "socks5h"] {
            let (listener, address) = listen().await;
            let proxy = format!("{scheme}://user:password@{address}");
            let mut socket = call_through(&listener, proxy).await;

            assert_eq!(read(&mut socket).await, [5, 1, 2]);
            socket.write_all(&[5, 2]).await.unwrap();
            let login = read(&mut socket).await;
            assert_eq!(&login, b"\x01\x04user\x08password");
            socket.write_all(&[1, 0]).await.unwrap();

            assert_eq!(read(&mut socket).await, [5, 1, 0, 3, 28]);
            assert_eq!(&read::<28>(&mut socket).await, HOST.as_bytes());
            assert_eq!(read::<2>(&mut socket).await, 443_u16.to_be_bytes());
            let connected = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            socket.write_all(&connected).await.unwrap();
            assert_tls_with_signal(&mut socket).await;
        }
    }

    #[tokio::test]
    async fn an_old_socks_proxy_gets_an_address_as_it_takes_no_names() {
        let (listener, address) = listen().await;
        let proxies = Matcher::builder().all(format!("socks4://{address}"));
        let mut cfg = ServiceConfiguration::from(SignalServers::Staging);
        cfg.grpc_url = "http://localhost:81".parse().unwrap();
        call(proxies.build(), &cfg, drop);
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(read(&mut socket).await, [4, 1, 0, 81, 127, 0, 0, 1]);
    }

    #[tokio::test]
    async fn calls_to_a_skipped_host_go_straight_to_it() {
        let (listener, address) = listen().await;
        let (_proxy, proxy_address) = listen().await;
        let proxies = Matcher::builder().all(proxy_address).no("127.0.0.1");
        let mut cfg = ServiceConfiguration::from(SignalServers::Staging);
        cfg.grpc_url = format!("http://{address}").parse().unwrap();
        call(proxies.build(), &cfg, drop);
        let (mut socket, _) = listener.accept().await.unwrap();
        assert_eq!(&read(&mut socket).await, b"PRI * HTTP/2.0\r\n");
    }

    #[test]
    fn a_senseless_retry_delay_is_ignored_or_cut_to_a_day() {
        let retry_after = |seconds, nanos| {
            let retry_delay = Some(prost_types::Duration { seconds, nanos });
            let info = proto::google::rpc::RetryInfo { retry_delay };
            let details = proto::google::rpc::Status {
                details: vec![prost_types::Any {
                    type_url: RETRY_INFO_TYPE_URL.to_owned(),
                    value: info.encode_to_vec(),
                }],
                ..Default::default()
            };
            let details = details.encode_to_vec().into();
            retry_after(&Status::with_details(
                Code::ResourceExhausted,
                "",
                details,
            ))
        };
        let seconds = chrono::Duration::seconds;
        assert_eq!(retry_after(30, 0), Some(seconds(30)));
        assert_eq!(retry_after(30, 1), Some(seconds(31)));
        let longest = Some(chrono::Duration::days(1));
        assert_eq!(retry_after(i64::MAX, i32::MAX), longest);
        assert_eq!(retry_after(i64::MIN, i32::MIN), None);
    }

    /// Calls a server that takes the connection but never answers.
    async fn call_silent_server(scheme: &str) -> Status {
        let (listener, address) = listen().await;
        let mut cfg = ServiceConfiguration::from(SignalServers::Staging);
        cfg.grpc_url = format!("{scheme}://{address}").parse().unwrap();
        let call = call(Matcher::builder().build(), &cfg, |result| result);
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_u8().await.unwrap();

        // From here on only time passes, up to the next limit.
        tokio::time::pause();
        tokio::time::timeout(Duration::from_secs(40), call)
            .await
            .expect("the call is given up")
            .unwrap()
            .unwrap_err()
    }

    #[tokio::test]
    async fn gives_up_on_a_tls_handshake_without_an_answer() {
        let status = call_silent_server("https").await;
        assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    }

    #[tokio::test]
    async fn gives_up_on_a_proxy_without_an_answer() {
        let (listener, address) = listen().await;
        let proxies = Matcher::builder().all(address).build();
        let cfg = ServiceConfiguration::from(SignalServers::Staging);
        let call = call(proxies, &cfg, |result| result);
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_u8().await.unwrap();

        tokio::time::pause();
        let status = call.await.unwrap().unwrap_err();
        assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    }

    #[tokio::test]
    async fn gives_up_on_a_call_without_an_answer() {
        let status = call_silent_server("http").await;
        assert_eq!(status.code(), Code::Cancelled, "{status:?}");
    }
}
