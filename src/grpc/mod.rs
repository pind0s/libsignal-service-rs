use std::time::Duration;

use base64::prelude::*;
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
        let endpoint = endpoint(cfg, user_agent)?;
        let unauthenticated = InterceptedService::new(
            endpoint.connect_lazy(),
            ChatInterceptor::unauthenticated(),
        );
        let authenticated = credentials
            .map(|auth| {
                Ok::<_, ServiceError>(InterceptedService::new(
                    endpoint.connect_lazy(),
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
        // `connect_timeout` covers only TCP.
        .timeout(Duration::from_secs(10));
    Ok(Endpoint::from_shared(url.to_string())?
        .tls_config(tls)?
        .user_agent(user_agent)?
        .connect_timeout(Duration::from_secs(10))
        // Up to the start of the answer, so a streamed one may take longer.
        .timeout(Duration::from_secs(30))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_while_idle(true))
}

const RETRY_INFO_TYPE_URL: &str = "type.googleapis.com/google.rpc.RetryInfo";

impl From<Status> for ServiceError {
    fn from(status: Status) -> Self {
        tracing::debug!(code = ?status.code(), message = status.message(), "gRPC call failed");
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
    use tokio::{io::AsyncReadExt, net::TcpListener};

    use super::*;
    use crate::configuration::SignalServers;

    /// Calls a server that takes the connection but never answers.
    async fn call_silent_server(scheme: &str) -> Status {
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

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut cfg = ServiceConfiguration::from(SignalServers::Staging);
        cfg.grpc_url = format!("{scheme}://{address}").parse().unwrap();
        let channels = GrpcChannels::new(&cfg, None, "test").unwrap();

        let call = tokio::spawn(async move {
            AccountsAnonymousClient::new(channels.unauthenticated())
                .lookup_username_hash(LookupUsernameHashRequest::default())
                .await
        });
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
    async fn gives_up_on_a_call_without_an_answer() {
        let status = call_silent_server("http").await;
        assert_eq!(status.code(), Code::Cancelled, "{status:?}");
    }
}
