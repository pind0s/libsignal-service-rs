use base64::prelude::*;
use std::{sync::LazyLock, time::Duration};

use crate::{
    configuration::{Endpoint, ServiceCredentials, SignalServers},
    groups_v2::SUPPORTED_CHANGE_EPOCH,
    grpc::GrpcChannels,
    prelude::ServiceConfiguration,
    websocket::{SignalWebSocket, WebSocketType},
};

use libsignal_core::DeviceId;
use protobuf::ProtobufResponseExt;
use reqwest::{redirect, Method, RequestBuilder, StatusCode};
use reqwest_websocket::Upgrade;
use serde::{Deserialize, Serialize};
use tracing::{debug_span, Instrument};

/// See `WS_KEEP_ALIVE_INTERVAL` in libsignal-net
pub const KEEPALIVE_TIMEOUT_SECONDS: Duration = Duration::from_secs(30);
pub static DEFAULT_DEVICE_ID: LazyLock<libsignal_core::DeviceId> =
    LazyLock::new(|| libsignal_core::DeviceId::try_from(1).unwrap());

mod account;
mod cdn;
mod error;
pub mod linking;
pub(crate) mod response;

pub use account::*;
pub use cdn::*;
pub use error::*;
use response::group_link_refused;
pub(crate) use response::{error_mapper, SignalServiceResponse};

#[derive(Debug, Serialize, Deserialize)]
pub struct ProofRequired {
    pub token: String,
    pub options: Vec<String>,
}

#[derive(derive_more::Debug, Clone, Serialize, Deserialize)]
pub struct HttpAuth {
    pub username: String,
    #[debug(ignore)]
    pub password: String,
}

#[derive(Debug, Clone)]
pub enum HttpAuthOverride {
    NoOverride,
    Unidentified,
    Identified(HttpAuth),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AvatarWrite {
    NewAvatar(Vec<u8>),
    RetainAvatar,
    NoAvatar,
}

#[derive(Debug)]
pub struct MismatchedDevices {
    pub missing_devices: Vec<DeviceId>,
    pub extra_devices: Vec<DeviceId>,
}

#[derive(Debug)]
pub struct StaleDevices {
    pub stale_devices: Vec<DeviceId>,
}

// Signal's storage-service: controllers/GroupsController.java
// (GET /v1/groups/)
error_mapper! {
    get_group_errors:
        // 403: neither a member nor invited
        FORBIDDEN => NotAGroupMember,
}

// (PUT and PATCH /v2/groups/, GET /v1/groups/avatar/form)
error_mapper! {
    group_change_errors:
        BAD_REQUEST => GroupChangeRejected,
        FORBIDDEN => GroupChangeForbidden,
        // 409: the version isn't the next one
        CONFLICT => GroupChangeConflict,
        LOCKED => GroupEnded,
}

// (GET /v1/groups/join/)
error_mapper! {
    group_link_errors:
        FORBIDDEN => fn group_link_refused,
        LOCKED => GroupEnded,
}

#[async_trait::async_trait]
pub(crate) trait StorageRequestExt {
    async fn send_to_storage(self) -> Result<reqwest::Response, ServiceError>;
}

#[async_trait::async_trait]
impl StorageRequestExt for RequestBuilder {
    /// The cloud in front of the storage server has answered 403 by itself before, which isn't about the group. As in
    /// Signal's apps, only an answer with the server's own header counts.
    async fn send_to_storage(self) -> Result<reqwest::Response, ServiceError> {
        let response = self.send().await?;
        let is_from_signal =
            response.headers().contains_key("x-signal-timestamp");
        (is_from_signal || response.status().is_server_error())
            .ok_or(ServiceError::NotFromSignal)?;
        Ok(response)
    }
}

/// From the `Content-Range` of a part of a group's log, as in `versions 0-63/80`.
/// None if it doesn't get past `from`, or reading the log would never end.
fn next_log_revision(range: &str, from: u32) -> Option<u32> {
    let (_first, rest) = range.strip_prefix("versions ")?.split_once('-')?;
    let (last, _newest) = rest.split_once('/')?;
    let next = last.parse::<u32>().ok()?.checked_add(1)?;
    (next > from).then_some(next)
}

#[derive(Clone)]
pub struct PushService {
    pub(crate) servers: SignalServers,
    cfg: ServiceConfiguration,
    credentials: Option<HttpAuth>,
    client: reqwest::Client,
    /// Without a read timeout, which would limit a whole upload. See `send_upload`.
    upload_client: reqwest::Client,
    user_agent: String,
}

/// How long a download may go without a new piece of it.
const STALL_TIMEOUT: Duration = Duration::from_secs(65);

/// Makes a retry policy apply to every host.
struct AnyHost;

impl PartialEq<&str> for AnyHost {
    fn eq(&self, _host: &&str) -> bool {
        true
    }
}

fn is_connection_lost(error: &(dyn std::error::Error + 'static)) -> bool {
    let error = error.downcast_ref::<reqwest::Error>();
    error.is_some_and(|error| !error.is_connect())
}

fn client_builder(
    cfg: &ServiceConfiguration,
    user_agent: &str,
) -> reqwest::ClientBuilder {
    // The pool's clock stands still during sleep on Linux and macOS, so it can hand out a connection long gone.
    let retry = reqwest::retry::for_host(AnyHost)
        .max_retries_per_request(1)
        .classify_fn(|attempt| {
            let lost = attempt.error().is_some_and(is_connection_lost);
            // Anything else may have taken effect.
            if lost && attempt.method() == Method::GET {
                attempt.retryable()
            } else {
                attempt.success()
            }
        });

    reqwest::ClientBuilder::new()
        .tls_certs_only(cfg.certificate_authorities.iter().map(|ca| {
            reqwest::Certificate::from_pem(ca.as_bytes()).unwrap()
        }))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(user_agent)
        .http1_only()
        // Signal's servers don't redirect, and plain HTTP would be one way to.
        .redirect(redirect::Policy::custom(|attempt| {
            attempt.error("a redirect, which Signal's servers don't send")
        }))
        // Less than the 30 s after which Signal's storage service closes an idle connection.
        .pool_idle_timeout(Duration::from_secs(20))
        .retry(retry)
}

impl PushService {
    pub fn new(
        env: SignalServers,
        credentials: Option<ServiceCredentials>,
        user_agent: impl AsRef<str>,
    ) -> Self {
        let cfg: ServiceConfiguration = env.into();

        // Use the aws-lc-rs provider except if the application already installed one.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ =
                rustls::crypto::aws_lc_rs::default_provider().install_default();
        }

        let user_agent = user_agent.as_ref();
        // Counts anew with each piece of an answer, so a download takes as long as it takes.
        let client = client_builder(&cfg, user_agent)
            .read_timeout(STALL_TIMEOUT)
            .build()
            .unwrap();
        let upload_client = client_builder(&cfg, user_agent).build().unwrap();

        Self {
            servers: env,
            cfg,
            credentials: credentials.and_then(|c| c.authorization()),
            client,
            upload_client,
            user_agent: user_agent.to_owned(),
        }
    }

    pub fn configuration(&self) -> &ServiceConfiguration {
        &self.cfg
    }

    #[tracing::instrument(skip(self), fields(endpoint = %endpoint))]
    pub fn request(
        &self,
        method: Method,
        endpoint: Endpoint,
        auth_override: HttpAuthOverride,
    ) -> Result<RequestBuilder, ServiceError> {
        let url = endpoint.into_url(&self.cfg)?;
        let mut builder = self.client.request(method, url);

        builder = match auth_override {
            HttpAuthOverride::NoOverride => {
                if let Some(HttpAuth { username, password }) =
                    self.credentials.as_ref()
                {
                    builder.basic_auth(username, Some(password))
                } else {
                    builder
                }
            },
            HttpAuthOverride::Identified(HttpAuth { username, password }) => {
                builder.basic_auth(username, Some(password))
            },
            HttpAuthOverride::Unidentified => builder,
        };

        Ok(builder)
    }

    pub async fn ws<C: WebSocketType>(
        &mut self,
        path: &str,
        keepalive_path: &str,
        additional_headers: &[(&'static str, &str)],
        credentials: Option<ServiceCredentials>,
    ) -> Result<SignalWebSocket<C>, ServiceError> {
        let span = debug_span!("websocket");

        let mut url = Endpoint::service(path).into_url(&self.cfg)?;
        url.set_scheme("wss").expect("valid https base url");

        let mut builder = self.client.get(url);
        for (key, value) in additional_headers {
            builder = builder.header(*key, *value);
        }

        if let Some(credentials) = &credentials {
            builder = builder
                .basic_auth(credentials.login(), credentials.password.clone());
        }

        let ws = builder
            .upgrade()
            .send()
            .await?
            .into_websocket()
            .instrument(span.clone())
            .await?;

        let grpc = GrpcChannels::new(
            &self.cfg,
            credentials.and_then(|c| c.authorization()).as_ref(),
            &self.user_agent,
        )?;
        let (ws, task) = SignalWebSocket::new(
            ws,
            grpc,
            keepalive_path.to_owned(),
            self.servers,
        );
        let task = task.instrument(span);
        tokio::task::spawn(task);
        Ok(ws)
    }

    /// v2: under v1 the server answers with an empty body.
    pub(crate) async fn put_group(
        &mut self,
        credentials: HttpAuth,
        group: crate::proto::Group,
    ) -> Result<crate::proto::GroupResponse, ServiceError> {
        use protobuf::ProtobufRequestBuilderExt;
        self.request(
            Method::PUT,
            Endpoint::storage("/v2/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(group)
        .map_err(|_| ServiceError::GroupsV2Error)?
        .send_to_storage()
        .await?
        .service_error_for_status_with(group_change_errors)
        .await?
        .protobuf()
        .await
    }

    /// The invite link's password lets a non-member in, or ask in. v2: under
    /// v1 the server answers with the bare `GroupChange`.
    pub(crate) async fn patch_group(
        &mut self,
        credentials: HttpAuth,
        actions: crate::proto::group_change::Actions,
        invite_link_password: Option<&[u8]>,
    ) -> Result<crate::proto::GroupChangeResponse, ServiceError> {
        use protobuf::ProtobufRequestBuilderExt;
        let path = match invite_link_password {
            Some(password) => format!(
                "/v2/groups/?inviteLinkPassword={}",
                BASE64_URL_SAFE_NO_PAD.encode(password)
            ),
            None => "/v2/groups/".into(),
        };
        self.request(
            Method::PATCH,
            Endpoint::storage(path),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(actions)
        .map_err(|_| ServiceError::GroupsV2Error)?
        .send_to_storage()
        .await?
        .service_error_for_status_with(group_change_errors)
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::Group, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send_to_storage()
        .await?
        .service_error_for_status_with(get_group_errors)
        .await?
        .protobuf()
        .await
    }

    /// Also returns where the next page starts, unless this is the last one.
    pub(crate) async fn get_group_log(
        &mut self,
        credentials: HttpAuth,
        from_revision: u32,
        include_first_state: bool,
    ) -> Result<(crate::proto::GroupChanges, Option<u32>), ServiceError> {
        let response = self
            .request(
                Method::GET,
                Endpoint::storage(format!(
                    "/v2/groups/logs/{from_revision}\
                     ?includeFirstState={include_first_state}\
                     &includeLastState=true\
                     &maxSupportedChangeEpoch={SUPPORTED_CHANGE_EPOCH}"
                )),
                HttpAuthOverride::Identified(credentials),
            )?
            // The server insists on it.
            .header("Cached-Send-Endorsements", "0")
            .send_to_storage()
            .await?
            .service_error_for_status_with(get_group_errors)
            .await?;
        let next_revision = if response.status() == StatusCode::PARTIAL_CONTENT
        {
            let next = response
                .header("content-range")
                .and_then(|range| next_log_revision(range, from_revision))
                .ok_or(ServiceError::InvalidFrame {
                    reason: "part of a group log without a range that goes on",
                })?;
            Some(next)
        } else {
            None
        };
        Ok((response.protobuf().await?, next_revision))
    }

    /// Only `joined_at_version` is set in the answer.
    pub(crate) async fn get_group_joined_at_version(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::Member, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v2/groups/joined_at_version"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send_to_storage()
        .await?
        .service_error_for_status_with(get_group_errors)
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_join_info(
        &mut self,
        credentials: HttpAuth,
        invite_link_password: &[u8],
    ) -> Result<crate::proto::GroupJoinInfo, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage(format!(
                "/v1/groups/join/{}",
                BASE64_URL_SAFE_NO_PAD.encode(invite_link_password)
            )),
            HttpAuthOverride::Identified(credentials),
        )?
        .send_to_storage()
        .await?
        .service_error_for_status_with(group_link_errors)
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_avatar_upload_form(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::AvatarUploadAttributes, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/avatar/form"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send_to_storage()
        .await?
        .service_error_for_status_with(group_change_errors)
        .await?
        .protobuf()
        .await
    }
}

pub(crate) mod protobuf {
    use async_trait::async_trait;
    use prost::{EncodeError, Message};
    use reqwest::{header, RequestBuilder, Response};

    use super::ServiceError;

    pub(crate) trait ProtobufRequestBuilderExt
    where
        Self: Sized,
    {
        /// Set the request payload encoded as protobuf.
        /// Sets the `Content-Type` header to `application/x-protobuf`
        #[allow(dead_code)]
        fn protobuf<T: Message + Default>(
            self,
            value: T,
        ) -> Result<Self, EncodeError>;
    }

    #[async_trait::async_trait]
    pub(crate) trait ProtobufResponseExt {
        /// Get the response body decoded from Protobuf
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: prost::Message + Default;
    }

    impl ProtobufRequestBuilderExt for RequestBuilder {
        fn protobuf<T: Message + Default>(
            self,
            value: T,
        ) -> Result<Self, EncodeError> {
            let mut buf = Vec::new();
            value.encode(&mut buf)?;
            let this =
                self.header(header::CONTENT_TYPE, "application/x-protobuf");
            Ok(this.body(buf))
        }
    }

    #[async_trait]
    impl ProtobufResponseExt for Response {
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: Message + Default,
        {
            let body = self.bytes().await?;
            let decoded = T::decode(body)?;
            Ok(decoded)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::configuration::SignalServers;
    use crate::proto::WebSocketResponseMessage;
    use bytes::{Buf, Bytes};
    use futures::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A server that closes each connection as soon as a second request comes in on it.
    async fn closing_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert_ne!(socket.read(&mut request).await.unwrap(), 0);
                let response = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                socket.write_all(response).await.unwrap();
                assert_ne!(socket.read(&mut request).await.unwrap(), 0);
            }
        });
        url
    }

    /// The address of a server that answers everything with `answer`.
    async fn answering_server(answer: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert_ne!(socket.read(&mut request).await.unwrap(), 0);
                socket.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        url
    }

    #[tokio::test]
    async fn a_redirect_is_never_followed() {
        let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service =
            super::PushService::new(SignalServers::Staging, None, "test");
        for status in ["301 Moved", "302 Found", "307 Temporary Redirect"] {
            let url = answering_server(format!(
                "HTTP/1.1 {status}\r\nlocation: http://{}\r\n\
                 content-length: 0\r\n\r\n",
                elsewhere.local_addr().unwrap()
            ))
            .await;
            for client in [&service.client, &service.upload_client] {
                let error = client.get(&url).send().await.unwrap_err();
                assert!(error.is_redirect(), "{error:?}");
            }
        }
        assert!(elsewhere.accept().now_or_never().is_none());

        // How CDN 2 says how much of an upload it has.
        let answer = "HTTP/1.1 308 Resume Incomplete\r\nrange: bytes=0-9\r\n\
                      content-length: 0\r\n\r\n";
        let url = answering_server(answer.to_owned()).await;
        let answer = service.client.put(&url).send().await.unwrap();
        assert_eq!(answer.status(), StatusCode::PERMANENT_REDIRECT);
    }

    #[tokio::test]
    async fn only_signal_itself_says_who_is_in_a_group() {
        let service =
            super::PushService::new(SignalServers::Staging, None, "test");
        let answer = async |status: &str, header: &str| {
            let url = answering_server(format!(
                "HTTP/1.1 {status}\r\n{header}content-length: 0\r\n\r\n"
            ))
            .await;
            let response = service.client.get(url).send_to_storage().await?;
            response
                .service_error_for_status_with(get_group_errors)
                .await
                .map(drop)
        };
        let signal = "x-signal-timestamp: 1\r\n";
        assert_matches!(
            answer("403 Forbidden", signal).await,
            Err(ServiceError::NotAGroupMember)
        );
        assert_matches!(
            answer("404 Not Found", signal).await,
            Err(ServiceError::NotFoundError)
        );
        assert_matches!(answer("200 OK", signal).await, Ok(()));
        for status in ["403 Forbidden", "404 Not Found", "200 OK"] {
            assert_matches!(
                answer(status, "").await,
                Err(ServiceError::NotFromSignal)
            );
        }
        assert_matches!(
            answer("502 Bad Gateway", "").await,
            Err(ServiceError::UnhandledResponseCode { .. })
        );
    }

    #[tokio::test]
    async fn only_a_get_is_sent_again_on_a_new_connection() {
        let url = closing_server().await;
        let service =
            super::PushService::new(SignalServers::Staging, None, "test");
        let client = service.client;
        client.get(&url).send().await.unwrap();
        client.get(&url).send().await.unwrap();
        client.patch(&url).send().await.unwrap_err();
    }

    #[test]
    fn create_clients() {
        let environments = &[SignalServers::Staging, SignalServers::Production];

        for env in environments {
            let _ =
                super::PushService::new(*env, None, "libsignal-service test");
        }
    }

    #[test]
    fn serde_json_from_empty_reader() {
        // This fails, so we have handle empty response body separately in HyperPushService::json()
        let bytes: Bytes = "".into();
        assert!(
            serde_json::from_reader::<bytes::buf::Reader<Bytes>, String>(
                bytes.reader()
            )
            .is_err()
        );
    }

    #[test]
    fn serde_json_form_empty_vec() {
        // If we're trying to send and empty payload, serde_json must be able to make a Vec out of it
        assert!(serde_json::to_vec(b"").is_ok());
    }

    #[tokio::test]
    async fn a_group_we_are_not_in_is_no_refused_login() {
        let decoded = async |status| {
            let answer = WebSocketResponseMessage {
                status: Some(status),
                ..Default::default()
            };
            answer.service_error_for_status_with(get_group_errors).await
        };
        assert_matches!(decoded(403).await, Err(ServiceError::NotAGroupMember));
        assert_matches!(decoded(401).await, Err(ServiceError::Unauthorized));
    }

    #[tokio::test]
    async fn a_ban_is_told_apart_from_a_revoked_link() {
        let decoded = async |headers| {
            let answer = WebSocketResponseMessage {
                status: Some(403),
                headers,
                ..Default::default()
            };
            answer
                .service_error_for_status_with(group_link_errors)
                .await
                .unwrap_err()
        };
        let banned = vec!["X-Signal-Forbidden-Reason: banned".to_owned()];
        assert_matches!(decoded(banned).await, ServiceError::BannedFromGroup);
        assert_matches!(decoded(vec![]).await, ServiceError::GroupLinkRevoked);
    }

    #[test]
    fn the_next_page_of_a_group_log_follows_the_last_revision() {
        assert_eq!(next_log_revision("versions 0-63/80", 0), Some(64));
        assert_eq!(next_log_revision("versions 63-63/80", 63), Some(64));
        assert_eq!(next_log_revision("versions 0-63/80", 64), None);
        assert_eq!(next_log_revision("bytes 0-63/80", 0), None);
    }
}
