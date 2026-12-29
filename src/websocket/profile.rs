use libsignal_protocol::Aci;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::{
    content::ServiceError,
    push_service::response::{
        optional_json_or_unhandled, SignalServiceResponse,
    },
    push_service::AttachmentV2UploadAttributes,
    unidentified_access::{Access, Reachability},
    utils::{serde_base64, serde_optional_base64},
    websocket::{
        self, account::DeviceCapabilities, SignalWebSocket, WebSocketType,
    },
};

/// A donation badge returned by the server on profile fetch.
///
/// Mirrors the JSON shape of Signal-Android's `SignalServiceProfile.Badge`.
/// Display metadata is render-ready (name, description, sprites6 image URLs).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Badge {
    /// Server catalog id (e.g. "BOOSTING").
    #[serde(default)]
    pub id: String,
    /// Badge category string.
    #[serde(default)]
    pub category: String,
    /// Render-ready display name.
    #[serde(default)]
    pub name: String,
    /// Render-ready description.
    #[serde(default)]
    pub description: String,
    /// Sprite image URLs (density-tagged).
    #[serde(default)]
    pub sprites6: Vec<String>,
    /// Expiration epoch millis. Java sends this as BigDecimal.
    #[serde(default)]
    pub expiration: Option<f64>,
    /// Whether the badge is displayed on the profile.
    #[serde(default)]
    pub visible: bool,
    /// Duration badge is valid for, in seconds.
    #[serde(default)]
    pub duration: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalServiceProfile {
    #[serde(default, with = "serde_optional_base64")]
    pub identity_key: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub name: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub about: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub about_emoji: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub payment_address: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub phone_number_sharing: Option<Vec<u8>>,

    pub avatar: Option<String>,
    /// The fingerprint of their access key.
    #[serde(default, with = "serde_optional_base64")]
    pub unidentified_access: Option<Vec<u8>>,

    #[serde(default)]
    pub unrestricted_unidentified_access: bool,

    pub capabilities: DeviceCapabilities,

    /// Donation badges the server reports for this profile.
    #[serde(default)]
    pub badges: Vec<Badge>,
}

impl SignalServiceProfile {
    pub fn reachability(&self) -> Reachability {
        Reachability {
            unrestricted: self.unrestricted_unidentified_access,
            key_fingerprint: self.unidentified_access.clone(),
        }
    }
}

/// The server replaces the whole profile with this. Only the badges stay if
/// they're left out, as they are here.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignalServiceProfileWrite {
    /// Hex-encoded
    pub version: String,
    #[serde(with = "serde_base64")]
    pub name: Vec<u8>,
    #[serde(with = "serde_base64")]
    pub about: Vec<u8>,
    #[serde(with = "serde_base64")]
    pub about_emoji: Vec<u8>,
    #[serde(with = "serde_optional_base64")]
    pub payment_address: Option<Vec<u8>>,
    #[serde(with = "serde_optional_base64")]
    pub phone_number_sharing: Option<Vec<u8>>,
    pub avatar: bool,
    pub same_avatar: bool,
    #[serde(with = "serde_base64")]
    pub commitment: Vec<u8>,
}

impl SignalWebSocket<websocket::Unidentified> {
    /// Fails with `ServiceError::Unauthorized` if they don't grant this access,
    /// or have no account.
    pub async fn retrieve_profile_by_id(
        &mut self,
        address: Aci,
        profile_key: Option<zkgroup::profiles::ProfileKey>,
        access: &Access,
    ) -> Result<SignalServiceProfile, ServiceError> {
        self.fetch_profile(address, profile_key, Some(access)).await
    }

    /// Needed to add someone to a group. Fails with
    /// `ServiceError::Unauthorized` if they don't grant this access, or have no
    /// account.
    pub async fn retrieve_expiring_profile_key_credential<
        R: rand::Rng + rand::CryptoRng,
    >(
        &mut self,
        csprng: &mut R,
        address: Aci,
        profile_key: zkgroup::profiles::ProfileKey,
        server_public_params: &zkgroup::ServerPublicParams,
        access: &Access,
    ) -> Result<zkgroup::profiles::ExpiringProfileKeyCredential, ServiceError>
    {
        self.fetch_credential(
            csprng,
            address,
            profile_key,
            server_public_params,
            Some(access),
        )
        .await
    }
}

impl<C: WebSocketType> SignalWebSocket<C> {
    async fn get_profile<T: for<'de> Deserialize<'de>>(
        &mut self,
        path: String,
        access: Option<&Access>,
    ) -> Result<T, ServiceError> {
        let mut request = self.http_request(Method::GET, path)?;
        if let Some(access) = access {
            request = request.header(
                "Unidentified-Access-Key",
                STANDARD.encode(access.key()),
            );
        }
        request
            .send()
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await
    }

    async fn fetch_profile(
        &mut self,
        address: Aci,
        profile_key: Option<zkgroup::profiles::ProfileKey>,
        access: Option<&Access>,
    ) -> Result<SignalServiceProfile, ServiceError> {
        let path = if let Some(key) = profile_key {
            let version =
                bincode::serialize(&key.get_profile_key_version(address))?;
            let version = std::str::from_utf8(&version)
                .expect("hex encoded profile key version");
            format!("/v1/profile/{}/{}", address.service_id_string(), version)
        } else {
            format!("/v1/profile/{}", address.service_id_string())
        };
        // TODO: set locale to en_US
        self.get_profile(path, access).await
    }

    async fn fetch_credential<R: rand::Rng + rand::CryptoRng>(
        &mut self,
        csprng: &mut R,
        address: Aci,
        profile_key: zkgroup::profiles::ProfileKey,
        server_public_params: &zkgroup::ServerPublicParams,
        access: Option<&Access>,
    ) -> Result<zkgroup::profiles::ExpiringProfileKeyCredential, ServiceError>
    {
        #[derive(Deserialize)]
        struct CredentialProfile {
            #[serde(default, with = "serde_optional_base64")]
            credential: Option<Vec<u8>>,
        }
        let mut randomness = [0u8; 32];
        csprng.fill_bytes(&mut randomness);
        let context = server_public_params
            .create_profile_key_credential_request_context(
                randomness,
                address,
                profile_key,
            );
        let request = hex::encode(bincode::serialize(&context.get_request())?);
        let version =
            bincode::serialize(&profile_key.get_profile_key_version(address))?;
        let version = std::str::from_utf8(&version)
            .expect("hex encoded profile key version");
        let path = format!(
            "/v1/profile/{}/{}/{}?credentialType=expiringProfileKey",
            address.service_id_string(),
            version,
            request
        );
        let profile: CredentialProfile = self.get_profile(path, access).await?;
        let response =
            profile.credential.ok_or(ServiceError::InvalidFrame {
                reason: "no profile key credential in the profile",
            })?;
        let response: zkgroup::profiles::ExpiringProfileKeyCredentialResponse =
            zkgroup::deserialize(&response)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        Ok(
            server_public_params.receive_expiring_profile_key_credential(
                &context,
                &response,
                // Not truncated to the day: zkgroup refuses expiry more than 7 days ahead.
                zkgroup::Timestamp::from_epoch_seconds(now),
            )?,
        )
    }
}

impl SignalWebSocket<websocket::Identified> {
    pub async fn retrieve_profile_by_id(
        &mut self,
        address: Aci,
        profile_key: Option<zkgroup::profiles::ProfileKey>,
    ) -> Result<SignalServiceProfile, ServiceError> {
        self.fetch_profile(address, profile_key, None).await
    }

    /// Needed to add someone to a group.
    pub async fn retrieve_expiring_profile_key_credential<
        R: rand::Rng + rand::CryptoRng,
    >(
        &mut self,
        csprng: &mut R,
        address: Aci,
        profile_key: zkgroup::profiles::ProfileKey,
        server_public_params: &zkgroup::ServerPublicParams,
    ) -> Result<zkgroup::profiles::ExpiringProfileKeyCredential, ServiceError>
    {
        self.fetch_credential(
            csprng,
            address,
            profile_key,
            server_public_params,
            None,
        )
        .await
    }

    /// Returns how to upload the avatar, if there's a new one.
    ///
    /// Java equivalent: `writeProfile`
    pub(crate) async fn write_profile(
        &mut self,
        profile: &SignalServiceProfileWrite,
    ) -> Result<Option<AttachmentV2UploadAttributes>, ServiceError> {
        let response = self
            .http_request(Method::PUT, "/v1/profile")?
            .send_json(profile)
            .await?
            .service_error_for_status()
            .await?;
        optional_json_or_unhandled(response).await
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use async_tungstenite::tungstenite;
    use futures::StreamExt;
    use prost::Message;
    use uuid::Uuid;
    use zkgroup::profiles::ProfileKey;

    use super::*;
    use crate::{
        proto::{
            web_socket_message, WebSocketMessage, WebSocketResponseMessage,
        },
        websocket::tests::connect,
    };

    #[tokio::test]
    async fn a_profile_is_asked_for_with_the_access_key_as_the_only_proof() {
        let (mut ws, mut server) = connect().await;
        let (aci, key) =
            (Aci::from(Uuid::from_u128(1)), ProfileKey::create([5; 32]));
        for (access, header) in [
            (Access::Key([7; 16]), "BwcHBwcHBwcHBwcHBwcHBw=="),
            (Access::Unrestricted, "AAAAAAAAAAAAAAAAAAAAAA=="),
        ] {
            let ask = ws.retrieve_profile_by_id(aci, Some(key), &access);
            let refuse = async {
                let frame = server.next().await.unwrap().unwrap().into_data();
                let request =
                    WebSocketMessage::decode(frame).unwrap().request.unwrap();
                let refusal = WebSocketMessage {
                    r#type: Some(web_socket_message::Type::Response.into()),
                    response: Some(WebSocketResponseMessage {
                        id: request.id,
                        status: Some(401),
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                let frame = refusal.encode_to_vec().into();
                server
                    .send(tungstenite::Message::Binary(frame))
                    .await
                    .unwrap();
                request
            };
            let (answer, request) = tokio::join!(ask, refuse);
            assert_matches!(answer, Err(ServiceError::Unauthorized));
            assert_eq!(
                request.headers,
                [format!("Unidentified-Access-Key:{header}")]
            );
        }
    }
}
