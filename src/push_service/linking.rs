use libsignal_core::DeviceId;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    configuration::Endpoint, utils::serde_device_id,
    websocket::registration::DeviceActivationRequest,
};

use super::response::{
    device_limit_reached, error_mapper, optional_json_or_unhandled,
    SignalServiceResponse,
};
use super::{HttpAuth, HttpAuthOverride, PushService, ServiceError};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkAccountAttributes {
    pub fetches_messages: bool,
    pub name: String,
    pub registration_id: u32,
    pub pni_registration_id: u32,
    pub capabilities: LinkCapabilities,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
// Keep in sync with https://github.com/signalapp/Signal-Desktop/blob/main/ts/types/Capabilities.d.ts.
pub struct LinkCapabilities {
    pub attachment_backfill: bool,
    pub username_change_sync_message: bool,
    pub reply_privately: bool,
    pub contact_delete: bool,
    pub admin_remove_and_delete: bool,
}

// https://github.com/signalapp/Signal-Desktop/blob/1e57db6aa4786dcddc944349e4894333ac2ffc9e/ts/textsecure/WebAPI.ts#L1287
impl Default for LinkCapabilities {
    fn default() -> Self {
        Self {
            attachment_backfill: false,
            username_change_sync_message: true,
            reply_privately: false,
            contact_delete: false,
            admin_remove_and_delete: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkResponse {
    #[serde(rename = "uuid")]
    pub aci: Uuid,
    pub pni: Uuid,
    #[serde(with = "serde_device_id")]
    pub device_id: DeviceId,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkRequest {
    pub verification_code: String,
    pub account_attributes: LinkAccountAttributes,
    #[serde(flatten)]
    pub device_activation_request: DeviceActivationRequest,
}

/// How long the server holds a request for the archive, in seconds. Less than
/// `STALL_TIMEOUT`, but the server allows only two requests a minute.
const ARCHIVE_WAIT: u32 = 50;

/// Where our phone put the archive of the message history for this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveLocation {
    pub cdn: u32,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum TransferArchive {
    Ready(ArchiveLocation),
    Failed { error: ArchiveError },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArchiveError {
    /// The phone wants this device to be linked anew.
    RelinkRequested,
    /// There will be no archive, but this device stays linked.
    ContinueWithoutUpload,
}

// Signal-Server: controllers/DeviceController.java:231
// (PUT /v1/devices/link)
error_mapper! {
    link_device_errors:
        // 403: invalid device verification code, DeviceController.java:238
        FORBIDDEN => InvalidDeviceVerificationCode,
        // 409: device capability downgrade, DeviceController.java:267
        CONFLICT => DeviceCapabilityDowngrade,
        // 411: device limit reached, DeviceController.java:260
        LENGTH_REQUIRED => fn device_limit_reached,
}

impl PushService {
    /// Waits for the archive for most of a minute. `None` if the phone isn't
    /// done by then, so ask again. It only makes one if it sent an
    /// `ephemeral_backup_key` when it linked this device.
    pub async fn wait_for_transfer_archive(
        &self,
    ) -> Result<Option<TransferArchive>, ServiceError> {
        let response = self
            .request(
                Method::GET,
                Endpoint::service(format!(
                    "/v1/devices/transfer_archive?timeout={ARCHIVE_WAIT}"
                )),
                HttpAuthOverride::NoOverride,
            )?
            .send()
            .await?
            .service_error_for_status()
            .await?;
        optional_json_or_unhandled(response).await
    }

    pub async fn link_device(
        &mut self,
        link_request: &LinkRequest,
        http_auth: HttpAuth,
    ) -> Result<LinkResponse, ServiceError> {
        self.request(
            Method::PUT,
            Endpoint::service("/v1/devices/link"),
            HttpAuthOverride::Identified(http_auth),
        )?
        .json(&link_request)
        .send()
        .await?
        .service_error_for_status_with(link_device_errors)
        .await?
        .json()
        .await
        .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_says_where_the_archive_is_or_why_there_is_none() {
        let answer =
            |json| serde_json::from_str::<TransferArchive>(json).unwrap();
        assert_eq!(
            answer(r#"{"cdn":3,"key":"abc"}"#),
            TransferArchive::Ready(ArchiveLocation {
                cdn: 3,
                key: "abc".into(),
            })
        );
        assert_eq!(
            answer(r#"{"error":"RELINK_REQUESTED"}"#),
            TransferArchive::Failed {
                error: ArchiveError::RelinkRequested,
            }
        );
        assert_eq!(
            answer(r#"{"error":"CONTINUE_WITHOUT_UPLOAD"}"#),
            TransferArchive::Failed {
                error: ArchiveError::ContinueWithoutUpload,
            }
        );
    }
}
