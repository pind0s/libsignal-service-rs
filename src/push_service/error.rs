use std::error::Error as _;

use aes::cipher::block_padding;
use libsignal_core::curve::CurveError;
use libsignal_protocol::{
    FingerprintError, ServiceIdKind, SignalProtocolError,
};
use reqwest::StatusCode;
use serde::Deserialize;
use zkgroup::{ZkGroupDeserializationFailure, ZkGroupVerificationFailure};

use crate::{
    attachment_cipher::AttachmentCipherError,
    cipher::DecryptionFailure,
    groups_v2::GroupDecodingError,
    websocket::registration::{
        RegistrationLockFailure, RegistrationSessionMetadataResponse,
    },
};

use super::{MismatchedDevices, ProofRequired, StaleDevices};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationDeliveryFailure {
    #[serde(default)]
    pub reason: String,
    pub permanent_failure: bool,
}

#[derive(thiserror::Error, Debug)]
pub enum ServiceError {
    #[error("Service request timed out: {reason}")]
    Timeout { reason: &'static str },

    #[error("invalid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),

    #[error("wrong address type: {0}")]
    InvalidAddressType(ServiceIdKind),

    #[error("invalid phone number")]
    InvalidPhoneNumber,

    #[error("Error sending request: {reason}")]
    SendError { reason: String },

    #[error("i/o error")]
    IO(#[from] std::io::Error),

    // `serde_json`'s own text can have values from the answer in it.
    #[error("Error decoding JSON: {:?} error at line {} column {}", .0.classify(), .0.line(), .0.column())]
    JsonDecodeError(#[from] serde_json::Error),
    #[error("Error decoding protobuf frame: {0}")]
    ProtobufDecodeError(#[from] prost::DecodeError),
    #[error("error encoding or decoding bincode: {0}")]
    BincodeError(#[from] bincode::Error),
    #[error("error decoding base64 string: {0}")]
    Base64DecodeError(#[from] base64::DecodeError),

    #[error("Rate limit exceeded: retry after {}", retry_after.map(|a| a.to_string()).unwrap_or_else(|| "unspecified".into()))]
    RateLimitExceeded {
        retry_after: Option<chrono::Duration>,
    },
    #[error("Authorization failed")]
    Unauthorized,
    #[error("Registration lock is set")]
    Locked(RegistrationLockFailure),

    #[error("Unexpected response: HTTP {status}")]
    UnhandledResponseCode { status: StatusCode },

    #[error("Websocket error: {0}")]
    WsError(Box<reqwest_websocket::Error>),
    #[error("Websocket closing: {reason}")]
    WsClosing { reason: &'static str },

    #[error("Invalid padding: {0}")]
    Padding(#[from] block_padding::Error),

    #[error("unknown padding version {0}")]
    PaddingVersion(u32),

    #[error("Invalid frame: {reason}")]
    InvalidFrame { reason: &'static str },

    #[error("MAC error")]
    MacError,

    #[error("Protocol error: {0}")]
    SignalProtocolError(#[from] SignalProtocolError),

    #[error(transparent)]
    DecryptionFailed(Box<DecryptionFailure>),

    #[error("invalid device id: {0}")]
    InvalidDeviceId(#[from] libsignal_core::InvalidDeviceId),

    #[error("Proof required")]
    ProofRequiredError(ProofRequired),

    #[error("{0:?}")]
    MismatchedDevicesException(MismatchedDevices),

    #[error("{0:?}")]
    StaleDevices(StaleDevices),

    #[error(transparent)]
    CredentialsCacheError(#[from] crate::groups_v2::CredentialsCacheError),

    #[error("groups v2 (zero-knowledge) error")]
    GroupsV2Error,

    #[error(transparent)]
    GroupsV2DecryptionError(#[from] GroupDecodingError),

    #[error("something else answered instead of Signal's storage server")]
    NotFromSignal,

    #[error("not a member of the group")]
    NotAGroupMember,

    #[error("not allowed to change the group this way")]
    GroupChangeForbidden,

    #[error("someone else changed the group first")]
    GroupChangeConflict,

    /// The change doesn't fit the group, or a profile key credential in it is
    /// out of date.
    #[error("the server found the group change invalid")]
    GroupChangeRejected,

    #[error("the group was ended")]
    GroupEnded,

    #[error("banned from the group")]
    BannedFromGroup,

    #[error("the group link was turned off or reset")]
    GroupLinkRevoked,

    #[error(transparent)]
    ZkGroupDeserializationFailure(#[from] ZkGroupDeserializationFailure),

    #[error(transparent)]
    ZkGroupVerificationFailure(#[from] ZkGroupVerificationFailure),

    #[error("unsupported content")]
    UnsupportedContent,

    #[error("Not found.")]
    NotFoundError,

    #[error("failed to decrypt field from device info: {0}")]
    DecryptDeviceInfoFieldError(&'static str),

    #[error("Unknown CDN version {0}")]
    UnknownCdnVersion(u32),

    #[error("Device limit reached: {current} out of {max} devices.")]
    DeviceLimitReached { current: u32, max: u32 },

    #[error("client version too old; upgrade required")]
    DeprecatedVersion,
    #[error("request rejected by the server")]
    ServerRejected,
    #[error("recipient is not registered")]
    UnregisteredRecipient,
    #[error("invalid device verification code")]
    InvalidDeviceVerificationCode,
    #[error("device capabilities are a downgrade")]
    DeviceCapabilityDowngrade,
    #[error("no such verification session")]
    NoSuchSession,
    #[error("invalid or malformed verification session id")]
    InvalidVerificationSessionId,
    #[error("verification token rejected")]
    TokenNotAccepted(RegistrationSessionMetadataResponse),
    #[error("verification session conflict")]
    RegistrationSessionConflict(RegistrationSessionMetadataResponse),
    #[error("verification session rate limited")]
    VerificationSessionRateLimited {
        session: RegistrationSessionMetadataResponse,
        retry_after: Option<chrono::Duration>,
    },
    #[error("verification transport not allowed")]
    InvalidTransportMode(RegistrationSessionMetadataResponse),
    #[error("verification code delivery failed")]
    VerificationDeliveryFailed(VerificationDeliveryFailure),
    #[error("device transfer required")]
    DeviceTransferAvailable,
    #[error("no username hash is set for this account")]
    UsernameHashNotSet,
    #[error("someone else has this username")]
    UsernameNotAvailable,
    #[error("the username isn't reserved for this account anymore")]
    UsernameNotReserved,
    #[error("attachment too large")]
    AttachmentTooLarge,
    #[error("challenge token not accepted")]
    ChallengeNotAccepted,

    #[error("HTTP reqwest error: {0}")]
    Http(reqwest::Error),

    #[error(transparent)]
    Curve(#[from] CurveError),

    // HpkeError does not implement StdError, so we need a manual display,
    // and manual From impl.
    #[error("Cryptographic error: {0}")]
    Hpke(signal_crypto::HpkeError),

    // FingerprintError does not implement StdError, so we need a manual display,
    // and manual From impl.
    #[error("Fingerprint error: {0}")]
    Fingerprint(FingerprintError),

    #[error("CDSI lookup error: {0}")]
    #[cfg(feature = "cdsi")]
    CdsiLookupError(#[from] libsignal_net::cdsi::LookupError),

    // The message is the server's, but the source is from this side.
    #[error("gRPC error: {:?}, source: {:?}", .0.code(), .0.source())]
    Grpc(Box<tonic::Status>),

    #[error("gRPC transport error: {0}")]
    GrpcTransport(#[from] tonic::transport::Error),
}

impl From<signal_crypto::HpkeError> for ServiceError {
    fn from(value: signal_crypto::HpkeError) -> Self {
        ServiceError::Hpke(value)
    }
}

impl From<FingerprintError> for ServiceError {
    fn from(value: FingerprintError) -> Self {
        ServiceError::Fingerprint(value)
    }
}

impl From<AttachmentCipherError> for ServiceError {
    fn from(_: AttachmentCipherError) -> Self {
        Self::MacError
    }
}

impl From<reqwest::Error> for ServiceError {
    fn from(error: reqwest::Error) -> Self {
        match error.status() {
            Some(status) => Self::UnhandledResponseCode { status },
            // The URL can name people.
            None => Self::Http(error.without_url()),
        }
    }
}

impl From<reqwest_websocket::Error> for ServiceError {
    fn from(error: reqwest_websocket::Error) -> Self {
        use reqwest_websocket::{Error, HandshakeError};
        match error {
            Error::Handshake(HandshakeError::UnexpectedStatusCode(
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN,
            )) => Self::Unauthorized,
            error => Self::WsError(Box::new(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use reqwest_websocket::HandshakeError;

    use super::*;

    #[test]
    fn an_error_doesn_t_tell_what_the_server_answered() {
        let json = serde_json::from_str::<u32>("\"secret\"").unwrap_err();
        let status = tonic::Status::internal("secret");
        for error in [ServiceError::from(json), ServiceError::from(status)] {
            assert!(!error.to_string().contains("secret"), "{error}");
        }
    }

    #[test]
    fn a_refused_login_is_told_apart_from_a_busy_server() {
        let answer = |status| {
            let error = HandshakeError::UnexpectedStatusCode(status);
            ServiceError::from(reqwest_websocket::Error::Handshake(error))
        };
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            assert_matches!(answer(status), ServiceError::Unauthorized);
        }
        let busy = answer(StatusCode::SERVICE_UNAVAILABLE);
        assert_matches!(busy, ServiceError::WsError(_));
    }
}
