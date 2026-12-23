use chrono::Utc;
use libsignal_core::DeviceId;
use libsignal_protocol::{ContentHint, Pni, ProtocolAddress, ServiceId};
use prost::Message;
use std::fmt;
use uuid::Uuid;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

pub use crate::{
    proto::{
        attachment_pointer::Flags as AttachmentPointerFlags,
        data_message::Flags as DataMessageFlags, data_message::Reaction,
        sync_message, AttachmentPointer, CallMessage, DataMessage,
        DecryptionErrorMessage, EditMessage, GroupContextV2, NullMessage,
        ReceiptMessage, StoryMessage, SyncMessage, TypingMessage,
    },
    push_service::ServiceError,
    ServiceIdExt,
};

mod data_message;
mod story_message;

#[derive(Clone, Debug)]
pub struct Metadata {
    pub sender: ServiceId,
    pub destination: ServiceId,
    pub sender_device: DeviceId,
    /// Contains the PNI of the sender if verification was succesfull
    pub pni_verified: Option<Pni>,

    pub client_timestamp: chrono::DateTime<Utc>,
    pub server_timestamp: chrono::DateTime<Utc>,
    pub needs_receipt: bool,
    pub unidentified_sender: bool,
    pub was_plaintext: bool,

    /// A unique UUID for this specific message, produced by the Signal servers.
    ///
    /// The server GUID is used to report spam messages.
    pub server_guid: Option<Uuid>,
}

impl fmt::Display for Metadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Metadata {{ sender: {}, guid: {}, server timestamp: {} }}",
            self.sender.service_id_string(),
            // XXX: should this still be optional?
            self.server_guid
                .map(|u| u.to_string())
                .as_deref()
                .unwrap_or("None"),
            self.server_timestamp,
        )
    }
}

impl Metadata {
    pub(crate) fn protocol_address(
        &self,
    ) -> Result<ProtocolAddress, libsignal_core::InvalidDeviceId> {
        self.sender.to_protocol_address(self.sender_device)
    }
}

#[derive(Clone, Debug)]
pub struct Content {
    pub metadata: Metadata,
    pub body: ContentBody,
}

impl Content {
    pub fn from_body(body: impl Into<ContentBody>, metadata: Metadata) -> Self {
        Self {
            metadata,
            body: body.into(),
        }
    }

    /// Converts a proto::Content into a public Content, including metadata.
    pub fn from_proto(
        p: crate::proto::Content,
        metadata: Metadata,
    ) -> Result<Self, ServiceError> {
        let Some(content) = p.content else {
            return Err(ServiceError::UnsupportedContent);
        };

        use crate::proto::content::Content;
        match content {
            Content::DataMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::SyncMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::CallMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::NullMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::ReceiptMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::TypingMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::DecryptionErrorMessage(msg) => Ok(Self {
                metadata,
                body: ContentBody::DecryptionErrorMessage(
                    DecryptionErrorMessage::decode(msg.as_ref())?,
                ),
            }),
            Content::StoryMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::EditMessage(msg) => Ok(Self::from_body(msg, metadata)),
        }
    }
}

impl fmt::Display for ContentBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullMessage(_) => write!(f, "NullMessage"),
            Self::DataMessage(m) => {
                match (&m.body, &m.reaction, m.attachments.len()) {
                    (Some(body), _, 0) => {
                        write!(f, "DataMessage({})", body)
                    },
                    (Some(body), _, n) => {
                        write!(f, "DataMessage({}, attachments: {n})", body)
                    },
                    (None, Some(emoji), _) => {
                        write!(
                            f,
                            "DataMessage(reaction: {})",
                            emoji.emoji.as_deref().unwrap_or("None")
                        )
                    },
                    (None, _, n) if n > 0 => {
                        write!(f, "DataMessage(attachments: {n})")
                    },
                    _ => {
                        write!(f, "{self:?}")
                    },
                }
            },
            Self::SynchronizeMessage(_) => write!(f, "SynchronizeMessage"),
            Self::CallMessage(_) => write!(f, "CallMessage"),
            Self::ReceiptMessage(_) => write!(f, "ReceiptMessage"),
            Self::TypingMessage(_) => write!(f, "TypingMessage"),
            // Self::SenderKeyDistributionMessage(_) => write!(f, "SenderKeyDistributionMessage"),
            Self::DecryptionErrorMessage(_) => {
                write!(f, "DecryptionErrorMessage")
            },
            Self::StoryMessage(_) => write!(f, "StoryMessage"),
            Self::EditMessage(_) => write!(f, "EditMessage"),
        }
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ContentBody {
    NullMessage(NullMessage),
    DataMessage(DataMessage),
    SynchronizeMessage(SyncMessage),
    CallMessage(CallMessage),
    ReceiptMessage(ReceiptMessage),
    TypingMessage(TypingMessage),
    // SenderKeyDistributionMessage(SenderKeyDistributionMessage),
    DecryptionErrorMessage(DecryptionErrorMessage),
    StoryMessage(StoryMessage),
    EditMessage(EditMessage),
}

impl NullMessage {
    pub fn generate<R: rand::Rng + rand::CryptoRng>(rng: &mut R) -> Self {
        // Random length between 1 and 140 bytes
        let padding_length = (rng.next_u64() % 140) as usize + 1;
        let mut padding = vec![0; padding_length];
        rng.fill(padding.as_mut_slice());
        NullMessage {
            padding: Some(padding),
        }
    }
}

impl ContentBody {
    pub fn into_proto(self) -> crate::proto::Content {
        use crate::proto::content::Content;

        let inner = match self {
            Self::NullMessage(msg) => Content::NullMessage(msg),
            Self::DataMessage(msg) => Content::DataMessage(msg),
            Self::SynchronizeMessage(msg) => Content::SyncMessage(msg),
            Self::CallMessage(msg) => Content::CallMessage(msg),
            Self::ReceiptMessage(msg) => Content::ReceiptMessage(msg),
            Self::TypingMessage(msg) => Content::TypingMessage(msg),
            Self::DecryptionErrorMessage(msg) => {
                Content::DecryptionErrorMessage(msg.encode_to_vec())
            },
            Self::StoryMessage(msg) => Content::StoryMessage(msg),
            Self::EditMessage(msg) => Content::EditMessage(msg),
        };
        crate::proto::Content {
            content: Some(inner),
            // TODO: handle SKDM; ideally this is also "tacked on" when needed,
            // and not handled as a separate message.
            sender_key_distribution_message: None,
            // PNI signature gets added down the message sender stream
            pni_signature_message: None,
        }
    }
}

impl crate::proto::Content {
    /// Whether we can send it again, as Signal Desktop says it for each kind.
    pub(crate) fn content_hint(&self) -> ContentHint {
        use crate::proto::content::Content;

        match &self.content {
            Some(Content::DataMessage(message))
                if message.group_call_update.is_some() =>
            {
                ContentHint::Default
            },
            Some(
                Content::DataMessage(_)
                | Content::EditMessage(_)
                | Content::SyncMessage(_)
                | Content::ReceiptMessage(_)
                | Content::NullMessage(_),
            ) => ContentHint::Resendable,
            Some(Content::TypingMessage(_) | Content::StoryMessage(_))
            | None => ContentHint::Implicit,
            Some(
                Content::CallMessage(_) | Content::DecryptionErrorMessage(_),
            ) => ContentHint::Default,
        }
    }

    /// Whether it should wake the recipient's phone, as Signal Desktop says it
    /// for each kind.
    pub(crate) fn is_urgent(&self) -> bool {
        use crate::proto::{
            call_message::opaque::Urgency, content::Content,
            sync_message::request,
        };

        match &self.content {
            Some(Content::DataMessage(message)) => {
                let silent_flags = DataMessageFlags::ExpirationTimerUpdate
                    as u32
                    | DataMessageFlags::ProfileKeyUpdate as u32;
                let changes_group = message
                    .group_v2
                    .as_ref()
                    .is_some_and(|group| group.group_change.is_some());
                message.flags() & silent_flags == 0 && !changes_group
            },
            Some(Content::EditMessage(_)) => true,
            Some(Content::SyncMessage(message)) => match &message.content {
                Some(sync_message::Content::Request(request)) => matches!(
                    request.r#type(),
                    request::Type::Contacts | request::Type::Keys
                ),
                Some(
                    sync_message::Content::Contacts(_)
                    | sync_message::Content::Keys(_)
                    | sync_message::Content::AttachmentBackfillRequest(_)
                    | sync_message::Content::AttachmentBackfillResponse(_),
                ) => true,
                _ => !message.read.is_empty(),
            },
            Some(Content::CallMessage(message)) => {
                let handle_now =
                    message.opaque.as_ref().is_some_and(|opaque| {
                        opaque.urgency() == Urgency::HandleImmediately
                    });
                message.offer.is_some() || handle_now
            },
            _ => false,
        }
    }

    /// The ID of the group it is for, if any.
    pub(crate) fn group_id(&self) -> Option<Vec<u8>> {
        use crate::proto::content::Content;

        let group = match self.content.as_ref()? {
            Content::DataMessage(message) => message.group_v2.as_ref()?,
            Content::EditMessage(message) => {
                message.data_message.as_ref()?.group_v2.as_ref()?
            },
            Content::StoryMessage(message) => message.group.as_ref()?,
            Content::TypingMessage(message) => return message.group_id.clone(),
            _ => return None,
        };
        let master_key =
            GroupMasterKey::new(group.master_key().try_into().ok()?);
        let params = GroupSecretParams::derive_from_master_key(master_key);
        Some(params.get_group_identifier().to_vec())
    }
}

macro_rules! impl_from_for_content_body {
    ($enum:ident ($t:ty)) => {
        impl From<$t> for ContentBody {
            fn from(inner: $t) -> ContentBody {
                ContentBody::$enum(inner)
            }
        }
    };
}

impl_from_for_content_body!(NullMessage(NullMessage));
impl_from_for_content_body!(DataMessage(DataMessage));
impl_from_for_content_body!(SynchronizeMessage(SyncMessage));
impl_from_for_content_body!(CallMessage(CallMessage));
impl_from_for_content_body!(ReceiptMessage(ReceiptMessage));
impl_from_for_content_body!(TypingMessage(TypingMessage));
// impl_from_for_content_body!(SenderKeyDistributionMessage(
//     SenderKeyDistributionMessage
// ));
// impl_from_for_content_body!(DecryptionErrorMessage(DecryptionErrorMessage));
impl_from_for_content_body!(StoryMessage(StoryMessage));
impl_from_for_content_body!(EditMessage(EditMessage));

macro_rules! impl_from_for_sync_message {
    ($t:ident) => {
        impl From<$crate::proto::sync_message::$t> for SyncMessage {
            fn from(inner: sync_message::$t) -> SyncMessage {
                SyncMessage {
                    content: Some($crate::proto::sync_message::Content::$t(
                        inner,
                    )),
                    ..SyncMessage::with_padding(&mut rand::rng())
                }
            }
        }
    };
}

impl_from_for_sync_message!(Sent);
impl_from_for_sync_message!(Contacts);
impl_from_for_sync_message!(Request);
impl_from_for_sync_message!(Blocked);
// impl_from_for_sync_message!(Verified); // maps on crate::proto::Verified instead?
impl_from_for_sync_message!(Configuration);
impl_from_for_sync_message!(ViewOnceOpen);
impl_from_for_sync_message!(FetchLatest);
impl_from_for_sync_message!(Keys);
impl_from_for_sync_message!(MessageRequestResponse);
impl_from_for_sync_message!(OutgoingPayment);
impl_from_for_sync_message!(PniChangeNumber);
impl_from_for_sync_message!(CallEvent);
impl_from_for_sync_message!(CallLinkUpdate);
impl_from_for_sync_message!(CallLogEvent);
impl_from_for_sync_message!(DeleteForMe);
impl_from_for_sync_message!(DeviceNameChange);
impl_from_for_sync_message!(AttachmentBackfillRequest);
impl_from_for_sync_message!(AttachmentBackfillResponse);
impl_from_for_sync_message!(UsernameChange);
impl_from_for_sync_message!(DeleteContact);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::sync_message::{request, Read, Request, Sent};

    #[test]
    fn only_what_shows_and_what_the_phone_has_to_act_on_is_urgent() {
        let urgent = |body: ContentBody| body.into_proto().is_urgent();
        let sync = |content| SyncMessage {
            content: Some(content),
            ..Default::default()
        };
        let ask = |what: request::Type| {
            let r#type = Some(what.into());
            sync(sync_message::Content::Request(Request { r#type }))
        };
        assert!(urgent(DataMessage::default().into()));
        assert!(urgent(EditMessage::default().into()));
        assert!(urgent(ask(request::Type::Keys).into()));
        let read = SyncMessage {
            read: vec![Read::default()],
            ..Default::default()
        };
        assert!(urgent(read.into()));

        let new_timer = DataMessage {
            flags: Some(DataMessageFlags::ExpirationTimerUpdate as u32),
            ..Default::default()
        };
        assert!(!urgent(new_timer.into()));
        let group_change = GroupContextV2 {
            group_change: Some(vec![1]),
            ..Default::default()
        };
        let group_change = DataMessage {
            group_v2: Some(group_change),
            ..Default::default()
        };
        assert!(!urgent(group_change.into()));
        assert!(!urgent(ReceiptMessage::default().into()));
        assert!(!urgent(TypingMessage::default().into()));
        assert!(!urgent(ask(request::Type::Configuration).into()));
        let transcript = sync(sync_message::Content::Sent(Sent::default()));
        assert!(!urgent(transcript.into()));
    }
}
