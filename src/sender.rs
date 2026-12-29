use std::time::SystemTime;

use chrono::prelude::*;
use libsignal_core::{curve::CurveError, InvalidDeviceId};
use libsignal_protocol::{
    Aci, ContentHint, DecryptionErrorMessage, DeviceId, IdentityKey,
    IdentityKeyPair, PlaintextContent, Pni, ProtocolStore, SenderKeyStore,
    ServiceId, SignalProtocolError,
};
use prost::Message;
use rand::{rng, CryptoRng, Rng};
use tracing::{debug, error, info, trace, warn};
use tracing_futures::Instrument;
use uuid::Uuid;
use zkgroup::GROUP_IDENTIFIER_LEN;

use crate::{
    cipher::ServiceCipher,
    content::ContentBody,
    proto::{
        attachment_pointer::AttachmentIdentifier,
        sync_message::{
            self, message_request_response, MessageRequestResponse,
        },
        AttachmentPointer, SyncMessage,
    },
    push_service::*,
    service_address::ServiceIdExt,
    session_store::SessionStoreExt,
    unidentified_access::{Reachability, UnidentifiedAccess},
    utils::{serde_device_id, serde_service_id},
    websocket::{self, keys::PreKeys, SignalWebSocket},
};

pub use crate::proto::ContactDetails;

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OutgoingPushMessage {
    pub r#type: u32,
    #[serde(with = "serde_device_id")]
    pub destination_device_id: DeviceId,
    pub destination_registration_id: u32,
    pub content: String,
}

#[derive(serde::Serialize, Debug)]
pub struct OutgoingPushMessages {
    #[serde(with = "serde_service_id")]
    pub destination: ServiceId,
    pub timestamp: u64,
    pub messages: Vec<OutgoingPushMessage>,
    pub online: bool,
    /// Whether to wake the recipient's phone.
    pub urgent: bool,
}

/// A message before it is encrypted for each of the recipient's devices.
pub(crate) struct OutgoingMessage {
    pub(crate) body: OutgoingBody,
    /// This and `group_id` are only for sealed envelopes.
    pub(crate) content_hint: ContentHint,
    pub(crate) group_id: Option<Vec<u8>>,
    pub(crate) timestamp: u64,
    pub(crate) online: bool,
    pub(crate) urgent: bool,
}

pub(crate) enum OutgoingBody {
    /// An encoded [`Content`](crate::proto::Content).
    Content(Vec<u8>),
    /// Not encrypted, as the session may be what's broken.
    RetryRequest(PlaintextContent),
}

impl OutgoingMessage {
    pub(crate) fn new(
        content: &crate::proto::Content,
        timestamp: u64,
        online: bool,
    ) -> Result<Self, SignalProtocolError> {
        use crate::proto::content::Content;

        let body = match &content.content {
            Some(Content::DecryptionErrorMessage(request)) => {
                let request =
                    DecryptionErrorMessage::try_from(request.as_slice())?;
                OutgoingBody::RetryRequest(request.into())
            },
            _ => OutgoingBody::Content(content.encode_to_vec()),
        };
        Ok(Self {
            body,
            content_hint: content.content_hint(),
            group_id: content.group_id(),
            timestamp,
            online,
            urgent: content.is_urgent(),
        })
    }
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageResponse {
    pub needs_sync: bool,
}

pub type SendMessageResult = Result<SentMessage, MessageSenderError>;

#[derive(Debug, Clone)]
pub struct SentMessage {
    pub recipient: ServiceId,
    pub used_identity_key: IdentityKey,
    /// False if the access that was given got refused.
    pub unidentified: bool,
    pub needs_sync: bool,
    /// What the server said of it, if it was asked for the recipient's keys.
    pub reachability: Option<Reachability>,
}

#[derive(Clone)]
pub struct MessageSender<S> {
    identified_ws: SignalWebSocket<websocket::Identified>,
    unidentified_ws: SignalWebSocket<websocket::Unidentified>,
    service: PushService,
    cipher: ServiceCipher<S>,
    protocol_store: S,
    local_aci: Aci,
    local_pni: Pni,
    aci_identity: IdentityKeyPair,
    pni_identity: Option<IdentityKeyPair>,
    device_id: DeviceId,
}

#[derive(thiserror::Error, Debug)]
pub enum AttachmentUploadError {
    #[error("{0}")]
    ServiceError(#[from] ServiceError),

    #[error("Could not read attachment contents")]
    IoError(#[from] std::io::Error),
}

#[derive(thiserror::Error, Debug)]
pub enum MessageSenderError {
    #[error("service error: {0}")]
    ServiceError(#[from] ServiceError),

    #[error("protocol error: {0}")]
    ProtocolError(#[from] SignalProtocolError),

    #[error("invalid private key: {0}")]
    InvalidPrivateKey(#[from] CurveError),

    #[error("invalid device ID: {0}")]
    InvalidDeviceId(#[from] InvalidDeviceId),

    #[error("Failed to upload attachment {0}")]
    AttachmentUploadError(#[from] AttachmentUploadError),

    #[error("primary device can't send sync message {0:?}")]
    SendSyncMessageError(sync_message::request::Type),

    #[error("Untrusted identity key with {address:?}")]
    UntrustedIdentity { address: ServiceId },

    #[error("Exceeded maximum number of retries")]
    MaximumRetriesLimitExceeded,

    #[error("Proof of type {options:?} required")]
    ProofRequired { token: String, options: Vec<String> },

    #[error("Recipient not found: {service_id:?}")]
    NotFound { service_id: ServiceId },

    #[error("no messages were encrypted: this should not really happen and most likely implies a logic error")]
    NoMessagesToSend,
}

pub type GroupV2Id = [u8; GROUP_IDENTIFIER_LEN];

#[derive(Debug)]
pub enum ThreadIdentifier {
    Aci(Uuid),
    Group(GroupV2Id),
}

#[derive(Debug)]
pub struct EncryptedMessages {
    messages: Vec<OutgoingPushMessage>,
    used_identity_key: IdentityKey,
}

impl<S> MessageSender<S>
where
    S: ProtocolStore + SenderKeyStore + SessionStoreExt + Clone,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identified_ws: SignalWebSocket<websocket::Identified>,
        unidentified_ws: SignalWebSocket<websocket::Unidentified>,
        service: PushService,
        cipher: ServiceCipher<S>,
        protocol_store: S,
        local_aci: impl Into<Aci>,
        local_pni: impl Into<Pni>,
        aci_identity: IdentityKeyPair,
        pni_identity: Option<IdentityKeyPair>,
        device_id: DeviceId,
    ) -> Self {
        MessageSender {
            service,
            identified_ws,
            unidentified_ws,
            cipher,
            protocol_store,
            local_aci: local_aci.into(),
            local_pni: local_pni.into(),
            aci_identity,
            pni_identity,
            device_id,
        }
    }

    /// Encrypts and uploads an attachment, and returns `described` with where
    /// it is and how to open it
    ///
    /// Contents are accepted as an owned, plain text Vec, because encryption happens in-place.
    #[tracing::instrument(skip(self, contents, csprng), fields(size = contents.len()))]
    pub async fn upload_attachment<R: Rng + CryptoRng>(
        &mut self,
        described: AttachmentPointer,
        mut contents: Vec<u8>,
        csprng: &mut R,
    ) -> Result<AttachmentPointer, AttachmentUploadError> {
        let len = contents.len();
        // Encrypt
        let (key, iv) = {
            let mut key = [0u8; 64];
            let mut iv = [0u8; 16];
            csprng.fill_bytes(&mut key);
            csprng.fill_bytes(&mut iv);
            (key, iv)
        };

        // Padded length uses an exponential bracketting thingy.
        // If you want to see how it looks:
        // https://www.wolframalpha.com/input/?i=plot+floor%281.05%5Eceil%28log_1.05%28x%29%29%29+for+x+from+0+to+5000000
        let padded_len: usize = {
            // Java:
            // return (int) Math.max(541, Math.floor(Math.pow(1.05, Math.ceil(Math.log(size) / Math.log(1.05)))))
            std::cmp::max(
                541,
                1.05f64.powf((len as f64).log(1.05).ceil()).floor() as usize,
            )
        };
        if padded_len < len {
            error!(
                "Padded len {} < len {}. Continuing with a privacy risk.",
                padded_len, len
            );
        } else {
            contents.resize(padded_len, 0);
        }

        tracing::trace_span!("encrypting attachment").in_scope(|| {
            crate::attachment_cipher::encrypt_in_place(iv, key, &mut contents)
        });

        // Request upload attributes
        // TODO: we can actually store the upload spec to be able to resume the upload later
        // if it fails or stalls (= we should at least split the API calls so clients can decide what to do)
        let attachment_upload_form = self
            .identified_ws
            .get_attachment_upload_form(contents.len() as u64)
            .instrument(tracing::trace_span!("requesting upload attributes"))
            .await?;

        let resumable_upload_url = self
            .service
            .get_attachment_resumable_upload_url(&attachment_upload_form)
            .await?;

        let attachment_digest = self
            .service
            .upload_attachment_v4(
                attachment_upload_form.cdn,
                &resumable_upload_url,
                contents.len() as u64,
                attachment_upload_form.headers,
                &mut std::io::Cursor::new(&contents),
            )
            .await?;

        Ok(AttachmentPointer {
            key: Some(key.to_vec()),
            size: Some(len as u32),
            digest: Some(attachment_digest.digest),
            upload_timestamp: Some(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .expect("unix epoch in the past")
                    .as_millis() as u64,
            ),
            cdn_number: Some(attachment_upload_form.cdn),
            attachment_identifier: Some(AttachmentIdentifier::CdnKey(
                attachment_upload_form.key,
            )),
            ..described
        })
    }

    /// Upload contact details to the CDN
    ///
    /// Returns attachment ID and the attachment digest
    #[tracing::instrument(skip(self, contacts))]
    async fn upload_contact_details<Contacts>(
        &mut self,
        contacts: Contacts,
    ) -> Result<AttachmentPointer, AttachmentUploadError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        let mut out = Vec::new();
        for contact in contacts {
            contact
                .encode_length_delimited(&mut out)
                .expect("infallible encoding");
            // XXX add avatar here
        }

        let described = AttachmentPointer {
            content_type: Some("application/octet-stream".into()),
            ..Default::default()
        };
        self.upload_attachment(described, out, &mut rng()).await
    }

    /// Return whether we have to prepare sync messages for other devices
    ///
    /// - If we are the main registered device, and there are established sub-device sessions (linked clients), return true
    /// - If we are a secondary linked device, return true
    async fn is_multi_device(&self) -> bool {
        if self.device_id == *DEFAULT_DEVICE_ID {
            self.usable_sub_devices(&self.local_aci.into())
                .await
                .is_ok_and(|s| !s.is_empty())
        } else {
            true
        }
    }

    /// The recipient's devices we can encrypt to, except their main one.
    async fn usable_sub_devices(
        &self,
        recipient: &ServiceId,
    ) -> Result<Vec<DeviceId>, SignalProtocolError> {
        let mut usable = vec![];
        for device_id in self
            .protocol_store
            .get_sub_device_sessions(recipient)
            .await?
        {
            let address = recipient.to_protocol_address(device_id);
            if self.protocol_store.has_usable_session(&address).await? {
                usable.push(device_id);
            }
        }
        Ok(usable)
    }

    /// Send a message `content` to a single `recipient`.
    #[tracing::instrument(
        skip(self, unidentified_access, message),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_message(
        &mut self,
        recipient: &ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
    ) -> SendMessageResult {
        let content_body = message.into();
        let message_to_self = recipient == &self.local_aci;
        let sync_message =
            matches!(content_body, ContentBody::SynchronizeMessage(..));
        let is_multi_device = self.is_multi_device().await;

        // only send a sync message when sending to self and skip the rest of the process
        if message_to_self && is_multi_device && !sync_message {
            debug!("sending note to self");
            if let Some(sync_message) = sent_transcript(
                Some(recipient),
                content_body.into_proto(),
                timestamp,
                [],
            ) {
                return self
                    .try_send_message(
                        *recipient,
                        None,
                        &sync_message,
                        timestamp,
                        include_pni_signature,
                        online,
                    )
                    .await;
            } else {
                error!("could not create sync message from message to self");
                return SendMessageResult::Err(
                    MessageSenderError::NoMessagesToSend,
                );
            }
        }

        // sync messages are never sent as unidentified (reasons unclear), see: https://github.com/signalapp/Signal-Android/blob/main/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceMessageSender.java#L779
        if sync_message {
            unidentified_access.take();
        }

        // try to send the original message to all the recipient's devices
        let result = self
            .try_send_message(
                *recipient,
                unidentified_access,
                &content_body,
                timestamp,
                include_pni_signature,
                online,
            )
            .await;

        let needs_sync = match &result {
            Ok(SentMessage { needs_sync, .. }) => *needs_sync,
            _ => false,
        };

        if needs_sync || is_multi_device {
            if sync_message {
                debug!("sending multi-device sync message");
                self.try_send_message(
                    self.local_aci.into(),
                    None,
                    &content_body,
                    timestamp,
                    false,
                    false,
                )
                .await?;
            } else {
                self.send_transcript(
                    Some(recipient),
                    content_body,
                    timestamp,
                    std::slice::from_ref(&result),
                )
                .await;
            }
        }

        result
    }

    /// Send a message to the recipients in a group.
    ///
    /// Recipients are a list of tuples, each containing:
    /// - The recipient's address
    /// - The recipient's unidentified access
    /// - Whether the recipient requires a PNI signature
    #[tracing::instrument(
        skip(self, recipients, message),
        fields(recipients = recipients.as_ref().len()),
    )]
    pub async fn send_message_to_group(
        &mut self,
        recipients: impl AsRef<[(ServiceId, Option<UnidentifiedAccess>, bool)]>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        online: bool,
    ) -> Vec<SendMessageResult> {
        let content_body: ContentBody = message.into();
        let mut results = vec![];

        let mut needs_sync_in_results = false;

        for (recipient, unidentified_access, include_pni_signature) in
            recipients.as_ref()
        {
            let result = self
                .try_send_message(
                    *recipient,
                    unidentified_access.as_ref(),
                    &content_body,
                    timestamp,
                    *include_pni_signature,
                    online,
                )
                .await;

            match result {
                Ok(SentMessage { needs_sync, .. }) if needs_sync => {
                    needs_sync_in_results = true;
                },
                _ => (),
            };

            results.push(result);
        }

        // we only need to send a synchronization message once
        if needs_sync_in_results || self.is_multi_device().await {
            self.send_transcript(None, content_body, timestamp, &results)
                .await;
        }

        results
    }

    /// Tell our other devices what we sent. If that fails, the message still
    /// went out, so it's no error of the message.
    async fn send_transcript(
        &mut self,
        recipient: Option<&ServiceId>,
        content_body: ContentBody,
        timestamp: u64,
        results: &[SendMessageResult],
    ) {
        if nobody_got_it(recipient, results) {
            return;
        }
        let Some(transcript) = sent_transcript(
            recipient,
            content_body.into_proto(),
            timestamp,
            results.iter().flatten(),
        ) else {
            return;
        };
        debug!("sending multi-device sync message");
        if let Err(error) = self
            .try_send_message(
                self.local_aci.into(),
                None,
                &transcript,
                timestamp,
                false, // XXX: maybe the sync device does want a PNI signature?
                false,
            )
            .await
        {
            error!(%error, "failed to send a synchronization message");
        }
    }

    /// Send `content` to a recipient and nobody else: our own devices get no
    /// copy, which [`sent_transcript`] makes.
    ///
    /// The retry request of a
    /// [`DecryptionFailure`](crate::cipher::DecryptionFailure) goes to its
    /// sender, who answers with what they sent then, and with the `timestamp`
    /// it had.
    #[tracing::instrument(
        skip(self, unidentified_access, content),
        fields(recipient = recipient.service_id_string(), unidentified_access = unidentified_access.is_some()),
    )]
    pub async fn send_content(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        content: &crate::proto::Content,
        timestamp: u64,
        online: bool,
    ) -> SendMessageResult {
        self.try_send(
            *recipient,
            unidentified_access,
            &OutgoingMessage::new(content, timestamp, online)?,
        )
        .await
    }

    /// Send a message (`content`) to an address (`recipient`).
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content_body, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn try_send_message(
        &mut self,
        recipient: ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        content_body: &ContentBody,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
    ) -> SendMessageResult {
        let mut content = content_body.clone().into_proto();
        if include_pni_signature {
            content.pni_signature_message = Some(self.create_pni_signature()?);
        }
        self.try_send(
            recipient,
            unidentified_access,
            &OutgoingMessage::new(&content, timestamp, online)?,
        )
        .await
    }

    async fn try_send(
        &mut self,
        recipient: ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        message: &OutgoingMessage,
    ) -> SendMessageResult {
        trace!("trying to send a message");

        // The server only accepts group send tokens for sealed sender to a PNI.
        if matches!(recipient, ServiceId::Pni(_))
            && unidentified_access.take().is_some()
        {
            tracing::warn!(
                "unidentified access given for a PNI recipient, sending unsealed"
            );
        }

        let mut reachability = None;
        for _ in 0..4u8 {
            let Some(EncryptedMessages {
                messages,
                used_identity_key,
            }) = self
                .create_encrypted_messages(
                    &recipient,
                    &mut unidentified_access,
                    &mut reachability,
                    message,
                )
                .await?
            else {
                // this can happen for example when a device is primary, without any secondaries
                // and we send a message to ourselves (which is only a SyncMessage { sent: ... })
                // addressed to self
                return Err(MessageSenderError::NoMessagesToSend);
            };

            let messages = OutgoingPushMessages {
                destination: recipient,
                timestamp: message.timestamp,
                messages,
                online: message.online,
                urgent: message.urgent,
            };

            let send = if recipient == self.local_aci {
                tracing::debug!("sending sync");
                self.identified_ws.send_sync_messages(messages).await
            } else if let Some(unidentified) = &unidentified_access {
                tracing::debug!("sending via unidentified");
                self.unidentified_ws
                    .send_messages_unidentified(messages, unidentified)
                    .await
            } else {
                tracing::debug!("sending identified");
                self.identified_ws.send_messages(messages).await
            };

            match send {
                Ok(SendMessageResponse { needs_sync }) => {
                    tracing::debug!("message sent!");
                    return Ok(SentMessage {
                        recipient,
                        used_identity_key,
                        unidentified: unidentified_access.is_some(),
                        needs_sync,
                        reachability,
                    });
                },
                Err(ServiceError::Unauthorized)
                    if unidentified_access.is_some() =>
                {
                    tracing::trace!("unauthorized error using unidentified; retry over identified");
                    unidentified_access = None;
                },
                Err(ServiceError::MismatchedDevicesException(ref m)) => {
                    tracing::debug!("{:?}", m);
                    for extra_device_id in &m.extra_devices {
                        tracing::debug!(
                            "archiving session with device {}",
                            extra_device_id
                        );
                        self.protocol_store
                            .archive_session(
                                &recipient
                                    .to_protocol_address(*extra_device_id)?,
                            )
                            .await?;
                    }

                    for missing_device_id in &m.missing_devices {
                        tracing::debug!(
                            "creating session with missing device {}",
                            missing_device_id
                        );
                        let pre_keys = self
                            .get_pre_keys(
                                &recipient,
                                Some(*missing_device_id),
                                &mut unidentified_access,
                            )
                            .await?;
                        reachability = Some(pre_keys.reachability);

                        self.cipher
                            .start_sessions(&recipient, &pre_keys.bundles)
                            .await
                            .map_err(|e| {
                                error!("failed to create session: {}", e);
                                MessageSenderError::UntrustedIdentity {
                                    address: recipient,
                                }
                            })?;
                    }
                },
                Err(ServiceError::StaleDevices(ref m)) => {
                    tracing::debug!("{:?}", m);
                    for stale_device_id in &m.stale_devices {
                        tracing::debug!(
                            "archiving session with device {}",
                            stale_device_id
                        );
                        self.protocol_store
                            .archive_session(
                                &recipient
                                    .to_protocol_address(*stale_device_id)?,
                            )
                            .await?;
                    }
                },
                Err(ServiceError::ProofRequiredError(ref p)) => {
                    return Err(MessageSenderError::ProofRequired {
                        token: p.token.clone(),
                        options: p.options.clone(),
                    });
                },
                Err(ServiceError::UnregisteredRecipient) => {
                    tracing::debug!(?recipient, "recipient is not registered");
                    return Err(MessageSenderError::NotFound {
                        service_id: recipient,
                    });
                },
                Err(e) => {
                    tracing::debug!(
                        "Default error handler for ws.send_messages: {}",
                        e
                    );
                    return Err(MessageSenderError::ServiceError(e));
                },
            }
        }

        Err(MessageSenderError::MaximumRetriesLimitExceeded)
    }

    /// Upload contact details to the CDN and send a sync message
    #[tracing::instrument(
        skip(self, unidentified_access, contacts, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_contact_details<Contacts>(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<UnidentifiedAccess>,
        // XXX It may be interesting to use an intermediary type,
        //     instead of ContactDetails directly,
        //     because it allows us to add the avatar content.
        contacts: Contacts,
        online: bool,
        complete: bool,
    ) -> Result<(), MessageSenderError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        let ptr = self.upload_contact_details(contacts).await?;

        let msg = SyncMessage {
            content: Some(crate::proto::sync_message::Content::Contacts(
                sync_message::Contacts {
                    blob: Some(ptr),
                    complete: Some(complete),
                },
            )),
            ..SyncMessage::with_padding(&mut rng())
        };

        self.send_sync_message(msg).await?;

        Ok(())
    }

    /// Send `MessageRequestResponse` synchronization message with either a recipient ACI or a GroupV2 ID
    #[tracing::instrument(skip(self), fields(recipient = recipient.service_id_string()))]
    pub async fn send_message_request_response(
        &mut self,
        recipient: &ServiceId,
        thread: &ThreadIdentifier,
        action: message_request_response::Type,
    ) -> Result<(), MessageSenderError> {
        let message_request_response = match thread {
            ThreadIdentifier::Aci(aci) => {
                tracing::debug!(
                    "sending message request response {:?} for recipient {:?}",
                    action,
                    aci
                );
                MessageRequestResponse {
                    thread_aci: Some(aci.to_string()),
                    thread_aci_binary: Some(aci.into_bytes().to_vec()),
                    group_id: None,
                    r#type: Some(action.into()),
                }
            },
            ThreadIdentifier::Group(id) => {
                tracing::debug!(
                    "sending message request response {:?} for group {:?}",
                    action,
                    id
                );
                MessageRequestResponse {
                    thread_aci: None,
                    thread_aci_binary: None,
                    group_id: Some(id.to_vec()),
                    r#type: Some(action.into()),
                }
            },
        };

        let msg = SyncMessage {
            content: Some(
                crate::proto::sync_message::Content::MessageRequestResponse(
                    message_request_response,
                ),
            ),
            ..SyncMessage::with_padding(&mut rng())
        };

        let ts = Utc::now().timestamp_millis() as u64;
        self.send_message(recipient, None, msg, ts, false, false)
            .await?;

        Ok(())
    }

    /// Send a `SyncMessage` to own devices, if any.
    pub async fn send_sync_message(
        &mut self,
        sync: impl Into<SyncMessage>,
    ) -> Result<(), MessageSenderError> {
        if self.is_multi_device().await {
            let content = sync.into().into();
            let timestamp = Utc::now().timestamp_millis() as u64;
            debug!("sending multi-device sync message");
            self.try_send_message(
                self.local_aci.into(),
                None,
                &content,
                timestamp,
                false,
                false,
            )
            .await?;
        }
        Ok(())
    }

    /// Send a `SyncMessage` request message
    #[tracing::instrument(skip(self))]
    pub async fn send_sync_message_request(
        &mut self,
        recipient: &ServiceId,
        request_type: sync_message::request::Type,
    ) -> Result<(), MessageSenderError> {
        if self.device_id == *DEFAULT_DEVICE_ID {
            return Err(MessageSenderError::SendSyncMessageError(request_type));
        }

        let msg = SyncMessage {
            content: Some(crate::proto::sync_message::Content::Request(
                sync_message::Request {
                    r#type: Some(request_type.into()),
                },
            )),
            ..SyncMessage::with_padding(&mut rng())
        };
        self.send_sync_message(msg).await?;

        Ok(())
    }

    #[tracing::instrument(level = "trace", skip(self))]
    fn create_pni_signature(
        &mut self,
    ) -> Result<crate::proto::PniSignatureMessage, MessageSenderError> {
        let mut rng = rng();
        let signature = self
            .pni_identity
            .expect("PNI key set when PNI signature requested")
            .sign_alternate_identity(
                self.aci_identity.identity_key(),
                &mut rng,
            )?;
        Ok(crate::proto::PniSignatureMessage {
            pni: Some(self.local_pni.service_id_binary()),
            signature: Some(signature.into()),
        })
    }

    /// Asks without our login if there's access for that. If it's refused,
    /// `access` becomes None, so that the message goes out with the login too.
    async fn get_pre_keys(
        &mut self,
        recipient: &ServiceId,
        device_id: Option<DeviceId>,
        access: &mut Option<&UnidentifiedAccess>,
    ) -> Result<PreKeys, ServiceError> {
        if let Some(UnidentifiedAccess {
            access: granted, ..
        }) = access
        {
            match self
                .unidentified_ws
                .get_pre_keys(recipient, device_id, granted)
                .await
            {
                Err(ServiceError::Unauthorized) => *access = None,
                answer => return answer,
            }
        }
        self.identified_ws.get_pre_keys(recipient, device_id).await
    }

    // Equivalent with `getEncryptedMessages`
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, reachability, message),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn create_encrypted_messages(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: &mut Option<&UnidentifiedAccess>,
        reachability: &mut Option<Reachability>,
        message: &OutgoingMessage,
    ) -> Result<Option<EncryptedMessages>, MessageSenderError> {
        let main_address = recipient.to_protocol_address(*DEFAULT_DEVICE_ID);
        let to_ourselves =
            recipient == &self.local_aci || recipient == &self.local_pni;
        let main_is_us = to_ourselves && self.device_id == *DEFAULT_DEVICE_ID;

        if !main_is_us
            && !self
                .protocol_store
                .has_usable_session(&main_address)
                .await?
        {
            info!("establishing new sessions with {}", main_address.name());
            // The answer has the keys of all their devices.
            let pre_keys = match self
                .get_pre_keys(recipient, None, unidentified_access)
                .await
            {
                Ok(pre_keys) => pre_keys,
                Err(ServiceError::NotFoundError) => {
                    return Err(MessageSenderError::NotFound {
                        service_id: *recipient,
                    });
                },
                Err(e) => return Err(e.into()),
            };
            *reachability = Some(pre_keys.reachability);
            self.cipher
                .start_sessions(recipient, &pre_keys.bundles)
                .await?;
        }

        let mut devices = self.usable_sub_devices(recipient).await?;
        // always send to the primary device no matter what
        devices.push(*DEFAULT_DEVICE_ID);
        // never try to send messages to the sender device
        if to_ourselves {
            devices.retain(|device_id| *device_id != self.device_id);
        }

        let mut messages = Vec::with_capacity(devices.len());
        for device_id in devices {
            trace!("sending message to device {}", device_id);
            let encrypted = self
                .cipher
                .encrypt(
                    &recipient.to_protocol_address(device_id),
                    unidentified_access.map(|access| &access.certificate),
                    message,
                    &mut rng(),
                )
                .instrument(tracing::trace_span!("encrypting message"))
                .await?;
            messages.push(encrypted);
        }

        if messages.is_empty() {
            Ok(None)
        } else {
            Ok(Some(EncryptedMessages {
                messages,
                used_identity_key: self
                    .protocol_store
                    .get_identity(
                        &recipient.to_protocol_address(*DEFAULT_DEVICE_ID),
                    )
                    .await?
                    .ok_or(MessageSenderError::UntrustedIdentity {
                        address: *recipient,
                    })?,
            }))
        }
    }
}

/// Whether a message reached nobody, though somebody was to get it. Without any
/// `results` nobody was, as with a note to self or a group with only us in it.
fn nobody_got_it(
    recipient: Option<&ServiceId>,
    results: &[SendMessageResult],
) -> bool {
    // A group's members who left Signal don't count, as in Signal's apps.
    let failed = |result: &SendMessageResult| match result {
        Err(MessageSenderError::NotFound { .. }) => recipient.is_some(),
        result => result.is_err(),
    };
    !results.iter().any(Result::is_ok) && results.iter().any(failed)
}

/// What tells our other devices of a message we just sent, to a group if there's
/// no `recipient`. None if it is of a kind they don't need.
///
/// `reached` is everyone who got it.
pub fn sent_transcript<'a>(
    recipient: Option<&ServiceId>,
    content: crate::proto::Content,
    timestamp: u64,
    reached: impl IntoIterator<Item = &'a SentMessage>,
) -> Option<ContentBody> {
    use crate::proto::content::Content;
    use sync_message::sent::UnidentifiedDeliveryStatus;

    let (message, edit_message) = match content.content {
        Some(Content::DataMessage(message)) => (Some(message), None),
        Some(Content::EditMessage(edit)) => (None, Some(edit)),
        _ => {
            tracing::trace!("not syncing to self");
            return None;
        },
    };
    let delivery_status = |sent: &SentMessage| {
        let is_pni = matches!(sent.recipient, ServiceId::Pni(_));
        UnidentifiedDeliveryStatus {
            destination_service_id: Some(sent.recipient.service_id_string()),
            destination_service_id_binary: Some(
                sent.recipient.service_id_binary(),
            ),
            unidentified: Some(sent.unidentified),
            destination_pni_identity_key: is_pni
                .then(|| sent.used_identity_key.serialize().into()),
        }
    };
    let sent = sync_message::Sent {
        destination_service_id: recipient.map(ServiceId::service_id_string),
        destination_service_id_binary: recipient
            .map(ServiceId::service_id_binary),
        timestamp: Some(timestamp),
        message,
        edit_message,
        // If it disappears, its time starts now on all our devices.
        expiration_start_timestamp: Some(Utc::now().timestamp_millis() as u64),
        unidentified_status: reached.into_iter().map(delivery_status).collect(),
        ..Default::default()
    };
    Some(SyncMessage::from(sent).into())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use bytes::Bytes;
    use libsignal_net_grpc::proto::chat::{
        common::{EcSignedPreKey, KemSignedPreKey},
        errors::FailedUnidentifiedAuthorization,
        keys::{
            get_pre_keys_anonymous_response, get_pre_keys_response,
            AccountPreKeyBundles, DevicePreKeyBundle,
            GetPreKeysAnonymousResponse, GetPreKeysResponse,
        },
        messages::{
            send_message_authenticated_sender_response, send_message_response,
            SendMessageAuthenticatedSenderResponse, SendMessageResponse,
        },
    };
    use libsignal_protocol::IdentityKeyStore;
    use tokio::{net::TcpListener, task::LocalSet};
    use tonic::codegen::http::{HeaderMap, HeaderValue, Response};

    use super::*;
    use crate::{
        configuration::{ServiceConfiguration, SignalServers},
        grpc::GrpcChannels,
        test_people::Person,
        unidentified_access::Access,
        websocket::tests::connect_with,
    };

    const KEYS: (&str, bool) = ("GetPreKeys", false);
    const KEYS_WITH_LOGIN: (&str, bool) = ("GetPreKeys", true);
    const SEND: (&str, bool) = ("SendSingleRecipientMessage", false);
    const SEND_WITH_LOGIN: (&str, bool) = ("SendMessage", true);

    /// Signal's server as far as sending to one person needs it.
    struct Server {
        /// Whose keys it gives out.
        keys: AccountPreKeyBundles,
        /// The calls that it takes the access key for.
        opens: Vec<&'static str>,
        /// The calls so far, and whether each had our login.
        calls: RefCell<Vec<(String, bool)>>,
    }

    impl Server {
        fn of(person: &Person, opens: &[&'static str]) -> Self {
            let bundle = &person.bundle;
            let device = DevicePreKeyBundle {
                ec_signed_pre_key: Some(EcSignedPreKey {
                    key_id: u32::from(bundle.signed_pre_key_id().unwrap())
                        as i32,
                    public_key: bundle
                        .signed_pre_key_public()
                        .unwrap()
                        .serialize()
                        .to_vec(),
                    signature: bundle
                        .signed_pre_key_signature()
                        .unwrap()
                        .to_vec(),
                }),
                ec_one_time_pre_key: None,
                kem_pre_key: Some(KemSignedPreKey {
                    key_id: u32::from(bundle.kyber_pre_key_id().unwrap())
                        as i32,
                    public_key: bundle
                        .kyber_pre_key_public()
                        .unwrap()
                        .serialize()
                        .to_vec(),
                    signature: bundle
                        .kyber_pre_key_signature()
                        .unwrap()
                        .to_vec(),
                }),
                registration_id: bundle.registration_id().unwrap(),
            };
            let identity = bundle.identity_key().unwrap();
            Self {
                keys: AccountPreKeyBundles {
                    identity_key: identity.serialize().to_vec(),
                    device_pre_keys: [(1, device)].into(),
                    unrestricted_unidentified_access: true,
                    unidentified_access_key_fingerprint: Vec::new(),
                },
                opens: opens.to_vec(),
                calls: RefCell::default(),
            }
        }

        fn answer(&self, call: &str, with_login: bool) -> Vec<u8> {
            self.calls.borrow_mut().push((call.to_owned(), with_login));
            let refused = FailedUnidentifiedAuthorization::default;
            let opens = self.opens.contains(&call);
            match (call, with_login) {
                KEYS => {
                    use get_pre_keys_anonymous_response::Response;
                    let response = if opens {
                        Response::PreKeys(self.keys.clone())
                    } else {
                        Response::FailedUnidentifiedAuthorization(refused())
                    };
                    let response = Some(response);
                    GetPreKeysAnonymousResponse { response }.encode_to_vec()
                },
                KEYS_WITH_LOGIN => {
                    use get_pre_keys_response::Response;
                    let response = Some(Response::PreKeys(self.keys.clone()));
                    GetPreKeysResponse { response }.encode_to_vec()
                },
                SEND => {
                    use send_message_response::Response;
                    let response = if opens {
                        Response::Success(())
                    } else {
                        Response::FailedUnidentifiedAuthorization(refused())
                    };
                    let response = Some(response);
                    SendMessageResponse { response }.encode_to_vec()
                },
                SEND_WITH_LOGIN => {
                    use send_message_authenticated_sender_response::Response;
                    let response = Some(Response::Success(()));
                    SendMessageAuthenticatedSenderResponse { response }
                        .encode_to_vec()
                },
                call => panic!("unexpected call: {call:?}"),
            }
        }

        async fn run(self: Rc<Self>, listener: TcpListener) {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let server = self.clone();
                tokio::task::spawn_local(async move {
                    let mut calls =
                        h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((request, mut respond))) =
                        calls.accept().await
                    {
                        let with_login =
                            request.headers().contains_key("authorization");
                        let call = request.uri().path().rsplit('/').next();
                        let answer = server.answer(call.unwrap(), with_login);
                        let mut frame = vec![0];
                        frame.extend((answer.len() as u32).to_be_bytes());
                        frame.extend(answer);
                        let head = Response::builder()
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut body =
                            respond.send_response(head, false).unwrap();
                        body.send_data(Bytes::from(frame), false).unwrap();
                        let done = HeaderValue::from_static("0");
                        body.send_trailers(HeaderMap::from_iter([(
                            "grpc-status".parse().unwrap(),
                            done,
                        )]))
                        .unwrap();
                    }
                });
            }
        }
    }

    /// Send Bob, whom we have no session with, a message, and then another.
    /// Returns how the first went and which calls it took, and the calls for
    /// the second.
    async fn write_to_bob(
        access: Option<Access>,
        opens: &[&'static str],
    ) -> (SentMessage, Vec<(String, bool)>, Vec<(String, bool)>) {
        let (alice, bob) = (Person::new().await, Person::new().await);
        let server = Rc::new(Server::of(&bob, opens));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = ServiceConfiguration::from(SignalServers::Staging);
        cfg.grpc_url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::task::spawn_local(server.clone().run(listener));

        let service = PushService::new(SignalServers::Staging, None, "test");
        let login = HttpAuth {
            username: "us".into(),
            password: "secret".into(),
        };
        let channels = |login| GrpcChannels::new(&cfg, login, "test").unwrap();
        let (identified_ws, _server) =
            connect_with(channels(Some(&login))).await;
        let (unidentified_ws, _server) = connect_with(channels(None)).await;
        let identity = alice.store.get_identity_key_pair().await.unwrap();
        let mut sender = MessageSender::new(
            identified_ws,
            unidentified_ws,
            service,
            alice.cipher.clone(),
            alice.store.clone(),
            Aci::try_from(alice.service_id()).unwrap(),
            Pni::from(Uuid::from_u128(1)),
            identity,
            None,
            *DEFAULT_DEVICE_ID,
        );

        let access = access.map(|access| UnidentifiedAccess {
            access,
            certificate: alice.certificate(),
        });
        let mut send = async || {
            let content = ContentBody::from(crate::proto::DataMessage {
                body: Some("hello".into()),
                ..Default::default()
            });
            let sent = sender
                .send_content(
                    &bob.service_id(),
                    access.as_ref(),
                    &content.into_proto(),
                    1,
                    false,
                )
                .await
                .unwrap();
            (sent, server.calls.take())
        };
        let (sent, calls) = send().await;
        (sent, calls, send().await.1)
    }

    fn named(calls: &[(&str, bool)]) -> Vec<(String, bool)> {
        calls
            .iter()
            .map(|(call, with_login)| (call.to_string(), *with_login))
            .collect()
    }

    #[tokio::test]
    async fn keys_and_messages_go_without_our_login_until_that_is_refused() {
        let key = Access::Key([7; 16]);
        let all = ["GetPreKeys", "SendSingleRecipientMessage"];
        for (access, opens, unidentified, first, second) in [
            (Some(key), &all[..], true, &[KEYS, SEND][..], &[SEND][..]),
            (
                Some(Access::Unrestricted),
                &all,
                true,
                &[KEYS, SEND],
                &[SEND],
            ),
            // Once the keys are refused, the message isn't even tried so.
            (
                Some(key),
                &[],
                false,
                &[KEYS, KEYS_WITH_LOGIN, SEND_WITH_LOGIN],
                &[SEND, SEND_WITH_LOGIN],
            ),
            (
                Some(key),
                &all[..1],
                false,
                &[KEYS, SEND, SEND_WITH_LOGIN],
                &[SEND, SEND_WITH_LOGIN],
            ),
            (
                None,
                &all,
                false,
                &[KEYS_WITH_LOGIN, SEND_WITH_LOGIN],
                &[SEND_WITH_LOGIN],
            ),
        ] {
            let write = write_to_bob(access, opens);
            let (sent, calls, more) = LocalSet::new().run_until(write).await;
            assert_eq!(sent.unidentified, unidentified);
            assert!(sent.reachability.unwrap().unrestricted);
            assert_eq!(calls, named(first), "{access:?} opens {opens:?}");
            assert_eq!(more, named(second), "{access:?} opens {opens:?}");
        }
    }

    fn sent() -> SendMessageResult {
        let identity = IdentityKeyPair::generate(&mut rng());
        Ok(SentMessage {
            recipient: Aci::from(Uuid::from_u128(1)).into(),
            used_identity_key: *identity.identity_key(),
            unidentified: true,
            needs_sync: false,
            reachability: None,
        })
    }

    fn failed() -> SendMessageResult {
        Err(MessageSenderError::MaximumRetriesLimitExceeded)
    }

    #[test]
    fn our_devices_hear_only_of_messages_that_went_out() {
        let person = ServiceId::from(Aci::from(Uuid::from_u128(2)));
        let left = || Err(MessageSenderError::NotFound { service_id: person });
        assert!(nobody_got_it(None, &[failed()]));
        assert!(nobody_got_it(None, &[left(), failed()]));
        assert!(!nobody_got_it(None, &[failed(), sent()]));
        // Only us in the group, and only us left in it.
        assert!(!nobody_got_it(None, &[]));
        assert!(!nobody_got_it(None, &[left()]));
        assert!(nobody_got_it(Some(&person), &[left()]));
    }
}
