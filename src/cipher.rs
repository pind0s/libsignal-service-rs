use std::{convert::TryFrom, fmt, time::SystemTime};

use aes::cipher::block_padding::{Iso7816, Padding};
use base64::prelude::*;
use libsignal_core::ServiceIdKind;
use libsignal_protocol::{
    group_decrypt, message_decrypt_prekey, message_decrypt_signal,
    message_encrypt, process_prekey_bundle,
    process_sender_key_distribution_message, sealed_sender_decrypt_to_usmc,
    sealed_sender_encrypt_from_usmc, CiphertextMessage, CiphertextMessageType,
    ContentHint, DecryptionErrorMessage, DeviceId, PlaintextContent, Pni,
    PreKeyBundle, PreKeySignalMessage, ProtocolAddress, ProtocolStore,
    PublicKey, SenderCertificate, SenderKeyDistributionMessage, SenderKeyStore,
    ServiceId, SessionNotFound, SessionStore, SessionUsabilityRequirements,
    SignalMessage, SignalProtocolError, Timestamp,
    UnidentifiedSenderMessageContent,
};
use prost::Message;
use rand::{rng, CryptoRng, Rng};

use crate::{
    content::{Content, Metadata},
    envelope::Envelope,
    proto::PniSignatureMessage,
    push_service::{ServiceError, DEFAULT_DEVICE_ID},
    sender::{OutgoingBody, OutgoingMessage, OutgoingPushMessage},
    session_store::SessionStoreExt,
    utils::BASE64_RELAXED,
    ServiceIdExt,
};

/// Decrypts incoming messages and encrypts outgoing messages.
///
/// Equivalent of SignalServiceCipher in Java.
#[derive(Clone)]
pub struct ServiceCipher<S> {
    protocol_store: S,
    trust_roots: Vec<PublicKey>,
    local_address: ProtocolAddress,
}

impl<S> fmt::Debug for ServiceCipher<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCipher")
            .field("protocol_store", &"...")
            .field("trust_root", &"...")
            .field("local_address", &self.local_address)
            .finish()
    }
}

fn debug_envelope(envelope: &Envelope) -> String {
    if envelope.content.is_none() {
        "Envelope { empty }".to_string()
    } else {
        format!(
            "Envelope {{ \
                 source_address: {:?}, \
                 source_device: {:?}, \
                 server_guid: {:?}, \
                 client_timestamp: {:?}, \
                 content: {} bytes, \
             }}",
            envelope.parse_source_service_id(),
            envelope.source_device_id(),
            envelope.server_guid(),
            envelope.client_timestamp(),
            envelope.content().len(),
        )
    }
}

impl<S> ServiceCipher<S>
where
    S: ProtocolStore + SenderKeyStore + SessionStoreExt + Clone,
{
    pub fn new(
        protocol_store: S,
        trust_roots: Vec<PublicKey>,
        local_address: ProtocolAddress,
    ) -> Self {
        Self {
            protocol_store,
            trust_roots,
            local_address,
        }
    }

    /// Opens ("decrypts") an envelope.
    ///
    /// Envelopes may be empty, in which case this method returns `Ok(None)`
    ///
    /// # PNI signature side-cars
    ///
    /// A side-car is verified during decryption and, when valid, its
    /// PNI is exposed as `Metadata::pni_verified`. A side-car on a message with
    /// no `content` is discarded, with a `tracing::warn!`; upstream Signal
    /// clients only ever attach a side-car alongside `content`, so this path is
    /// unreachable in practice, and wiring it through would change this method's
    /// return type.
    ///
    /// **NOTE**: must process `Metadata::pni_verified` to confirm the sender's
    /// PNI, not the raw side-car message.
    #[tracing::instrument(skip(envelope, csprng), fields(envelope = debug_envelope(&envelope)))]
    pub async fn open_envelope<R: Rng + CryptoRng>(
        &mut self,
        envelope: Envelope,
        csprng: &mut R,
    ) -> Result<Option<Content>, ServiceError> {
        let local_service: ServiceId =
            ServiceId::parse_from_service_id_string(self.local_address.name())
                .expect("valid protocol address name");

        if envelope.content.is_some() {
            let plaintext = self.decrypt(&envelope, csprng).await?;
            let was_plaintext = plaintext.metadata.was_plaintext;

            tracing::Span::current()
                .record("envelope_metadata", plaintext.metadata.to_string());

            // Ingest side-car messages *before* processing content (which possibly triggers an early `return Ok(None)`)

            if let Some(bytes) =
                &plaintext.message.sender_key_distribution_message
            {
                let skdm = SenderKeyDistributionMessage::try_from(&bytes[..])?;
                let sender = plaintext.metadata.protocol_address()?;
                process_sender_key_distribution_message(
                    &sender,
                    &skdm,
                    &mut self.protocol_store,
                )
                .await?;
                tracing::info!(
                    distribution_id = %skdm.distribution_id()?,
                    sender = %sender,
                    "applied sender key distribution message"
                );
            }

            let Some(content) = &plaintext.message.content else {
                // Cheap-out: post-decrypt side-ops are not propagated alongside the
                // Option<Content>, so a content-less message drops its sidecar here.
                // TODO: return a Vec<DecryptPostOp> next to the Option<Content>.
                if let Some(pni) = plaintext.metadata.pni_verified {
                    tracing::warn!(
                        ?pni,
                        "dropped verified PNI signature: content-less message"
                    );
                }
                tracing::warn!("empty decrypted content");
                return Ok(None);
            };

            // Now, process actual content, *after* side-car messages such as SKDM or PNI
            // signatures.

            // Sanity test: if the envelope was plaintext, the message should *only* be a
            // decryption failure error
            if was_plaintext {
                let crate::proto::content::Content::DecryptionErrorMessage(dme) =
                    content
                else {
                    tracing::error!(
                        ?envelope,
                        "Received a plaintext envelope with a non-decryption error message."
                    );
                    return Ok(None);
                };
                tracing::warn!(
                    ?envelope,
                    len = dme.len(),
                    "Received a decryption error message."
                );
            }

            // Filter out SyncMessages that don't come from our own ACI.
            if matches!(content, crate::proto::content::Content::SyncMessage(_))
                && (plaintext.metadata.sender.aci() != local_service.aci()
                    || local_service.kind() == ServiceIdKind::Pni)
            {
                tracing::warn!("Source is not ourself.");
                return Ok(None);
            }

            let content =
                Content::from_proto(plaintext.message, plaintext.metadata);
            Ok(Some(content?))
        } else {
            Ok(None)
        }
    }

    /// Verify a `PniSignatureMessage` sidecar against the sender's stored identity keys.
    async fn verify_pni_signature(
        &self,
        sender: ServiceId,
        sender_device: DeviceId,
        pni_signature: &PniSignatureMessage,
    ) -> Option<Pni> {
        let Some(sender_aci) = sender.aci() else {
            tracing::warn!("ignoring PNI signature: source is not an ACI");
            return None;
        };

        let Some(pni) =
            Pni::parse_from_service_id_binary(pni_signature.pni.as_deref()?)
        else {
            tracing::warn!("ignoring PNI signature: unparseable PNI");
            return None;
        };
        let signature = pni_signature.signature.as_deref()?;

        let aci_address = sender_aci.to_protocol_address(sender_device).ok()?;
        let aci_identity = self
            .protocol_store
            .get_identity(&aci_address)
            .await
            .ok()
            .flatten()?;

        let pni_address = pni.to_protocol_address(sender_device).ok()?;
        let pni_identity =
            match self.protocol_store.get_identity(&pni_address).await {
                Ok(Some(id)) => id,
                _ => {
                    if sender_device == *DEFAULT_DEVICE_ID {
                        tracing::warn!(
                            "ignoring PNI signature: no PNI identity known"
                        );
                        return None;
                    }
                    // The PNI identity is recorded under the primary device.
                    let primary =
                        pni.to_protocol_address(*DEFAULT_DEVICE_ID).ok()?;
                    match self.protocol_store.get_identity(&primary).await {
                        Ok(Some(id)) => id,
                        _ => {
                            tracing::warn!(
                                "ignoring PNI signature: no PNI identity known"
                            );
                            return None;
                        },
                    }
                },
            };

        let verified = pni_identity
            .verify_alternate_identity(&aci_identity, signature)
            .inspect_err(|e| {
                tracing::warn!(?e, "PNI signature verification error");
            })
            .ok()?;

        if verified {
            tracing::info!(
                aci = %sender_aci.service_id_string(),
                pni = %pni.service_id_string(),
                "verified PNI signature"
            );
            Some(pni)
        } else {
            tracing::warn!(
                aci = %sender_aci.service_id_string(),
                pni = %pni.service_id_string(),
                "invalid PNI signature"
            );
            None
        }
    }

    /// Equivalent of decrypt(Envelope, ciphertext)
    ///
    /// Triage of legacy messages happens inside this method, as opposed to the
    /// Java implementation, because it makes the borrow checker and the
    /// author happier.
    #[tracing::instrument(skip(envelope, csprng), fields(envelope = debug_envelope(envelope)))]
    async fn decrypt<R: Rng + CryptoRng>(
        &mut self,
        envelope: &Envelope,
        csprng: &mut R,
    ) -> Result<Plaintext, ServiceError> {
        let local_service: ServiceId =
            ServiceId::parse_from_service_id_string(self.local_address.name())
                .expect("valid protocol address name");

        let ciphertext = if let Some(msg) = envelope.content.as_ref() {
            msg
        } else {
            return Err(ServiceError::InvalidFrame {
                reason:
                    "envelope should have either a legacy message or content.",
            });
        };

        let server_guid = envelope.parse_server_guid();

        let Some(destination_service_id) =
            envelope.parse_destination_service_id()
        else {
            tracing::warn!(
                "missing destination service id; ignoring invalid message."
            );
            return Err(ServiceError::InvalidFrame {
                reason: "missing destination service id",
            });
        };

        if destination_service_id != local_service {
            tracing::warn!(
                "mismatching destination service id; ignoring invalid message."
            );
            return Err(ServiceError::InvalidFrame {
                reason: "mismatch destination service id",
            });
        }

        let source_service_id = envelope.parse_source_service_id();

        if destination_service_id.kind() == ServiceIdKind::Pni
            && source_service_id.is_none()
        {
            tracing::warn!("received sealed sender message to our PNI; ignoring invalid message");
            return Err(ServiceError::InvalidFrame {
                reason: "sealed sender received on our PNI",
            });
        }

        // TODO: let chain in edition 2024
        if let Some(source_service_id) = source_service_id {
            if source_service_id.kind() == ServiceIdKind::Pni
                && envelope.r#type() != Type::ServerDeliveryReceipt
            {
                tracing::warn!("got a message from a PNI that was not a ServerDeliveryReceipt; ignoring invalid message");
                return Err(ServiceError::InvalidFrame {
                    reason: "PNI received a non-ServerDeliveryReceipt",
                });
            }
        }

        // Extract both kinds of timestamps.
        // Note that we do not `?` here, but rather only later, in case we ever have a branch which
        // is not concerned with envelope metadata.
        let client_timestamp = chrono::DateTime::from_timestamp_millis(
            envelope.client_timestamp() as i64,
        )
        .ok_or(ServiceError::InvalidFrame {
            reason: "unparseable timestamp",
        });
        let server_timestamp = chrono::DateTime::from_timestamp_millis(
            envelope.server_timestamp() as i64,
        )
        .ok_or(ServiceError::InvalidFrame {
            reason: "unparseable server timestamp",
        });

        use crate::proto::envelope::Type;
        let unidentified_sender = envelope.r#type() == Type::UnidentifiedSender;
        let usmc;
        let received = if unidentified_sender {
            if source_service_id.is_some() {
                tracing::warn!(?envelope, "Received an unidentified delivery over an identified channel.  Marking needs_receipt=false");
            }
            // Not the sender's time, as their clock can be wrong.
            usmc = self.unseal(ciphertext, envelope.server_timestamp()).await?;
            ReceivedMessage::sealed(&usmc)?
        } else {
            let Some(sender) = source_service_id else {
                return Err(ServiceError::InvalidFrame {
                    reason: "unsealed envelope without a sender",
                });
            };
            ReceivedMessage {
                sender,
                sender_device: envelope.source_device_id().try_into()?,
                message_type: match envelope.r#type() {
                    Type::DoubleRatchet => CiphertextMessageType::Whisper,
                    Type::PrekeyMessage => CiphertextMessageType::PreKey,
                    Type::PlaintextContent => CiphertextMessageType::Plaintext,
                    _ => {
                        return Err(ServiceError::InvalidFrame {
                            reason: "envelope has unknown type",
                        });
                    },
                },
                ciphertext,
                // Unsealed envelopes have no hint, but what our own devices
                // send can always be sent again.
                content_hint: if sender == local_service {
                    ContentHint::Resendable
                } else {
                    ContentHint::Default
                },
                group_id: None,
            }
        };
        if received.sender == local_service
            && received.sender_device == self.local_address.device_id()
        {
            return Err(SignalProtocolError::SealedSenderSelfSend.into());
        }

        let mut data = match self.decrypt_message(&received, csprng).await {
            Ok(data) => data,
            // Signal's apps don't ask again for what was sent to a PNI.
            Err(error)
                if destination_service_id.kind() == ServiceIdKind::Pni =>
            {
                return Err(error.into());
            },
            Err(error) => {
                return Err(received.failed(error, envelope.client_timestamp()));
            },
        };
        strip_padding(&mut data)?;

        let mut message = crate::proto::Content::decode(data.as_slice())?;
        let was_plaintext =
            received.message_type == CiphertextMessageType::Plaintext;
        if was_plaintext {
            // Anyone could have written these.
            message.sender_key_distribution_message = None;
            message.pni_signature_message = None;
        }
        let pni_verified = if let Some(msg) = &message.pni_signature_message {
            self.verify_pni_signature(
                received.sender,
                received.sender_device,
                msg,
            )
            .await
        } else {
            None
        };
        let metadata = Metadata {
            destination: destination_service_id,
            sender: received.sender,
            sender_device: received.sender_device,
            client_timestamp: client_timestamp?,
            server_timestamp: server_timestamp?,
            needs_receipt: unidentified_sender && source_service_id.is_none(),
            unidentified_sender,
            was_plaintext,
            server_guid,
            pni_verified,
        };
        Ok(Plaintext { metadata, message })
    }

    /// Opens a sealed envelope, but not yet the message in it, and checks the
    /// certificate of its sender.
    async fn unseal(
        &self,
        ciphertext: &[u8],
        timestamp: u64,
    ) -> Result<UnidentifiedSenderMessageContent, SignalProtocolError> {
        let usmc =
            sealed_sender_decrypt_to_usmc(ciphertext, &self.protocol_store)
                .await?;
        if !usmc.sender()?.validate_with_trust_roots(
            &self.trust_roots,
            Timestamp::from_epoch_millis(timestamp),
        )? {
            return Err(SignalProtocolError::InvalidSealedSenderMessage(
                "trust root validation failed".to_string(),
            ));
        }
        Ok(usmc)
    }

    async fn decrypt_message<R: Rng + CryptoRng>(
        &mut self,
        message: &ReceivedMessage<'_>,
        csprng: &mut R,
    ) -> Result<Vec<u8>, SignalProtocolError> {
        let sender = ProtocolAddress::new(
            message.sender.service_id_string(),
            message.sender_device,
        );
        match message.message_type {
            CiphertextMessageType::Whisper => {
                message_decrypt_signal(
                    &SignalMessage::try_from(message.ciphertext)?,
                    &sender,
                    &self.local_address,
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store,
                    csprng,
                )
                .await
            },
            CiphertextMessageType::PreKey => {
                let decrypted = message_decrypt_prekey(
                    &PreKeySignalMessage::try_from(message.ciphertext)?,
                    &sender,
                    &self.local_address,
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store.clone(),
                    &self.protocol_store.clone(),
                    &mut self.protocol_store,
                    csprng,
                )
                .await?;
                Ok(decrypted.plaintext)
            },
            CiphertextMessageType::SenderKey => {
                group_decrypt(
                    message.ciphertext,
                    &mut self.protocol_store,
                    &sender,
                )
                .await
            },
            // Should contain a DecryptionErrorMessage.
            CiphertextMessageType::Plaintext => {
                let content = PlaintextContent::try_from(message.ciphertext)?;
                Ok(content.body().to_vec())
            },
        }
    }

    /// Starts sessions with the recipient's devices, except where there is a
    /// usable one: a message of theirs may have started it while we were
    /// waiting for the bundles. One of ours in its place could leave each side
    /// encrypting on a session that the other has archived.
    pub(crate) async fn start_sessions(
        &mut self,
        recipient: &ServiceId,
        pre_keys: &[PreKeyBundle],
    ) -> Result<(), SignalProtocolError> {
        for bundle in pre_keys {
            let address = recipient.to_protocol_address(bundle.device_id()?);
            if address == self.local_address
                || self.protocol_store.has_usable_session(&address).await?
            {
                continue;
            }
            process_prekey_bundle(
                &address,
                &self.local_address,
                &mut self.protocol_store.clone(),
                &mut self.protocol_store,
                bundle,
                SystemTime::now(),
                &mut rng(),
            )
            .await?;
        }
        Ok(())
    }

    #[tracing::instrument(
        skip(address, unidentified_access, message, csprng),
        fields(
            address = %address,
            with_unidentified_access = unidentified_access.is_some(),
        )
    )]
    pub(crate) async fn encrypt<R: Rng + CryptoRng>(
        &mut self,
        address: &ProtocolAddress,
        unidentified_access: Option<&SenderCertificate>,
        message: &OutgoingMessage,
        csprng: &mut R,
    ) -> Result<OutgoingPushMessage, ServiceError> {
        let session_record = self
            .protocol_store
            .load_session(address)
            .await?
            .ok_or_else(|| {
            SignalProtocolError::SessionNotFound(SessionNotFound::new(
                address.clone(),
                "encrypt",
            ))
        })?;

        let record_usable = session_record
            .has_usable_sender_chain(
                SystemTime::now(),
                SessionUsabilityRequirements::NotStale,
            )
            .unwrap_or(false);
        if !record_usable {
            Err(SignalProtocolError::SessionNotFound(SessionNotFound::new(
                address.clone(),
                "encrypt",
            )))?;
        }

        let ciphertext = match &message.body {
            OutgoingBody::Content(content) => {
                message_encrypt(
                    &add_padding(session_record.session_version()?, content)?,
                    address,
                    &self.local_address,
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store,
                    SystemTime::now(),
                    csprng,
                )
                .await?
            },
            OutgoingBody::RetryRequest(request) => {
                CiphertextMessage::PlaintextContent(request.clone())
            },
        };

        use crate::proto::envelope::Type;
        let (r#type, content) = if let Some(certificate) = unidentified_access {
            let usmc = UnidentifiedSenderMessageContent::new(
                ciphertext.message_type(),
                certificate.clone(),
                ciphertext.serialize().to_vec(),
                message.content_hint,
                message.group_id.clone(),
            )?;
            let sealed = sealed_sender_encrypt_from_usmc(
                address,
                &usmc,
                &self.protocol_store,
                csprng,
            )
            .await?;
            (Type::UnidentifiedSender, BASE64_RELAXED.encode(sealed))
        } else {
            let r#type = match ciphertext.message_type() {
                CiphertextMessageType::PreKey => Type::PrekeyMessage,
                CiphertextMessageType::Whisper => Type::DoubleRatchet,
                CiphertextMessageType::Plaintext => Type::PlaintextContent,
                CiphertextMessageType::SenderKey => {
                    unreachable!("message_encrypt makes none")
                },
            };
            (r#type, BASE64_RELAXED.encode(ciphertext.serialize()))
        };
        Ok(OutgoingPushMessage {
            r#type: r#type as u32,
            destination_device_id: address.device_id(),
            destination_registration_id: session_record
                .remote_registration_id()?,
            content,
        })
    }
}

/// A message whose sender is known, but which isn't decrypted yet.
struct ReceivedMessage<'a> {
    sender: ServiceId,
    sender_device: DeviceId,
    message_type: CiphertextMessageType,
    ciphertext: &'a [u8],
    content_hint: ContentHint,
    group_id: Option<&'a [u8]>,
}

impl<'a> ReceivedMessage<'a> {
    fn sealed(
        usmc: &'a UnidentifiedSenderMessageContent,
    ) -> Result<Self, ServiceError> {
        let certificate = usmc.sender()?;
        let Some(sender @ ServiceId::Aci(_)) =
            ServiceId::parse_from_service_id_string(certificate.sender_uuid()?)
        else {
            return Err(ServiceError::InvalidFrame {
                reason: "sealed sender is not an ACI",
            });
        };
        Ok(Self {
            sender,
            sender_device: certificate.sender_device_id()?,
            message_type: usmc.msg_type()?,
            ciphertext: usmc.contents()?,
            content_hint: usmc.content_hint()?,
            group_id: usmc.group_id()?,
        })
    }

    /// [`ServiceError::DecryptionFailed`], if it can help to ask the sender
    /// for the message again.
    fn failed(
        self,
        error: SignalProtocolError,
        timestamp: u64,
    ) -> ServiceError {
        // We had the message already, or our own store has failed.
        if matches!(
            error,
            SignalProtocolError::DuplicatedMessage(..)
                | SignalProtocolError::ApplicationCallbackError(..)
        ) {
            return error.into();
        }
        // Fails for what isn't a message at all.
        let Ok(request) = DecryptionErrorMessage::for_original(
            self.ciphertext,
            self.message_type,
            Timestamp::from_epoch_millis(timestamp),
            self.sender_device.into(),
        ) else {
            return error.into();
        };
        ServiceError::DecryptionFailed(Box::new(DecryptionFailure {
            error,
            sender: self.sender,
            sender_device: self.sender_device,
            timestamp,
            content_hint: self.content_hint,
            group_id: self.group_id.map(<[u8]>::to_vec),
            retry_request: crate::proto::Content {
                content: Some(
                    crate::proto::content::Content::DecryptionErrorMessage(
                        request.serialized().to_vec(),
                    ),
                ),
                ..Default::default()
            },
        }))
    }
}

/// A message from a known sender that we couldn't decrypt, but that they may
/// be able to send again.
#[derive(Debug, thiserror::Error)]
#[error("could not decrypt a message from device {sender_device}: {error}")]
pub struct DecryptionFailure {
    #[source]
    pub error: SignalProtocolError,
    pub sender: ServiceId,
    pub sender_device: DeviceId,
    /// When the message was sent, in milliseconds.
    pub timestamp: u64,
    /// Whether the sender can send it again.
    pub content_hint: ContentHint,
    /// The group it was sent to, if the sender said so.
    pub group_id: Option<Vec<u8>>,
    /// Asks the sender to send it again, through
    /// [`MessageSender::send_content`](crate::sender::MessageSender::send_content).
    pub retry_request: crate::proto::Content,
}

struct Plaintext {
    metadata: Metadata,
    message: crate::proto::Content,
}

#[expect(clippy::comparison_chain)]
fn add_padding(version: u32, contents: &[u8]) -> Result<Vec<u8>, ServiceError> {
    if version < 2 {
        Err(ServiceError::PaddingVersion(version))
    } else if version == 2 {
        Ok(contents.to_vec())
    } else {
        let message_length = contents.len();
        let message_length_with_terminator = contents.len() + 1;
        let mut message_part_count = message_length_with_terminator / 160;
        if !message_length_with_terminator.is_multiple_of(160) {
            message_part_count += 1;
        }

        let message_length_with_padding = message_part_count * 160;

        let mut buffer = vec![0u8; message_length_with_padding];
        buffer[..message_length].copy_from_slice(contents);
        Iso7816::raw_pad(&mut buffer, message_length);
        Ok(buffer)
    }
}

fn strip_padding(contents: &mut Vec<u8>) -> Result<(), ServiceError> {
    let new_length = Iso7816::raw_unpad(contents)?.len();
    contents.resize(new_length, 0);
    Ok(())
}

/// Equivalent of `SignalServiceCipher::getPreferredProtocolAddress`
pub async fn get_preferred_protocol_address<S: SessionStore>(
    session_store: &S,
    address: &ServiceId,
    device_id: DeviceId,
) -> Result<ProtocolAddress, libsignal_protocol::error::SignalProtocolError> {
    let address = address.to_protocol_address(device_id);
    if session_store.load_session(&address).await?.is_some() {
        return Ok(address);
    }

    Ok(address)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use libsignal_protocol::{
        create_sender_key_distribution_message, IdentityKeyPair,
        IdentityKeyStore,
    };
    use uuid::Uuid;
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

    use super::*;
    use crate::{
        content::ContentBody,
        proto::{DataMessage, GroupContextV2},
        test_people::{text_message, Person, CERTIFICATE_ENDS},
    };

    /// Two people who each encrypt on a session that the other has archived:
    /// Bob started his although Alice's had arrived.
    async fn crossed() -> (Person, Person) {
        // Which session wins depends on the random keys, so this can take a few
        // tries.
        loop {
            let (mut alice, mut bob) =
                (Person::new().await, Person::new().await);
            alice.start_session(&bob).await;
            let hello = alice.write(&bob, "hello").await;
            bob.read(hello).await.unwrap();
            process_prekey_bundle(
                &alice.address,
                &bob.address,
                &mut bob.store.clone(),
                &mut bob.store.clone(),
                &alice.bundle,
                SystemTime::now(),
                &mut rng(),
            )
            .await
            .unwrap();
            let reply = bob.write(&alice, "hello").await;
            alice.read(reply).await.unwrap();

            let (hers, his) =
                (alice.session(&bob).await, bob.session(&alice).await);
            if hers.alice_base_key().unwrap() != his.alice_base_key().unwrap() {
                return (alice, bob);
            }
        }
    }

    /// libsignal ends that by archiving the current session of one of them,
    /// whose record is then without one.
    #[tokio::test]
    async fn no_message_is_lost_when_a_record_has_no_current_session() {
        let (mut stuck, mut other) = crossed().await;
        for _ in 0..20 {
            let message = other.write(&stuck, "hi").await;
            assert_eq!(stuck.read(message).await.unwrap(), "hi");
            std::mem::swap(&mut stuck, &mut other);
            if !other.has_usable_session(&stuck).await {
                std::mem::swap(&mut stuck, &mut other);
                break;
            }
        }
        assert!(!stuck.has_usable_session(&other).await);

        let on_its_way = other.write(&stuck, "on the old session").await;
        stuck.start_session(&other).await;
        let message = stuck.write(&other, "on a new session").await;
        assert_eq!(other.read(message).await.unwrap(), "on a new session");
        assert_eq!(stuck.read(on_its_way).await.unwrap(), "on the old session");
    }

    #[tokio::test]
    async fn an_archived_session_still_opens_what_was_written_to_it() {
        let (mut alice, mut bob) = (Person::new().await, Person::new().await);
        alice.start_session(&bob).await;
        let hello = alice.write(&bob, "hello").await;
        bob.read(hello).await.unwrap();
        let on_its_way = bob.write(&alice, "on its way").await;

        alice.store.archive_session(&bob.address).await.unwrap();

        assert!(!alice.has_usable_session(&bob).await);
        assert_eq!(alice.read(on_its_way).await.unwrap(), "on its way");
    }

    #[tokio::test]
    async fn their_session_stays_when_it_came_before_the_bundle() {
        let (mut alice, mut bob) = (Person::new().await, Person::new().await);
        alice.start_session(&bob).await;
        let hello = alice.write(&bob, "hello").await;
        bob.read(hello).await.unwrap();
        let before = bob.session(&alice).await;

        bob.start_session(&alice).await;

        let after = bob.session(&alice).await;
        assert_eq!(
            before.alice_base_key().unwrap(),
            after.alice_base_key().unwrap()
        );
    }

    #[tokio::test]
    async fn a_message_that_cannot_be_opened_can_be_asked_for_again() {
        for sealed in [false, true] {
            let (mut alice, mut bob) = Person::two_with_a_session().await;
            bob.lose_session(&alice).await;
            let message = text_message("lost", 1234);
            let lost = alice.send(&bob, &message, sealed).await;
            let Err(ServiceError::DecryptionFailed(failure)) =
                bob.read(lost).await
            else {
                panic!("opened without a session");
            };
            assert_eq!(failure.sender, alice.service_id());
            assert_eq!(failure.sender_device, alice.address.device_id());
            assert_eq!(failure.timestamp, 1234);

            // As the sender does, to know the registration ID.
            bob.start_session(&alice).await;
            let request =
                OutgoingMessage::new(&failure.retry_request, 1234, false)
                    .unwrap();
            let envelope = bob.send(&alice, &request, sealed).await;
            let opened = alice.cipher.open_envelope(envelope, &mut rng()).await;
            let content = opened.unwrap().unwrap();
            assert_eq!(content.metadata.sender, bob.service_id());
            assert!(content.metadata.was_plaintext);
            let ContentBody::DecryptionErrorMessage(request) = content.body
            else {
                panic!("not a retry request");
            };
            assert_eq!(request.timestamp(), 1234);
            assert_eq!(
                request.device_id(),
                u32::from(alice.address.device_id())
            );
            let ratchet_key =
                PublicKey::deserialize(request.ratchet_key()).unwrap();
            let session = alice.session(&bob).await;
            assert!(session.current_ratchet_key_matches(&ratchet_key).unwrap());

            alice.store.archive_session(&bob.address).await.unwrap();
            alice.start_session(&bob).await;
            let again = alice.send(&bob, &message, sealed).await;
            assert_eq!(bob.read(again).await.unwrap(), "lost");
        }
    }

    #[tokio::test]
    async fn a_certificate_ends_at_the_time_of_the_server() {
        let (mut alice, mut bob) = Person::two_with_a_session().await;
        for (server_timestamp, opens) in
            [(CERTIFICATE_ENDS, true), (CERTIFICATE_ENDS + 1, false)]
        {
            let message = text_message("hello", 2 * CERTIFICATE_ENDS);
            let mut envelope = alice.send(&bob, &message, true).await;
            envelope.server_timestamp = Some(server_timestamp);
            assert_eq!(bob.read(envelope).await.is_ok(), opens);
        }
    }

    #[tokio::test]
    async fn a_lost_group_message_names_its_group() {
        let (mut alice, mut bob) = Person::two_with_a_session().await;
        bob.lose_session(&alice).await;
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(vec![1; 32]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let content = ContentBody::from(message).into_proto();
        let message = OutgoingMessage::new(&content, 1234, false).unwrap();
        let lost = alice.send(&bob, &message, true).await;

        let Err(ServiceError::DecryptionFailed(failure)) = bob.read(lost).await
        else {
            panic!("opened without a session");
        };

        let master_key = GroupMasterKey::new([1; 32]);
        let group = GroupSecretParams::derive_from_master_key(master_key);
        assert_eq!(failure.group_id, Some(group.get_group_identifier().into()));
        assert_eq!(failure.content_hint, ContentHint::Resendable);
    }

    #[tokio::test]
    async fn only_encrypted_messages_bring_sender_keys_and_pni_signatures() {
        let (mut alice, mut bob) = Person::two_with_a_session().await;
        let distribution_id = Uuid::from_u128(1);
        let sender_key = create_sender_key_distribution_message(
            &alice.address,
            distribution_id,
            &mut alice.store,
            &mut rng(),
        )
        .await
        .unwrap();
        let pni = Pni::from(Uuid::from_u128(2));
        let pni_identity = IdentityKeyPair::generate(&mut rng());
        bob.store
            .save_identity(
                &pni.to_protocol_address(*DEFAULT_DEVICE_ID).unwrap(),
                pni_identity.identity_key(),
            )
            .await
            .unwrap();
        let signature = pni_identity
            .sign_alternate_identity(
                alice.bundle.identity_key().unwrap(),
                &mut rng(),
            )
            .unwrap();
        let request = DecryptionErrorMessage::for_original(
            &[],
            CiphertextMessageType::SenderKey,
            Timestamp::from_epoch_millis(1),
            1,
        )
        .unwrap();
        let content = crate::proto::Content {
            content: Some(
                crate::proto::content::Content::DecryptionErrorMessage(
                    request.serialized().to_vec(),
                ),
            ),
            sender_key_distribution_message: Some(
                sender_key.serialized().to_vec(),
            ),
            pni_signature_message: Some(PniSignatureMessage {
                pni: Some(pni.service_id_binary()),
                signature: Some(signature.into()),
            }),
        };
        // libsignal's marks around an unencrypted message.
        let mut plaintext = vec![0xc0];
        plaintext.extend(content.encode_to_vec());
        plaintext.push(0x80);
        let unencrypted = OutgoingMessage {
            body: OutgoingBody::RetryRequest(
                PlaintextContent::try_from(&plaintext[..]).unwrap(),
            ),
            ..OutgoingMessage::new(&content, 1, false).unwrap()
        };
        let encrypted = OutgoingMessage {
            body: OutgoingBody::Content(content.encode_to_vec()),
            ..OutgoingMessage::new(&content, 1, false).unwrap()
        };

        for (message, sealed, taken) in [
            (&unencrypted, false, false),
            (&unencrypted, true, false),
            (&encrypted, false, true),
        ] {
            let envelope = alice.send(&bob, message, sealed).await;
            let opened = bob.cipher.open_envelope(envelope, &mut rng()).await;
            let metadata = opened.unwrap().unwrap().metadata;
            let sender_key = bob
                .store
                .load_sender_key(&alice.address, distribution_id)
                .await
                .unwrap();
            assert_eq!(metadata.pni_verified, taken.then_some(pni));
            assert_eq!(sender_key.is_some(), taken);
        }
    }

    #[tokio::test]
    async fn a_message_that_came_twice_is_not_asked_for() {
        for sealed in [false, true] {
            let (mut alice, mut bob) =
                (Person::new().await, Person::new().await);
            alice.start_session(&bob).await;
            let message = text_message("hello", 1234);
            let envelope = alice.send(&bob, &message, sealed).await;
            bob.read(envelope.clone()).await.unwrap();

            let error = bob.read(envelope).await.unwrap_err();

            assert_matches!(
                error,
                ServiceError::SignalProtocolError(
                    SignalProtocolError::DuplicatedMessage(..)
                )
            );
        }
    }
}
