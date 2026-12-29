use bytes::{Buf, Bytes};

use crate::{
    configuration::ServiceCredentials,
    messagepipe::MessagePipe,
    models::{Contact, ParseContactError},
    push_service::*,
};

/// As in Signal-Android.
const MAX_CONTACT_LIST_SIZE: u64 = 100 * 1024 * 1024;

/// Equivalent of Java's `SignalServiceMessageReceiver`.
#[derive(Clone)]
pub struct MessageReceiver {
    service: PushService,
}

impl MessageReceiver {
    // TODO: to avoid providing the wrong service/wrong credentials
    // change it like LinkingManager or ProvisioningManager
    pub fn new(service: PushService) -> Self {
        MessageReceiver { service }
    }

    pub async fn create_message_pipe(
        &mut self,
        credentials: ServiceCredentials,
        allow_stories: bool,
    ) -> Result<MessagePipe, ServiceError> {
        let headers = &[(
            "X-Signal-Receive-Stories",
            if allow_stories { "true" } else { "false" },
        )];
        let ws = self
            .service
            .ws(
                "/v1/websocket/",
                "/v1/keepalive",
                headers,
                Some(credentials),
            )
            .await?;
        Ok(MessagePipe::from_socket(ws))
    }

    pub async fn retrieve_contacts(
        &mut self,
        contacts: &crate::proto::sync_message::Contacts,
    ) -> Result<
        impl Iterator<Item = Result<Contact, ParseContactError>>,
        ServiceError,
    > {
        if let Some(blob) = &contacts.blob {
            let list = self
                .service
                .get_attachment(blob, None, MAX_CONTACT_LIST_SIZE)
                .await?;
            Ok(DeviceContactsIterator::new(Bytes::from(list)))
        } else {
            Ok(DeviceContactsIterator::default())
        }
    }
}

#[derive(Default)]
struct DeviceContactsIterator {
    decrypted_buffer: Bytes,
}

impl DeviceContactsIterator {
    fn new(decrypted_buffer: Bytes) -> Self {
        Self { decrypted_buffer }
    }
}

impl Iterator for DeviceContactsIterator {
    type Item = Result<Contact, ParseContactError>;

    fn next(&mut self) -> Option<Self::Item> {
        use crate::proto::{contact_details::Avatar, ContactDetails};

        if !self.decrypted_buffer.has_remaining() {
            return None;
        }

        let contact_details: ContactDetails =
            prost::Message::decode_length_delimited(&mut self.decrypted_buffer)
                .map_err(ParseContactError::Protobuf)
                .ok()?;

        let avatar_data = if let Some(Avatar {
            length: Some(length),
            ..
        }) = contact_details.avatar
        {
            let length = length as usize;
            if length > self.decrypted_buffer.remaining() {
                self.decrypted_buffer.clear();
                return Some(Err(ParseContactError::AvatarPastEnd));
            }
            Some(self.decrypted_buffer.copy_to_bytes(length))
        } else {
            None
        };

        Some(Contact::from_proto(contact_details, avatar_data))
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::{
        configuration::SignalServers,
        proto::{sync_message::Contacts, AttachmentPointer},
    };

    #[tokio::test]
    async fn a_contact_list_over_the_limit_isn_t_downloaded() {
        let service = PushService::new(SignalServers::Staging, None, "test");
        // It names no file, which is the error once the size is fine.
        let retrieve = async |size: u64| {
            let contacts = Contacts {
                blob: Some(AttachmentPointer {
                    size: Some(size.try_into().unwrap()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let mut receiver = MessageReceiver::new(service.clone());
            receiver.retrieve_contacts(&contacts).await.err()
        };
        assert_matches!(
            retrieve(MAX_CONTACT_LIST_SIZE).await,
            Some(ServiceError::InvalidFrame { .. })
        );
        assert_matches!(
            retrieve(MAX_CONTACT_LIST_SIZE + 1).await,
            Some(ServiceError::AttachmentTooLarge)
        );
    }
}
