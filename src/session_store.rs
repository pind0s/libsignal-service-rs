use std::time::SystemTime;

use async_trait::async_trait;
use libsignal_core::DeviceId;
use libsignal_protocol::{
    ProtocolAddress, ServiceId, SessionStore, SessionUsabilityRequirements,
    SignalProtocolError,
};

use crate::{content::ServiceError, push_service::DEFAULT_DEVICE_ID};

/// Additional functions required to handle sessions. They might be candidates
/// for inclusion into the bigger `SessionStore` trait.
#[async_trait(?Send)]
pub trait SessionStoreExt: SessionStore {
    /// Get the IDs of all known sub devices with active sessions for a recipient.
    ///
    /// This should return every device except for the main device [DEFAULT_DEVICE_ID].
    async fn get_sub_device_sessions(
        &self,
        name: &ServiceId,
    ) -> Result<Vec<DeviceId>, SignalProtocolError>;

    /// Remove a session record for a recipient ID + device ID tuple.
    async fn delete_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<(), SignalProtocolError>;

    /// Remove the session records corresponding to all devices of a recipient
    /// ID.
    ///
    /// Returns the number of deleted sessions.
    async fn delete_all_sessions(
        &self,
        address: &ServiceId,
    ) -> Result<usize, SignalProtocolError>;

    /// Whether there is a session to encrypt on. A record can be without one:
    /// its archived sessions only open messages.
    async fn has_usable_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<bool, SignalProtocolError> {
        let Some(record) = self.load_session(address).await? else {
            return Ok(false);
        };
        record.has_usable_sender_chain(
            SystemTime::now(),
            SessionUsabilityRequirements::NotStale,
        )
    }

    /// Stop encrypting on the current session, but keep it for messages that
    /// are still on their way.
    async fn archive_session(
        &mut self,
        address: &ProtocolAddress,
    ) -> Result<(), SignalProtocolError> {
        let Some(mut record) = self.load_session(address).await? else {
            return Ok(());
        };
        record.archive_current_state()?;
        self.store_session(address, &record).await
    }

    async fn compute_safety_number(
        &self,
        local_address: &ServiceId,
        address: &ServiceId,
    ) -> Result<String, ServiceError>
    where
        Self: Sized + libsignal_protocol::IdentityKeyStore,
    {
        let addr = crate::cipher::get_preferred_protocol_address(
            self,
            address,
            *DEFAULT_DEVICE_ID,
        )
        .await?;
        let ident = self
            .get_identity(&addr)
            .await?
            .ok_or(SignalProtocolError::UntrustedIdentity(addr))?;
        let local = self
            .get_identity_key_pair()
            .await
            .expect("valid local identity");
        let fp = libsignal_protocol::Fingerprint::new(
            2,
            5200,
            local_address.raw_uuid().as_bytes(),
            local.identity_key(),
            address.raw_uuid().as_bytes(),
            &ident,
        )?;
        Ok(fp.display_string()?)
    }
}
