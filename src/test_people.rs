//! People with real keys in memory, who write to each other.

use std::{cell::RefCell, rc::Rc};

use async_trait::async_trait;
use base64::Engine;
use futures::FutureExt;
use libsignal_core::DeviceId;
use libsignal_protocol::{
    kem, Aci, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, InMemSignalProtocolStore, KeyPair,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyId,
    PreKeyRecord, PreKeyStore, PrivateKey, ProtocolAddress, ProtocolStore,
    PublicKey, SenderCertificate, SenderKeyRecord, SenderKeyStore,
    ServerCertificate, ServiceId, SessionRecord, SessionStore,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
    Timestamp,
};
use rand::{rng, Rng};
use uuid::Uuid;

use crate::{
    cipher::ServiceCipher,
    content::ContentBody,
    envelope::Envelope,
    proto::DataMessage,
    push_service::{ServiceError, DEFAULT_DEVICE_ID},
    sender::OutgoingMessage,
    session_store::SessionStoreExt,
    utils::BASE64_RELAXED,
};

type Result<T, E = SignalProtocolError> = std::result::Result<T, E>;

/// When the certificates end that people send sealed messages with.
pub(crate) const CERTIFICATE_ENDS: u64 = 1_000_000;

pub(crate) struct Person {
    pub(crate) address: ProtocolAddress,
    pub(crate) store: MemoryStore,
    pub(crate) cipher: ServiceCipher<MemoryStore>,
    /// What the server gives to those who start a session with them.
    pub(crate) bundle: PreKeyBundle,
}

impl Person {
    pub(crate) async fn new() -> Self {
        let mut rng = rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let registration_id = 1;
        let memory =
            InMemSignalProtocolStore::new(identity, registration_id).unwrap();
        let mut store = MemoryStore(Rc::new(RefCell::new(memory)));

        let time = Timestamp::from_epoch_millis(0);
        let signed_id = SignedPreKeyId::from(1);
        let signed = KeyPair::generate(&mut rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .unwrap();
        let record = SignedPreKeyRecord::new(
            signed_id,
            time,
            &signed,
            &signed_signature,
        );
        store.save_signed_pre_key(signed_id, &record).await.unwrap();

        let kyber_id = KyberPreKeyId::from(1);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut rng)
            .unwrap();
        let record =
            KyberPreKeyRecord::new(kyber_id, time, &kyber, &kyber_signature);
        store.save_kyber_pre_key(kyber_id, &record).await.unwrap();

        let bundle = PreKeyBundle::new(
            registration_id,
            *DEFAULT_DEVICE_ID,
            None,
            signed_id,
            signed.public_key,
            signed_signature.to_vec(),
            kyber_id,
            kyber.public_key,
            kyber_signature.to_vec(),
            *identity.identity_key(),
        )
        .unwrap();
        let aci = Aci::from(Uuid::from_u128(rng.random()));
        let address =
            ServiceId::from(aci).to_protocol_address(*DEFAULT_DEVICE_ID);
        let trust_root = trust_root().public_key().unwrap();
        let cipher = ServiceCipher::new(
            store.clone(),
            vec![trust_root],
            address.clone(),
        );
        Self {
            address,
            store,
            cipher,
            bundle,
        }
    }

    pub(crate) async fn two_with_a_session() -> (Self, Self) {
        let (mut alice, mut bob) = (Self::new().await, Self::new().await);
        alice.start_session(&bob).await;
        let hello = alice.write(&bob, "hello").await;
        bob.read(hello).await.unwrap();
        let reply = bob.write(&alice, "hello").await;
        alice.read(reply).await.unwrap();
        (alice, bob)
    }

    pub(crate) async fn lose_session(&mut self, with: &Person) {
        self.store
            .store_session(&with.address, &SessionRecord::new_fresh())
            .await
            .unwrap();
    }

    pub(crate) fn service_id(&self) -> ServiceId {
        ServiceId::parse_from_service_id_string(self.address.name()).unwrap()
    }

    pub(crate) async fn start_session(&mut self, with: &Person) {
        self.cipher
            .start_sessions(
                &with.service_id(),
                std::slice::from_ref(&with.bundle),
            )
            .await
            .unwrap();
    }

    pub(crate) async fn session(&self, with: &Person) -> SessionRecord {
        let session = self.store.load_session(&with.address).await.unwrap();
        session.unwrap()
    }

    pub(crate) async fn has_usable_session(&self, with: &Person) -> bool {
        self.store.has_usable_session(&with.address).await.unwrap()
    }

    /// What proves to others who sent a sealed envelope.
    pub(crate) fn certificate(&self) -> SenderCertificate {
        let mut rng = rng();
        let server = KeyPair::generate(&mut rng);
        let server_certificate = ServerCertificate::new(
            1,
            server.public_key,
            &trust_root(),
            &mut rng,
        )
        .unwrap();
        SenderCertificate::new(
            self.address.name().to_owned(),
            None,
            *self.bundle.identity_key().unwrap().public_key(),
            self.address.device_id(),
            Timestamp::from_epoch_millis(CERTIFICATE_ENDS),
            server_certificate,
            &server.private_key,
            &mut rng,
        )
        .unwrap()
    }

    /// The envelope that `to` gets.
    pub(crate) async fn send(
        &mut self,
        to: &Person,
        message: &OutgoingMessage,
        sealed: bool,
    ) -> Envelope {
        let certificate = sealed.then(|| self.certificate());
        let encrypted = self
            .cipher
            .encrypt(&to.address, certificate.as_ref(), message, &mut rng())
            .await
            .unwrap();
        let mut envelope = Envelope {
            r#type: Some(encrypted.r#type as i32),
            destination_service_id: Some(to.address.name().to_owned()),
            client_timestamp: Some(message.timestamp),
            server_timestamp: Some(message.timestamp),
            content: Some(BASE64_RELAXED.decode(encrypted.content).unwrap()),
            ..Default::default()
        };
        if !sealed {
            envelope.source_service_id = Some(self.address.name().to_owned());
            envelope.source_device_id = Some(self.address.device_id().into());
        }
        envelope
    }

    /// An unsealed envelope with a text for `to`.
    pub(crate) async fn write(&mut self, to: &Person, text: &str) -> Envelope {
        self.send(to, &text_message(text, 1), false).await
    }

    /// The text in an envelope.
    pub(crate) async fn read(
        &mut self,
        envelope: Envelope,
    ) -> Result<String, ServiceError> {
        let content = self.cipher.open_envelope(envelope, &mut rng()).await?;
        let Some(ContentBody::DataMessage(message)) =
            content.map(|content| content.body)
        else {
            panic!("not a text");
        };
        Ok(message.body.unwrap())
    }
}

pub(crate) fn text_message(text: &str, timestamp: u64) -> OutgoingMessage {
    let message = DataMessage {
        body: Some(text.to_owned()),
        ..Default::default()
    };
    let content = ContentBody::from(message).into_proto();
    OutgoingMessage::new(&content, timestamp, false).unwrap()
}

/// The key that everyone trusts for sender certificates.
fn trust_root() -> PrivateKey {
    PrivateKey::deserialize(&[1; 32]).unwrap()
}

/// libsignal's store in memory, but its clones share what's in it, as a
/// [`ServiceCipher`] needs.
#[derive(Clone)]
pub(crate) struct MemoryStore(Rc<RefCell<InMemSignalProtocolStore>>);

/// The result of a store function in memory, which never waits.
macro_rules! now {
    ($call:expr) => {
        $call.now_or_never().expect("never waits")
    };
}

impl ProtocolStore for MemoryStore {}

#[async_trait(?Send)]
impl SessionStore for MemoryStore {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>> {
        now!(self.0.borrow().load_session(address))
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        now!(self.0.borrow_mut().store_session(address, record))
    }
}

#[async_trait(?Send)]
impl SessionStoreExt for MemoryStore {
    async fn get_sub_device_sessions(
        &self,
        _: &ServiceId,
    ) -> Result<Vec<DeviceId>> {
        Ok(vec![])
    }

    async fn delete_session(&self, _: &ProtocolAddress) -> Result<()> {
        unimplemented!()
    }

    async fn delete_all_sessions(&self, _: &ServiceId) -> Result<usize> {
        unimplemented!()
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for MemoryStore {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        now!(self.0.borrow().get_identity_key_pair())
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        now!(self.0.borrow().get_local_registration_id())
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        now!(self.0.borrow_mut().save_identity(address, identity))
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        let store = self.0.borrow();
        now!(store.is_trusted_identity(address, identity, direction))
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>> {
        now!(self.0.borrow().get_identity(address))
    }
}

#[async_trait(?Send)]
impl PreKeyStore for MemoryStore {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        now!(self.0.borrow().get_pre_key(id))
    }

    async fn save_pre_key(
        &mut self,
        id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<()> {
        now!(self.0.borrow_mut().save_pre_key(id, record))
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        now!(self.0.borrow_mut().remove_pre_key(id))
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for MemoryStore {
    async fn get_signed_pre_key(
        &self,
        id: SignedPreKeyId,
    ) -> Result<SignedPreKeyRecord> {
        now!(self.0.borrow().get_signed_pre_key(id))
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        now!(self.0.borrow_mut().save_signed_pre_key(id, record))
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for MemoryStore {
    async fn get_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord> {
        now!(self.0.borrow().get_kyber_pre_key(id))
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        now!(self.0.borrow_mut().save_kyber_pre_key(id, record))
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        let mut store = self.0.borrow_mut();
        now!(store.mark_kyber_pre_key_used(id, signed_id, base_key))
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for MemoryStore {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<()> {
        let mut store = self.0.borrow_mut();
        now!(store.store_sender_key(sender, distribution_id, record))
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>> {
        now!(self.0.borrow_mut().load_sender_key(sender, distribution_id))
    }
}
