use hmac::{Hmac, KeyInit, Mac};
use libsignal_protocol::SenderCertificate;
use sha2::Sha256;
use zkgroup::profiles::ProfileKey;

pub const ACCESS_KEY_LEN: usize = 16;

/// Lets us write to someone or ask about them without the server knowing who
/// we are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Derived from their profile key.
    Key([u8; ACCESS_KEY_LEN]),
    /// They take messages from anyone.
    Unrestricted,
}

impl Access {
    /// For requests that have no other way to say "unrestricted" than a key of
    /// zeros, as in Signal's apps.
    pub(crate) fn key(&self) -> [u8; ACCESS_KEY_LEN] {
        match self {
            Self::Key(key) => *key,
            Self::Unrestricted => [0; ACCESS_KEY_LEN],
        }
    }
}

#[derive(Clone)]
pub struct UnidentifiedAccess {
    pub access: Access,
    pub certificate: SenderCertificate,
}

/// What the server says it takes to reach someone without a login.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reachability {
    /// They take messages from anyone.
    pub unrestricted: bool,
    /// See `access_key_fingerprint`.
    pub key_fingerprint: Option<Vec<u8>>,
}

/// What the server shows of someone's access key.
pub fn access_key_fingerprint(key: &ProfileKey) -> Vec<u8> {
    Hmac::<Sha256>::new_from_slice(&key.derive_access_key())
        .expect("any length will do")
        .chain_update([0; 32])
        .finalize()
        .into_bytes()
        .to_vec()
}

impl Reachability {
    /// Whether the access key derived from this profile key is theirs.
    pub fn is_open_to(&self, key: &ProfileKey) -> bool {
        self.key_fingerprint
            .as_ref()
            .is_some_and(|theirs| *theirs == access_key_fingerprint(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_profile_key_opens_someone() {
        let key = ProfileKey::create([5; 32]);
        let fingerprint = access_key_fingerprint(&key);
        let reachability = |key_fingerprint| Reachability {
            unrestricted: false,
            key_fingerprint,
        };
        assert!(reachability(Some(fingerprint.clone())).is_open_to(&key));
        assert!(!reachability(Some(fingerprint))
            .is_open_to(&ProfileKey::create([6; 32])));
        assert!(!reachability(Some(Vec::new())).is_open_to(&key));
        assert!(!reachability(None).is_open_to(&key));
    }
}
