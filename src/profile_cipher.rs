use aes_gcm::{aead::Aead, AeadInOut, Aes256Gcm, KeyInit};
use libsignal_protocol::Aci;
use rand::{CryptoRng, RngCore};
use zkgroup::profiles::ProfileKey;

use crate::{
    profile_name::ProfileName,
    push_service::AvatarWrite,
    websocket::profile::{SignalServiceProfile, SignalServiceProfileWrite},
    Profile,
};

/// Encrypt and decrypt a [`ProfileName`] and other profile information.
///
/// # Example
///
/// ```rust
/// # use libsignal_service::{profile_name::ProfileName, profile_cipher::ProfileCipher};
/// # use zkgroup::profiles::ProfileKey;
/// # use rand::Rng;
/// # let mut rng = rand::rng();
/// # let some_randomness = rng.random();
/// let profile_key = ProfileKey::generate(some_randomness);
/// let name = ProfileName::<&str> {
///     given_name: "Bill",
///     family_name: None,
/// };
/// let cipher = ProfileCipher::new(profile_key);
/// let encrypted = cipher.encrypt_name(&name, &mut rng).unwrap();
/// let decrypted = cipher.decrypt_name(&encrypted).unwrap().unwrap();
/// assert_eq!(decrypted.as_ref(), name);
/// ```
pub struct ProfileCipher {
    profile_key: ProfileKey,
}

const NAME_PADDED_LENGTH_1: usize = 53;
const NAME_PADDED_LENGTH_2: usize = 257;
const NAME_PADDING_BRACKETS: &[usize] =
    &[NAME_PADDED_LENGTH_1, NAME_PADDED_LENGTH_2];

const ABOUT_PADDED_LENGTH_1: usize = 128;
const ABOUT_PADDED_LENGTH_2: usize = 254;
const ABOUT_PADDED_LENGTH_3: usize = 512;
const ABOUT_PADDING_BRACKETS: &[usize] = &[
    ABOUT_PADDED_LENGTH_1,
    ABOUT_PADDED_LENGTH_2,
    ABOUT_PADDED_LENGTH_3,
];

const EMOJI_PADDED_LENGTH: usize = 32;

#[derive(thiserror::Error, Debug)]
pub enum ProfileCipherError {
    #[error("Encryption error")]
    EncryptionError,
    #[error("UTF-8 decode error {0}")]
    Utf8Error(#[from] std::str::Utf8Error),
    #[error("Input name too long")]
    InputTooLong,
}

fn pad_plaintext(
    bytes: &mut Vec<u8>,
    brackets: &[usize],
) -> Result<usize, ProfileCipherError> {
    let len = brackets
        .iter()
        .find(|x| **x >= bytes.len())
        .ok_or(ProfileCipherError::InputTooLong)?;
    let len: usize = *len;

    bytes.resize(len, 0);
    assert!(brackets.contains(&bytes.len()));

    Ok(len)
}

impl ProfileCipher {
    pub fn new(profile_key: ProfileKey) -> Self {
        Self { profile_key }
    }

    pub fn into_inner(self) -> ProfileKey {
        self.profile_key
    }

    fn pad_and_encrypt<R: RngCore + CryptoRng>(
        &self,
        mut bytes: Vec<u8>,
        padding_brackets: &[usize],
        csprng: &mut R,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let _len = pad_plaintext(&mut bytes, padding_brackets)?;
        self.encrypt_avatar(bytes, csprng)
    }

    /// Unlike the other fields, an avatar isn't padded.
    pub fn encrypt_avatar<R: RngCore + CryptoRng>(
        &self,
        mut bytes: Vec<u8>,
        csprng: &mut R,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let cipher = Aes256Gcm::new(&self.profile_key.get_bytes().into());
        let mut nonce = [0u8; 12];
        csprng.fill_bytes(&mut nonce);

        cipher
            .encrypt_in_place(&nonce.into(), b"", &mut bytes)
            .map_err(|_| ProfileCipherError::EncryptionError)?;

        let mut concat = Vec::with_capacity(nonce.len() + bytes.len());
        concat.extend_from_slice(&nonce);
        concat.extend_from_slice(&bytes);
        Ok(concat)
    }

    fn decrypt_and_unpad(
        &self,
        bytes: impl AsRef<[u8]>,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let mut plaintext = self.decrypt_avatar(bytes.as_ref())?;

        // Unpad
        let len = plaintext
            .iter()
            // Search the first non-0 char...
            .rposition(|x| *x != 0)
            // ...and strip until right after.
            .map(|x| x + 1)
            // If it's all zeroes, the string is 0-length.
            .unwrap_or(0);
        plaintext.truncate(len);
        Ok(plaintext)
    }

    pub fn decrypt(
        &self,
        encrypted_profile: SignalServiceProfile,
    ) -> Result<Profile, ProfileCipherError> {
        // Some apps send an empty field for one that isn't there.
        let field = |data: Option<Vec<u8>>| data.filter(|it| !it.is_empty());
        let name = field(encrypted_profile.name)
            .map(|data| self.decrypt_name(data))
            .transpose()?
            .flatten();
        let about = field(encrypted_profile.about)
            .map(|data| self.decrypt_about(data))
            .transpose()?;
        let about_emoji = field(encrypted_profile.about_emoji)
            .map(|data| self.decrypt_emoji(data))
            .transpose()?;

        Ok(Profile {
            name,
            about,
            about_emoji,
            avatar: encrypted_profile.avatar,
            unrestricted_unidentified_access: encrypted_profile
                .unrestricted_unidentified_access,
            payment_address: encrypted_profile.payment_address,
            phone_number_sharing: encrypted_profile.phone_number_sharing,
        })
    }

    /// What to send for the server to have this profile, and this avatar.
    pub(crate) fn encrypt<R: RngCore + CryptoRng>(
        &self,
        aci: Aci,
        profile: &Profile,
        avatar: &AvatarWrite,
        csprng: &mut R,
    ) -> Result<SignalServiceProfileWrite, ProfileCipherError> {
        let name = profile
            .name
            .as_ref()
            .map_or(ProfileName::<&str>::empty(), ProfileName::as_ref);
        let about = profile.about.clone().unwrap_or_default();
        let about_emoji = profile.about_emoji.clone().unwrap_or_default();
        let version = self.profile_key.get_profile_key_version(aci);
        let commitment = self.profile_key.get_commitment(aci);
        Ok(SignalServiceProfileWrite {
            version: hex::encode(version.bytes),
            name: self.encrypt_name(name, csprng)?,
            about: self.encrypt_about(about, csprng)?,
            about_emoji: self.encrypt_emoji(about_emoji, csprng)?,
            payment_address: profile.payment_address.clone(),
            phone_number_sharing: profile.phone_number_sharing.clone(),
            avatar: *avatar != AvatarWrite::NoAvatar,
            same_avatar: *avatar == AvatarWrite::RetainAvatar,
            commitment: zkgroup::serialize(&commitment),
        })
    }

    pub fn decrypt_avatar(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let (nonce, ciphertext) = bytes
            .split_first_chunk::<12>()
            .ok_or(ProfileCipherError::EncryptionError)?;
        Aes256Gcm::new(&self.profile_key.get_bytes().into())
            .decrypt(nonce.into(), ciphertext)
            .map_err(|_| ProfileCipherError::EncryptionError)
    }

    pub fn encrypt_name<'inp, R: RngCore + CryptoRng>(
        &self,
        name: impl std::borrow::Borrow<ProfileName<&'inp str>>,
        csprng: &mut R,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let name = name.borrow();
        let bytes = name.serialize();
        self.pad_and_encrypt(bytes, NAME_PADDING_BRACKETS, csprng)
    }

    pub fn decrypt_name(
        &self,
        bytes: impl AsRef<[u8]>,
    ) -> Result<Option<ProfileName<String>>, ProfileCipherError> {
        let bytes = bytes.as_ref();

        let plaintext = self.decrypt_and_unpad(bytes)?;

        Ok(ProfileName::<String>::deserialize(&plaintext)?)
    }

    pub fn encrypt_about<R: RngCore + CryptoRng>(
        &self,
        about: String,
        csprng: &mut R,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let bytes = about.into_bytes();
        self.pad_and_encrypt(bytes, ABOUT_PADDING_BRACKETS, csprng)
    }

    pub fn decrypt_about(
        &self,
        bytes: impl AsRef<[u8]>,
    ) -> Result<String, ProfileCipherError> {
        let bytes = bytes.as_ref();

        let plaintext = self.decrypt_and_unpad(bytes)?;

        // XXX This re-allocates.
        Ok(std::str::from_utf8(&plaintext)?.into())
    }

    pub fn encrypt_emoji<R: RngCore + CryptoRng>(
        &self,
        emoji: String,
        csprng: &mut R,
    ) -> Result<Vec<u8>, ProfileCipherError> {
        let bytes = emoji.into_bytes();
        self.pad_and_encrypt(bytes, &[EMOJI_PADDED_LENGTH], csprng)
    }

    pub fn decrypt_emoji(
        &self,
        bytes: impl AsRef<[u8]>,
    ) -> Result<String, ProfileCipherError> {
        let bytes = bytes.as_ref();

        let plaintext = self.decrypt_and_unpad(bytes)?;

        // XXX This re-allocates.
        Ok(std::str::from_utf8(&plaintext)?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_name::ProfileName;
    use base64::prelude::*;
    use rand::Rng;
    use serde_json::json;
    use zkgroup::profiles::ProfileKey;

    #[test]
    fn a_profile_goes_back_to_the_server_with_all_it_had() {
        let aci = Aci::from(uuid::Uuid::from_u128(1));
        let cipher = ProfileCipher::new(ProfileKey::create([5; 32]));
        let mut rng = rand::rng();
        let name = ProfileName::<&str> {
            given_name: "Sam",
            family_name: Some("Lee"),
        };
        let encrypted = cipher.encrypt_name(&name, &mut rng).unwrap();
        // As the server sends it.
        let mut sent = json!({
            "name": BASE64_STANDARD.encode(encrypted),
            "about": null,
            "aboutEmoji": "",
            "avatar": "profiles/old",
            "paymentAddress": "cGF5bWVudA==",
            "phoneNumberSharing": "c2hhcmluZw==",
            "capabilities": {},
        });
        let read = |json: &serde_json::Value| {
            let profile = serde_json::from_value(json.clone()).unwrap();
            cipher.decrypt(profile).unwrap()
        };

        let mut profile = read(&sent);
        assert_eq!(profile.name.as_ref().unwrap().as_ref(), name);
        assert_eq!((&profile.about, &profile.about_emoji), (&None, &None));
        profile.about = Some("Hiking".into());
        for (avatar, told) in [
            (AvatarWrite::RetainAvatar, (true, true)),
            (AvatarWrite::NewAvatar(vec![1]), (true, false)),
            (AvatarWrite::NoAvatar, (false, false)),
        ] {
            let write =
                cipher.encrypt(aci, &profile, &avatar, &mut rng).unwrap();
            assert_eq!((write.avatar, write.same_avatar), told);
            let write = serde_json::to_value(write).unwrap();
            for field in ["paymentAddress", "phoneNumberSharing"] {
                assert_eq!(write[field], sent[field]);
            }
            for field in ["name", "about", "aboutEmoji"] {
                sent[field] = write[field].clone();
            }
            let written = read(&sent);
            assert_eq!(written.name, profile.name);
            assert_eq!(written.about, profile.about);
            assert_eq!(written.about_emoji.as_deref(), Some(""));
        }
    }

    #[test]
    fn an_avatar_keeps_its_last_zeros() {
        let cipher = ProfileCipher::new(ProfileKey::create([5; 32]));
        let sealed = cipher
            .encrypt_avatar(vec![1, 0, 0], &mut rand::rng())
            .unwrap();
        assert_eq!(cipher.decrypt_avatar(&sealed).unwrap(), [1, 0, 0]);
        assert!(cipher.decrypt_avatar(&sealed[..5]).is_err());
    }

    #[test]
    fn roundtrip_name() {
        let names = [
            "Me and my guitar", // shorter that 53
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz", // one shorter than 53
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzx", // exactly 53
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzxf", // one more than 53
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzxfoobar", // a bit more than 53
        ];

        // Test the test cases
        assert_eq!(names[1].len(), NAME_PADDED_LENGTH_1 - 1);
        assert_eq!(names[2].len(), NAME_PADDED_LENGTH_1);
        assert_eq!(names[3].len(), NAME_PADDED_LENGTH_1 + 1);

        let mut rng = rand::rng();
        let some_randomness = rng.random();
        let profile_key = ProfileKey::generate(some_randomness);
        let cipher = ProfileCipher::new(profile_key);
        for name in &names {
            let profile_name = ProfileName::<&str> {
                given_name: name,
                family_name: None,
            };
            assert_eq!(profile_name.serialize().len(), name.len());
            let encrypted =
                cipher.encrypt_name(&profile_name, &mut rng).unwrap();
            let decrypted = cipher.decrypt_name(encrypted).unwrap().unwrap();

            assert_eq!(decrypted.as_ref(), profile_name);
            assert_eq!(decrypted.serialize(), profile_name.serialize());
            assert_eq!(&decrypted.given_name, name);
        }
    }

    #[test]
    fn roundtrip_about() {
        let abouts = [
            "Me and my guitar", // shorter that 53
        ];

        let mut rng = rand::rng();
        let some_randomness = rng.random();
        let profile_key = ProfileKey::generate(some_randomness);
        let cipher = ProfileCipher::new(profile_key);

        for &about in &abouts {
            let encrypted =
                cipher.encrypt_about(about.into(), &mut rng).unwrap();
            let decrypted = cipher.decrypt_about(encrypted).unwrap();

            assert_eq!(decrypted, about);
        }
    }

    #[test]
    fn roundtrip_emoji() {
        let emojii = ["❤️", "💩", "🤣", "😲", "🐠"];

        let mut rng = rand::rng();
        let some_randomness = rng.random();
        let profile_key = ProfileKey::generate(some_randomness);
        let cipher = ProfileCipher::new(profile_key);

        for &emoji in &emojii {
            let encrypted =
                cipher.encrypt_emoji(emoji.into(), &mut rng).unwrap();
            let decrypted = cipher.decrypt_emoji(encrypted).unwrap();

            assert_eq!(decrypted, emoji);
        }
    }
}
