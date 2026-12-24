use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use libsignal_core::{Aci, ServiceIdKind};
use libsignal_net_grpc::proto::chat::account::{
    accounts_anonymous_client::AccountsAnonymousClient,
    accounts_client::AccountsClient, confirm_username_hash_response,
    lookup_username_hash_response, lookup_username_link_response,
    reserve_username_hash_response, set_username_link_response,
    ConfirmUsernameHashRequest, DeleteUsernameHashRequest,
    LookupUsernameHashRequest, LookupUsernameLinkRequest,
    ReserveUsernameHashRequest, SetUsernameLinkRequest,
};

use crate::content::ServiceError;

use super::{Identified, SignalWebSocket, Unidentified};

impl SignalWebSocket<Unidentified> {
    pub async fn look_up_username(
        &mut self,
        username: &usernames::Username,
    ) -> Result<Option<Aci>, ServiceError> {
        self.look_up_username_hash(&username.hash()).await
    }

    pub async fn look_up_username_hash(
        &mut self,
        hash: &[u8],
    ) -> Result<Option<Aci>, ServiceError> {
        use lookup_username_hash_response::Response;
        let response =
            AccountsAnonymousClient::new(self.grpc.unauthenticated())
                .lookup_username_hash(LookupUsernameHashRequest {
                    username_hash: hash.to_vec(),
                })
                .await?
                .into_inner();
        match response.response {
            Some(Response::ServiceIdentifier(id)) => {
                let uuid = uuid::Uuid::from_slice(&id.uuid).map_err(|_| {
                    ServiceError::InvalidAddressType(ServiceIdKind::Aci)
                })?;
                Ok(Some(Aci::from(uuid)))
            },
            Some(Response::NotFound(_)) => Ok(None),
            None => Err(ServiceError::InvalidFrame {
                reason: "empty LookupUsernameHash response",
            }),
        }
    }

    /// Looks up the encrypted username stored at a username link handle and
    /// decrypts it.
    ///
    /// `link` must be a full `https://signal.me/#eu/<payload>` URL. The payload
    /// is the URL-safe base64 encoding of the 32-byte link entropy followed by
    /// the 16-byte link handle UUID.
    // Based on libsignal-net
    pub async fn look_up_username_link(
        &mut self,
        link: &url::Url,
    ) -> Result<Option<usernames::Username>, ServiceError> {
        use lookup_username_link_response::Response;

        let (uuid, entropy) = parse_username_link(link)?;

        let response =
            AccountsAnonymousClient::new(self.grpc.unauthenticated())
                .lookup_username_link(LookupUsernameLinkRequest {
                    username_link_handle: uuid.into_bytes().to_vec(),
                })
                .await?
                .into_inner();
        let encrypted_username = match response.response {
            Some(Response::UsernameCiphertext(ciphertext)) => ciphertext,
            Some(Response::NotFound(_)) => {
                tracing::debug!("username link not found");
                return Ok(None);
            },
            None => {
                return Err(ServiceError::InvalidFrame {
                    reason: "empty LookupUsernameLink response",
                })
            },
        };

        let plaintext_username =
            usernames::decrypt_username(&entropy, &encrypted_username)
                .map_err(|error| {
                    tracing::error!(%error, "undecryptable username");
                    ServiceError::InvalidFrame {
                        reason: "undecryptable username link",
                    }
                })?;

        let validated_username = usernames::Username::new(&plaintext_username).map_err(|e| {
            // Exhaustively match UsernameError to make sure there's nothing we shouldn't log.
            #[allow(clippy::let_unit_value)]
            let _username_error_carries_no_information_that_would_be_bad_to_log = match e {
                usernames::UsernameError::MissingSeparator
                | usernames::UsernameError::NicknameCannotBeEmpty
                | usernames::UsernameError::NicknameCannotStartWithDigit
                | usernames::UsernameError::BadNicknameCharacter
                | usernames::UsernameError::NicknameTooShort
                | usernames::UsernameError::NicknameTooLong
                | usernames::UsernameError::DiscriminatorCannotBeEmpty
                | usernames::UsernameError::DiscriminatorCannotBeZero
                | usernames::UsernameError::DiscriminatorCannotBeSingleDigit
                | usernames::UsernameError::DiscriminatorCannotHaveLeadingZeros
                | usernames::UsernameError::BadDiscriminatorCharacter
                | usernames::UsernameError::DiscriminatorTooLarge => {}
            };
            tracing::warn!(error=%e, "username link decrypted to an invalid username");
            tracing::debug!(error=%e,
                "username link decrypted to '{plaintext_username}', which is not valid"
            );
            // The user didn't ever type this username, so the precise way in which it's invalid
            // isn't important. Treat this equivalent to having found garbage data in the link. This
            // simplifies error handling for callers.
            ServiceError::InvalidFrame {
                reason: "undecryptable username link",
            }
        })?;

        Ok(Some(validated_username))
    }
}

/// Splits a username link into its link handle UUID and link entropy.
///
/// `link` must be a full `https://signal.me/#eu/<payload>` URL. The payload is
/// URL-safe base64 (no padding) of the 32-byte entropy followed by the 16-byte
/// handle UUID.
fn parse_username_link(
    link: &url::Url,
) -> Result<
    (
        uuid::Uuid,
        [u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
    ),
    ServiceError,
> {
    if link.scheme() != "https" || link.host_str() != Some("signal.me") {
        return Err(ServiceError::InvalidFrame {
            reason: "username link base is not https://signal.me",
        });
    }

    let fragment =
        link.fragment().ok_or_else(|| ServiceError::InvalidFrame {
            reason: "username link missing fragment",
        })?;
    let mut segments = fragment.split('/');
    if segments.next() != Some("eu") {
        return Err(ServiceError::InvalidFrame {
            reason: "username link must start with #eu/",
        });
    }
    let payload =
        segments.next().ok_or_else(|| ServiceError::InvalidFrame {
            reason: "username link payload missing",
        })?;
    if segments.next().is_some() {
        return Err(ServiceError::InvalidFrame {
            reason: "username link has extra path segments",
        });
    }

    let bytes = BASE64_URL_SAFE_NO_PAD.decode(payload)?;

    let (entropy, rest) = bytes
        .split_first_chunk::<{ usernames::constants::USERNAME_LINK_ENTROPY_SIZE }>()
        .ok_or_else(|| ServiceError::InvalidFrame {
            reason: "username link payload shorter than entropy",
        })?;

    let handle_uuid = uuid::Uuid::from_slice(rest).map_err(|_| {
        ServiceError::InvalidFrame {
            reason: "username link payload missing handle UUID",
        }
    })?;

    Ok((handle_uuid, *entropy))
}

/// The parts of a username link, for [`generate_username_link`].
pub struct UsernameLink {
    pub handle: uuid::Uuid,
    pub entropy: [u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
}

impl UsernameLink {
    fn new(
        handle: &[u8],
        entropy: [u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
    ) -> Result<Self, ServiceError> {
        let handle = uuid::Uuid::from_slice(handle).map_err(|_| {
            ServiceError::InvalidFrame {
                reason: "invalid username link handle",
            }
        })?;
        Ok(Self { handle, entropy })
    }
}

/// Encrypts a username for a link, with new entropy unless there's some.
fn encrypt_for_link(
    username: &usernames::Username,
    entropy: Option<&[u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE]>,
) -> Result<
    (
        [u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
        Vec<u8>,
    ),
    ServiceError,
> {
    usernames::create_for_username(
        &mut rand::rng(),
        username.to_string(),
        entropy,
    )
    .map_err(|_e| ServiceError::InvalidFrame {
        reason: "username too long to encrypt",
    })
}

// Based on libsignal-net
impl SignalWebSocket<Identified> {
    /// Reserves the first of these usernames that's free, for a few minutes.
    /// The server takes 20 at most.
    pub async fn reserve_username<'a>(
        &mut self,
        candidates: &'a [usernames::Username],
    ) -> Result<&'a usernames::Username, ServiceError> {
        use reserve_username_hash_response::Response;
        let username_hashes: Vec<_> = candidates
            .iter()
            .map(|username| username.hash().to_vec())
            .collect();
        let response = AccountsClient::new(self.grpc.authenticated()?)
            .reserve_username_hash(ReserveUsernameHashRequest {
                username_hashes: username_hashes.clone(),
            })
            .await?
            .into_inner();
        match response.response {
            Some(Response::UsernameHash(reserved)) => username_hashes
                .iter()
                .position(|hash| *hash == reserved)
                .map(|index| &candidates[index])
                .ok_or(ServiceError::InvalidFrame {
                    reason: "reserved a username that wasn't asked for",
                }),
            Some(Response::UsernameNotAvailable(_)) => {
                Err(ServiceError::UsernameNotAvailable)
            },
            None => Err(ServiceError::InvalidFrame {
                reason: "empty ReserveUsernameHash response",
            }),
        }
    }

    /// Makes a reserved username the account's, and returns its new link.
    pub async fn confirm_username(
        &mut self,
        username: &usernames::Username,
    ) -> Result<UsernameLink, ServiceError> {
        use confirm_username_hash_response::Response;
        let (entropy, username_ciphertext) = encrypt_for_link(username, None)?;
        let response = AccountsClient::new(self.grpc.authenticated()?)
            .confirm_username_hash(ConfirmUsernameHashRequest {
                username_hash: username.hash().to_vec(),
                zk_proof: username
                    .proof(&rand::random())
                    .expect("valid usernames have a proof"),
                username_ciphertext,
            })
            .await?
            .into_inner();
        match response.response {
            Some(Response::ConfirmedUsernameHash(confirmed)) => {
                UsernameLink::new(&confirmed.username_link_handle, entropy)
            },
            Some(Response::ReservationNotFound(_)) => {
                Err(ServiceError::UsernameNotReserved)
            },
            Some(Response::UsernameNotAvailable(_)) => {
                Err(ServiceError::UsernameNotAvailable)
            },
            None => Err(ServiceError::InvalidFrame {
                reason: "empty ConfirmUsernameHash response",
            }),
        }
    }

    /// Deletes the account's username, which also ends its link.
    pub async fn delete_username(&mut self) -> Result<(), ServiceError> {
        AccountsClient::new(self.grpc.authenticated()?)
            .delete_username_hash(DeleteUsernameHashRequest {})
            .await?;
        Ok(())
    }

    /// Has the account's link lead to `username`, as it's spelled there.
    ///
    /// The link stays the same if `keep` is its entropy. Otherwise there's a
    /// new one, and the one before ends.
    pub async fn set_username_link(
        &mut self,
        username: &usernames::Username,
        keep: Option<&[u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE]>,
    ) -> Result<UsernameLink, ServiceError> {
        use set_username_link_response::Response;
        let (entropy, username_ciphertext) = encrypt_for_link(username, keep)?;
        let response = AccountsClient::new(self.grpc.authenticated()?)
            .set_username_link(SetUsernameLinkRequest {
                username_ciphertext,
                keep_link_handle: keep.is_some(),
            })
            .await?
            .into_inner();
        match response.response {
            Some(Response::UsernameLinkHandle(handle)) => {
                UsernameLink::new(&handle, entropy)
            },
            Some(Response::NoUsernameSet(_)) => {
                Err(ServiceError::UsernameHashNotSet)
            },
            None => Err(ServiceError::InvalidFrame {
                reason: "empty SetUsernameLink response",
            }),
        }
    }
}

/// Builds the `https://signal.me/#eu/<base64url>` link from its parts.
///
/// `entropy` is the 32-byte link entropy; `handle` is the server-assigned
/// link handle UUID. The payload is the URL-safe base64 (no padding) of
/// `entropy || handle`.
pub fn generate_username_link(
    handle: uuid::Uuid,
    entropy: &[u8; usernames::constants::USERNAME_LINK_ENTROPY_SIZE],
) -> url::Url {
    let mut payload = entropy.to_vec();
    payload.extend_from_slice(handle.as_bytes());
    let mut result = String::from("https://signal.me/#eu/");
    BASE64_URL_SAFE_NO_PAD.encode_string(&payload, &mut result);

    url::Url::parse(&result).expect("can only generate valid URLs")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn generate_and_parse_link_round_trip() {
        let entropy = [0x42; usernames::constants::USERNAME_LINK_ENTROPY_SIZE];
        let handle = uuid::uuid!("9d0652a3-dcc3-4d11-975f-74d61598733f");
        // deliberately chosen to round-trip cleanly through URL-safe base64
        let link = generate_username_link(handle, &entropy);
        assert!(link.as_str().starts_with("https://signal.me/#eu/"));

        let (parsed_handle, parsed_entropy) =
            parse_username_link(&link).unwrap();
        assert_eq!(parsed_handle, handle);
        assert_eq!(parsed_entropy, entropy);
    }

    #[test]
    fn parse_link_rejects_wrong_base() {
        let entropy = [0x42; usernames::constants::USERNAME_LINK_ENTROPY_SIZE];
        let handle = uuid::uuid!("9d0652a3-dcc3-4d11-975f-74d61598733f");
        let bad_link = generate_username_link(handle, &entropy)
            .to_string()
            .replace("signal.me", "example.com");
        let bad_link = url::Url::parse(&bad_link).unwrap();
        assert!(parse_username_link(&bad_link).is_err());
    }

    #[test]
    fn parse_link_rejects_missing_eu_marker() {
        let bad_link = url::Url::parse(
            "https://signal.me/#foo/R_rHg5IQLE60Qad5l8rV-6x2TMcVnDYvOV-igYXJj6GK1NuNeE9LKI3V_VZ8IH2p",
        )
        .unwrap();
        assert!(parse_username_link(&bad_link).is_err());
    }

    #[test]
    fn parse_link_rejects_extra_fragment_segments() {
        let bad_link =
            url::Url::parse("https://signal.me/#eu/payload/extra").unwrap();
        assert!(parse_username_link(&bad_link).is_err());
    }
}
