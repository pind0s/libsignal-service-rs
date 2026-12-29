use std::{collections::HashMap, convert::TryInto};

use crate::{
    configuration::Endpoint,
    groups_v2::{
        model::{
            Group, GroupChange, GroupChanges, GroupJoinInfo, GroupLogEntry,
            GroupLogPage, SignedGroupChange,
        },
        operations::{GroupDecodingError, GroupOperations},
        GroupInviteLink,
    },
    prelude::{PushService, ServiceError},
    proto::GroupContextV2,
    push_service::{
        HttpAuth, HttpAuthOverride, ServiceIds, SignalServiceResponse,
    },
    utils::BASE64_RELAXED,
};

use base64::prelude::*;
use bytes::Bytes;
use chrono::{Days, NaiveDate, NaiveTime, Utc};
use prost::Message;
use rand::{CryptoRng, Rng};
use reqwest::Method;
use serde::Deserialize;
use zkgroup::{
    auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse},
    groups::{GroupMasterKey, GroupSecretParams},
    ServerPublicParams,
};

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemporalCredential {
    credential: String,
    redemption_time: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialResponse {
    credentials: Vec<TemporalCredential>,
}

impl CredentialResponse {
    pub fn parse(
        self,
    ) -> Result<HashMap<u64, AuthCredentialWithPniResponse>, ServiceError> {
        self.credentials
            .into_iter()
            .map(|c| {
                let bytes = BASE64_RELAXED.decode(c.credential)?;
                let data = AuthCredentialWithPniResponse::new(&bytes)?;
                Ok((c.redemption_time, data))
            })
            .collect::<Result<_, ServiceError>>()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialsCacheError {
    #[error("failed to read values from cache: {0}")]
    ReadError(String),
    #[error("failed to write values from cache: {0}")]
    WriteError(String),
}

/// Global cache for groups v2 credentials, as demonstrated in the libsignal-service
/// java library of Signal-Android.
///
/// A basic in-memory implementation is provided with `InMemoryCredentialsCache`.
pub trait CredentialsCache {
    fn clear(&mut self) -> Result<(), CredentialsCacheError>;

    /// Get an entry of the cache, key usually represents the day number since EPOCH.
    fn get(
        &self,
        key: &u64,
    ) -> Result<Option<&AuthCredentialWithPniResponse>, CredentialsCacheError>;

    /// Overwrite the entire contents of the cache with new data.
    fn write(
        &mut self,
        map: HashMap<u64, AuthCredentialWithPniResponse>,
    ) -> Result<(), CredentialsCacheError>;
}

#[derive(Clone, Default)]
pub struct InMemoryCredentialsCache {
    map: HashMap<u64, AuthCredentialWithPniResponse>,
}

impl CredentialsCache for InMemoryCredentialsCache {
    fn clear(&mut self) -> Result<(), CredentialsCacheError> {
        self.map.clear();
        Ok(())
    }

    fn get(
        &self,
        key: &u64,
    ) -> Result<Option<&AuthCredentialWithPniResponse>, CredentialsCacheError>
    {
        Ok(self.map.get(key))
    }

    fn write(
        &mut self,
        map: HashMap<u64, AuthCredentialWithPniResponse>,
    ) -> Result<(), CredentialsCacheError> {
        self.map = map;
        Ok(())
    }
}

impl<T: CredentialsCache> CredentialsCache for &mut T {
    fn clear(&mut self) -> Result<(), CredentialsCacheError> {
        (**self).clear()
    }

    fn get(
        &self,
        key: &u64,
    ) -> Result<Option<&AuthCredentialWithPniResponse>, CredentialsCacheError>
    {
        (**self).get(key)
    }

    fn write(
        &mut self,
        map: HashMap<u64, AuthCredentialWithPniResponse>,
    ) -> Result<(), CredentialsCacheError> {
        (**self).write(map)
    }
}

pub struct GroupsManager<C: CredentialsCache> {
    service_ids: ServiceIds,
    identified_push_service: PushService,
    credentials_cache: C,
    server_public_params: ServerPublicParams,
}

impl<C: CredentialsCache> GroupsManager<C> {
    pub fn new(
        service_ids: ServiceIds,
        identified_push_service: PushService,
        credentials_cache: C,
        server_public_params: ServerPublicParams,
    ) -> Self {
        Self {
            service_ids,
            identified_push_service,
            credentials_cache,
            server_public_params,
        }
    }

    pub async fn get_authorization_for_today<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        group_secret_params: GroupSecretParams,
    ) -> Result<HttpAuth, ServiceError> {
        let (today, today_plus_7_days) = current_days_seconds();

        let auth_credential_response = if let Some(auth_credential_response) =
            self.credentials_cache.get(&today)?
        {
            auth_credential_response
        } else {
            let path =
            format!("/v1/certificate/auth/group?redemptionStartSeconds={}&redemptionEndSeconds={}&pniAsServiceId=true", today, today_plus_7_days);

            let credentials_response: CredentialResponse = self
                .identified_push_service
                .request(
                    Method::GET,
                    Endpoint::service(path),
                    HttpAuthOverride::NoOverride,
                )?
                .send()
                .await?
                .service_error_for_status()
                .await?
                .json()
                .await?;
            self.credentials_cache
                .write(credentials_response.parse()?)?;
            self.credentials_cache.get(&today)?.ok_or({
                ServiceError::InvalidFrame {
                    reason:
                        "credentials received did not contain requested day",
                }
            })?
        };

        self.get_authorization_string(
            csprng,
            group_secret_params,
            auth_credential_response.clone(),
            today,
        )
    }

    fn get_authorization_string<R: Rng + CryptoRng>(
        &self,
        csprng: &mut R,
        group_secret_params: GroupSecretParams,
        credential_response: AuthCredentialWithPniResponse,
        today: u64,
    ) -> Result<HttpAuth, ServiceError> {
        let redemption_time = zkgroup::Timestamp::from_epoch_seconds(today);

        let auth_credential_bytes =
            zkgroup::serialize(&credential_response.receive(
                &self.server_public_params,
                self.service_ids.aci(),
                self.service_ids.pni(),
                redemption_time,
            )?);

        let auth_credential =
            AuthCredentialWithPni::new(&auth_credential_bytes)
                .expect("just validated");

        let mut random_bytes = [0u8; 32];
        csprng.fill_bytes(&mut random_bytes);

        let auth_credential_presentation =
            zkgroup::serialize(&auth_credential.present(
                &self.server_public_params,
                &group_secret_params,
                random_bytes,
            ));

        // see simpleapi.rs GroupSecretParams_getPublicParams, everything is bincode encoded
        // across the boundary of Rust/Java
        let username = hex::encode(bincode::serialize(
            &group_secret_params.get_public_params(),
        )?);

        let password = hex::encode(&auth_credential_presentation);

        Ok(HttpAuth { username, password })
    }

    pub async fn fetch_encrypted_group<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
    ) -> Result<crate::proto::Group, ServiceError> {
        let group_master_key = GroupMasterKey::new(
            master_key_bytes
                .try_into()
                .map_err(|_| ServiceError::GroupsV2Error)?,
        );
        let group_secret_params =
            GroupSecretParams::derive_from_master_key(group_master_key);
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        self.identified_push_service.get_group(authorization).await
    }

    pub async fn create_group<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
        group: crate::proto::Group,
    ) -> Result<Group, ServiceError> {
        let group_secret_params = secret_params(master_key_bytes)?;
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        let group = self
            .identified_push_service
            .put_group(authorization, group)
            .await?
            .group
            .ok_or(ServiceError::GroupsV2Error)?;
        Ok(GroupOperations::new(group_secret_params).decrypt_group(group)?)
    }

    /// The `version` of the actions is the group's plus one. If someone else
    /// got there first, this fails with `ServiceError::GroupChangeConflict`.
    pub async fn modify_group<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
        actions: crate::proto::group_change::Actions,
    ) -> Result<SignedGroupChange, ServiceError> {
        self.patch_group(csprng, master_key_bytes, actions, None)
            .await
    }

    /// For a non-member: joining or asking to join through the link, or
    /// withdrawing that request.
    pub async fn modify_group_from_invite_link<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        link: &GroupInviteLink,
        actions: crate::proto::group_change::Actions,
    ) -> Result<SignedGroupChange, ServiceError> {
        self.patch_group(
            csprng,
            &link.master_key,
            actions,
            Some(&link.password),
        )
        .await
    }

    async fn patch_group<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
        actions: crate::proto::group_change::Actions,
        invite_link_password: Option<&[u8]>,
    ) -> Result<SignedGroupChange, ServiceError> {
        let group_secret_params = secret_params(master_key_bytes)?;
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        let change = self
            .identified_push_service
            .patch_group(authorization, actions, invite_link_password)
            .await?
            .group_change
            .ok_or(ServiceError::GroupsV2Error)?;
        Ok(SignedGroupChange {
            signed: change.encode_to_vec(),
            changes: GroupOperations::new(group_secret_params)
                .decrypt_group_change(change)?,
        })
    }

    /// The group's changes from `from_revision` on, a page at a time. The last
    /// entry of each page has the group's state, and with `with_first_state` the
    /// first one too.
    ///
    /// Fails with `ServiceError::NotAGroupMember` for those who are only
    /// invited, and for revisions from before we joined. See
    /// `joined_at_revision`.
    pub async fn group_log<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
        from_revision: u32,
        with_first_state: bool,
    ) -> Result<GroupLogPage, ServiceError> {
        let group_secret_params = secret_params(master_key_bytes)?;
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        let (log, next_revision) = self
            .identified_push_service
            .get_group_log(authorization, from_revision, with_first_state)
            .await?;
        let entries = decrypt_log(
            &GroupOperations::new(group_secret_params),
            log.group_changes,
        )?;
        Ok(GroupLogPage {
            entries,
            next_revision,
        })
    }

    /// The revision that last made us a member.
    pub async fn joined_at_revision<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
    ) -> Result<u32, ServiceError> {
        let authorization = self
            .get_authorization_for_today(
                csprng,
                secret_params(master_key_bytes)?,
            )
            .await?;
        let member = self
            .identified_push_service
            .get_group_joined_at_version(authorization)
            .await?;
        Ok(member.joined_at_version)
    }

    /// What the link's holder may see of the group before joining. Whoever has
    /// asked to join may leave the password empty.
    pub async fn group_join_info<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        link: &GroupInviteLink,
    ) -> Result<GroupJoinInfo, ServiceError> {
        let group_secret_params = secret_params(&link.master_key)?;
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        let info = self
            .identified_push_service
            .get_group_join_info(authorization, &link.password)
            .await?;
        Ok(GroupOperations::new(group_secret_params)
            .decrypt_group_join_info(info)?)
    }

    pub fn server_public_params(&self) -> &ServerPublicParams {
        &self.server_public_params
    }

    /// Encrypts and uploads a group avatar; returns the key for
    /// `GroupOperations::build_modify_avatar_action`.
    pub async fn upload_avatar<R: Rng + CryptoRng>(
        &mut self,
        csprng: &mut R,
        master_key_bytes: &[u8],
        avatar: &[u8],
    ) -> Result<String, ServiceError> {
        let group_secret_params = secret_params(master_key_bytes)?;
        let ciphertext = GroupOperations::new(group_secret_params)
            .encrypt_avatar(avatar, csprng);
        let authorization = self
            .get_authorization_for_today(csprng, group_secret_params)
            .await?;
        let form = self
            .identified_push_service
            .get_group_avatar_upload_form(authorization)
            .await?;
        self.identified_push_service
            .upload_to_cdn0(form.into(), ciphertext)
            .await
    }

    #[tracing::instrument(
        skip(self, group_secret_params),
        fields(path = %path[..4.min(path.len())]),
    )]
    pub async fn retrieve_avatar(
        &self,
        path: &str,
        group_secret_params: GroupSecretParams,
    ) -> Result<Option<Vec<u8>>, ServiceError> {
        let avatar = self.identified_push_service.get_avatar(path).await?;
        Ok(GroupOperations::new(group_secret_params).decrypt_avatar(&avatar))
    }

    /// What a member's message says they changed, once it's sure that the
    /// server accepted it for this group.
    pub fn decrypt_group_context(
        &self,
        group_context: GroupContextV2,
    ) -> Result<Option<GroupChanges>, GroupDecodingError> {
        let delete_data = group_context.delete_data;
        match (group_context.master_key, group_context.group_change) {
            (Some(master_key), Some(group_change)) => {
                let master_key_bytes: [u8; 32] = master_key
                    .try_into()
                    .map_err(|_| GroupDecodingError::WrongBlob)?;
                let group_master_key = GroupMasterKey::new(master_key_bytes);
                let group_secret_params =
                    GroupSecretParams::derive_from_master_key(group_master_key);
                let encrypted_group_change =
                    Message::decode(Bytes::from(group_change))?;
                let mut group_change =
                    GroupOperations::new(group_secret_params)
                        .decrypt_signed_group_change(
                            encrypted_group_change,
                            &self.server_public_params,
                        )?;
                if let Some(delete_data) = delete_data {
                    mark_deleted_data(&mut group_change, &delete_data);
                }
                Ok(Some(group_change))
            },
            _ => Ok(None),
        }
    }
}

fn mark_deleted_data(
    changes: &mut GroupChanges,
    deleted: &crate::proto::group_context_v2::DeleteData,
) {
    for change in &mut changes.changes {
        match change {
            GroupChange::DeleteMember { aci, delete_data } => {
                let aci = uuid::Uuid::from(*aci);
                *delete_data = deleted
                    .member_acis
                    .iter()
                    .any(|member| member.as_slice() == aci.as_bytes());
            },
            GroupChange::TerminateGroup { delete_data } => {
                *delete_data = deleted.terminate();
            },
            _ => {},
        }
    }
}

fn decrypt_log(
    operations: &GroupOperations,
    log: Vec<crate::proto::group_changes::GroupChangeState>,
) -> Result<Vec<GroupLogEntry>, GroupDecodingError> {
    log.into_iter()
        .map(|entry| {
            let change = entry
                .group_change
                .map(|change| operations.decrypt_group_change(change))
                .transpose();
            let change = match change {
                // The server adds the state to these.
                Err(GroupDecodingError::NewerChangeEpoch(_)) => None,
                change => change?,
            };
            let state = entry
                .group_state
                .map(|state| operations.decrypt_group(state))
                .transpose()?;
            Ok(GroupLogEntry { change, state })
        })
        .collect()
}

fn secret_params(
    master_key_bytes: &[u8],
) -> Result<GroupSecretParams, ServiceError> {
    let master_key = GroupMasterKey::new(
        master_key_bytes
            .try_into()
            .map_err(|_| ServiceError::GroupsV2Error)?,
    );
    Ok(GroupSecretParams::derive_from_master_key(master_key))
}

pub fn decrypt_group(
    master_key_bytes: &[u8],
    encrypted_group: crate::proto::Group,
) -> Result<Group, ServiceError> {
    let group_master_key = GroupMasterKey::new(
        master_key_bytes
            .try_into()
            .expect("wrong master key bytes length"),
    );
    let group_secret_params =
        GroupSecretParams::derive_from_master_key(group_master_key);

    Ok(GroupOperations::new(group_secret_params)
        .decrypt_group(encrypted_group)?)
}

fn current_days_seconds() -> (u64, u64) {
    let days_seconds = |date: NaiveDate| {
        date.and_time(NaiveTime::from_hms_opt(0, 0, 0).unwrap())
            .and_utc()
            .timestamp() as u64
    };

    let today = Utc::now().naive_utc().date();
    let today_plus_7_days = today + Days::new(7);

    (days_seconds(today), days_seconds(today_plus_7_days))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use libsignal_protocol::Aci;

    use super::*;
    use crate::proto::{
        group_change::{actions, Actions},
        group_changes::GroupChangeState,
        group_context_v2::DeleteData,
    };

    #[test]
    fn a_message_says_whose_data_goes_with_them() {
        let removal = |id| GroupChange::DeleteMember {
            aci: Aci::from_uuid_bytes([id; 16]),
            delete_data: false,
        };
        let mut changes = GroupChanges {
            group_id: [0; 32],
            editor: Aci::from_uuid_bytes([1; 16]).into(),
            version: 1,
            changes: vec![removal(2), removal(3)],
            change_epoch: 0,
        };
        let deleted = DeleteData {
            member_acis: vec![vec![2; 16]],
            terminate: None,
        };
        mark_deleted_data(&mut changes, &deleted);
        assert_matches!(
            changes.changes.as_slice(),
            [
                GroupChange::DeleteMember {
                    delete_data: true,
                    ..
                },
                GroupChange::DeleteMember {
                    delete_data: false,
                    ..
                },
            ]
        );
    }

    /// The first entry has no group ID, and one of a newer kind only its state.
    #[test]
    fn the_whole_log_decrypts() {
        let operations = GroupOperations::new(secret_params(&[2; 32]).unwrap());
        let admin = operations
            .build_remove_member_action(Aci::from_uuid_bytes([1; 16]))
            .unwrap()
            .deleted_user_id;
        let change = |version, change_epoch| crate::proto::GroupChange {
            actions: Actions {
                source_user_id: admin.clone(),
                version,
                modify_announcements_only: Some(
                    actions::ModifyAnnouncementsOnlyAction {
                        announcements_only: true,
                    },
                ),
                ..Default::default()
            }
            .encode_to_vec(),
            server_signature: vec![],
            change_epoch,
        };
        let log = vec![
            GroupChangeState {
                group_change: Some(change(0, 0)),
                group_state: None,
            },
            GroupChangeState {
                group_change: Some(change(1, u32::MAX)),
                group_state: Some(crate::proto::Group {
                    version: 1,
                    ..Default::default()
                }),
            },
        ];
        let entries = decrypt_log(&operations, log).unwrap();
        assert_eq!(entries[0].change.as_ref().unwrap().version, 0);
        assert!(entries[1].change.is_none());
        assert_eq!(entries[1].state.as_ref().unwrap().version, 1);
    }
}
