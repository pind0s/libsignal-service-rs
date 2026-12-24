use std::{convert::TryFrom, convert::TryInto};

use libsignal_protocol::{Aci, Pni, ServiceId};
use serde::{Deserialize, Serialize};
use zkgroup::profiles::{ExpiringProfileKeyCredential, ProfileKey};

use crate::sender::GroupV2Id;

use super::GroupDecodingError;

/// What the server calls the newest kind of change we know: ending a group.
pub(crate) const SUPPORTED_CHANGE_EPOCH: u32 = 7;

/// A candidate member for group creation/modification.
///
/// If credential is Some, member will be added with a presentation.
/// If credential is None, member will be added as pending (invite).
#[derive(Clone)]
pub struct GroupMemberCandidate {
    pub service_id: ServiceId,
    pub credential: Option<ExpiringProfileKeyCredential>,
}

impl std::fmt::Debug for GroupMemberCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupCandidate")
            .field("service_id", &self.service_id)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[credential]"),
            )
            .finish()
    }
}

#[derive(Copy, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Role {
    Unknown,
    Default,
    Administrator,
}

#[derive(derive_more::Debug, Clone, Deserialize, Serialize)]
pub struct Member {
    #[serde(with = "aci_serde")]
    pub aci: Aci,
    pub role: Role,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
    pub joined_at_version: u32,
    pub label: Option<String>,
    pub label_emoji: Option<String>,
}

impl PartialEq for Member {
    fn eq(&self, other: &Self) -> bool {
        self.aci == other.aci
    }
}

mod aci_serde {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(p: &Aci, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&p.service_id_string())
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Aci, D::Error>
    where
        D: Deserializer<'de>,
    {
        // We have to go through String deserialization,
        // because Aci does not implement Deserialize (duh).
        let s = std::borrow::Cow::<str>::deserialize(d)?;
        match Aci::parse_from_service_id_string(&s) {
            Some(aci) => Ok(aci),
            None => Err(serde::de::Error::custom("Invalid ACI string")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMember {
    pub address: ServiceId,
    pub role: Role,
    pub added_by_aci: Aci,
    pub timestamp: u64,
}

#[derive(derive_more::Debug, Clone)]
pub struct RequestingMember {
    pub aci: Aci,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
    pub timestamp: u64,
}

impl PartialEq for RequestingMember {
    fn eq(&self, other: &Self) -> bool {
        self.aci == other.aci
    }
}

#[derive(Debug, Clone)]
pub struct BannedMember {
    pub user_id: ServiceId,
    pub timestamp: u64,
}

impl PartialEq for BannedMember {
    fn eq(&self, other: &Self) -> bool {
        self.user_id == other.user_id
    }
}

#[derive(derive_more::Debug, Clone)]
pub struct PromotedMember {
    pub aci: Aci,
    pub pni: Pni,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
}

impl PartialEq for PromotedMember {
    fn eq(&self, other: &Self) -> bool {
        self.aci == other.aci && self.pni == other.pni
    }
}

#[derive(Copy, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AccessRequired {
    Unknown,
    Any,
    Member,
    Administrator,
    Unsatisfiable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessControl {
    pub attributes: AccessRequired,
    pub members: AccessRequired,
    pub add_from_invite_link: AccessRequired,
    pub member_label: AccessRequired,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub title: String,
    pub avatar: String,
    pub disappearing_messages_timer: Option<Timer>,
    pub access_control: Option<AccessControl>,
    pub version: u32,
    pub members: Vec<Member>,
    pub members_pending_profile_key: Vec<PendingMember>,
    pub members_pending_admin_approval: Vec<RequestingMember>,
    pub invite_link_password: Vec<u8>,
    pub description_text: Option<String>,
    pub announcements_only: bool,
    pub members_banned: Vec<BannedMember>,
    pub terminated: bool,
}

/// What a group shows to someone holding its invite link.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupJoinInfo {
    pub title: String,
    pub description_text: Option<String>,
    pub avatar: String,
    pub member_count: u32,
    pub add_from_invite_link: AccessRequired,
    pub version: u32,
    /// The caller has asked to join and awaits an administrator.
    pub pending_admin_approval: bool,
}

impl Group {
    /// The group after a change to the revision that follows this one. If the
    /// change is about someone this group lacks, the group isn't up to date and
    /// has to be fetched.
    pub fn apply(
        &self,
        changes: &GroupChanges,
    ) -> Result<Group, GroupDecodingError> {
        let mut group = self.clone();
        group.version = changes.version;
        for change in &changes.changes {
            group.apply_one(change)?;
        }
        Ok(group)
    }

    fn apply_one(
        &mut self,
        change: &GroupChange,
    ) -> Result<(), GroupDecodingError> {
        match change {
            GroupChange::NewMember { member, .. } => {
                self.add_member(member.clone());
            },
            GroupChange::DeleteMember { aci, .. } => {
                self.members.retain(|member| member.aci != *aci);
            },
            GroupChange::ModifyMemberRole { aci, role } => {
                self.member_mut(*aci)?.role = *role;
            },
            GroupChange::ModifyMemberProfileKey { aci, profile_key } => {
                self.member_mut(*aci)?.profile_key = *profile_key;
            },
            GroupChange::NewPendingMember(invited) => {
                self.members_pending_profile_key.push(invited.clone());
            },
            GroupChange::DeletePendingMember(address) => {
                self.members_pending_profile_key
                    .retain(|invited| invited.address != *address);
            },
            GroupChange::PromotePendingMember { aci, profile_key } => {
                self.accept_invite((*aci).into(), *aci, *profile_key)?;
            },
            GroupChange::PromotePendingPniAciMemberProfileKey(promoted) => {
                self.accept_invite(
                    promoted.pni.into(),
                    promoted.aci,
                    promoted.profile_key,
                )?;
            },
            GroupChange::NewRequestingMember(requesting) => {
                self.members_pending_admin_approval.push(requesting.clone());
            },
            GroupChange::DeleteRequestingMember(aci) => {
                self.members_pending_admin_approval
                    .retain(|requesting| requesting.aci != *aci);
            },
            GroupChange::PromoteRequestingMember { aci, role } => {
                let profile_key = self
                    .members_pending_admin_approval
                    .iter()
                    .find(|requesting| requesting.aci == *aci)
                    .ok_or(GroupDecodingError::UnknownMember)?
                    .profile_key;
                self.add_member(Member {
                    aci: *aci,
                    role: *role,
                    profile_key,
                    joined_at_version: self.version,
                    label: None,
                    label_emoji: None,
                });
            },
            GroupChange::MemberLabel {
                aci,
                label_emoji,
                label_string,
            } => {
                let member = self.member_mut(*aci)?;
                member.label.clone_from(label_string);
                member.label_emoji.clone_from(label_emoji);
            },
            GroupChange::Title(title) => self.title.clone_from(title),
            GroupChange::Avatar(avatar) => self.avatar.clone_from(avatar),
            GroupChange::Description(description) => {
                self.description_text.clone_from(description);
            },
            GroupChange::Timer(timer) => {
                self.disappearing_messages_timer.clone_from(timer);
            },
            GroupChange::AttributeAccess(access) => {
                self.access_control_mut().attributes = *access;
            },
            GroupChange::MemberAccess(access) => {
                self.access_control_mut().members = *access;
            },
            GroupChange::InviteLinkAccess(access) => {
                self.access_control_mut().add_from_invite_link = *access;
            },
            GroupChange::MemberLabelAccess(access) => {
                self.access_control_mut().member_label = *access;
            },
            GroupChange::InviteLinkPassword(password) => {
                self.invite_link_password.clone_from(password);
            },
            GroupChange::AnnouncementOnly(announcements_only) => {
                self.announcements_only = *announcements_only;
            },
            GroupChange::AddBannedMember(banned) => {
                self.members_banned.push(banned.clone());
            },
            GroupChange::DeleteBannedMember(user_id) => {
                self.members_banned
                    .retain(|banned| banned.user_id != *user_id);
            },
            GroupChange::TerminateGroup { .. } => self.terminated = true,
        }
        Ok(())
    }

    /// Whoever joins is neither invited nor asking to join anymore.
    fn add_member(&mut self, member: Member) {
        self.members_pending_profile_key
            .retain(|invited| member.aci != invited.address);
        self.members_pending_admin_approval
            .retain(|requesting| requesting.aci != member.aci);
        self.members.push(member);
    }

    fn accept_invite(
        &mut self,
        invited: ServiceId,
        aci: Aci,
        profile_key: ProfileKey,
    ) -> Result<(), GroupDecodingError> {
        let invite = self
            .members_pending_profile_key
            .iter()
            .position(|member| member.address == invited)
            .ok_or(GroupDecodingError::UnknownMember)?;
        let invite = self.members_pending_profile_key.remove(invite);
        self.add_member(Member {
            aci,
            role: invite.role,
            profile_key,
            joined_at_version: self.version,
            label: None,
            label_emoji: None,
        });
        Ok(())
    }

    fn member_mut(
        &mut self,
        aci: Aci,
    ) -> Result<&mut Member, GroupDecodingError> {
        self.members
            .iter_mut()
            .find(|member| member.aci == aci)
            .ok_or(GroupDecodingError::UnknownMember)
    }

    fn access_control_mut(&mut self) -> &mut AccessControl {
        // Signal-Desktop's defaults
        self.access_control.get_or_insert(AccessControl {
            attributes: AccessRequired::Member,
            members: AccessRequired::Member,
            add_from_invite_link: AccessRequired::Unsatisfiable,
            member_label: AccessRequired::Member,
        })
    }
}

/// What someone did to a group at once.
#[derive(Debug, Clone)]
pub struct GroupChanges {
    pub group_id: GroupV2Id,
    /// A PNI if someone invited by it turns the invite down.
    pub editor: ServiceId,
    pub version: u32,
    /// In the order they apply.
    pub changes: Vec<GroupChange>,
    pub change_epoch: u32,
}

/// A change the server accepted.
#[derive(derive_more::Debug, Clone)]
pub struct SignedGroupChange {
    /// The `group_change` of the `GroupContextV2` that tells the members.
    #[debug(ignore)]
    pub signed: Vec<u8>,
    pub changes: GroupChanges,
}

/// See `GroupsManager::group_log`.
#[derive(Debug, Clone)]
pub struct GroupLogPage {
    pub entries: Vec<GroupLogEntry>,
    /// Where the next page starts; `None` on the last one.
    pub next_revision: Option<u32>,
}

/// One revision of a group.
#[derive(Debug, Clone)]
pub struct GroupLogEntry {
    /// `None` if it's of a kind newer than we know. Then there's a state.
    pub change: Option<GroupChanges>,
    /// The group after the change.
    pub state: Option<Group>,
}

#[derive(derive_more::Debug, Clone)]
pub enum GroupChange {
    NewMember {
        member: Member,
        join_from_invite_link: bool,
    },
    DeleteMember {
        aci: Aci,
        /// Only a member's message can say so: they should also delete the
        /// group's messages.
        delete_data: bool,
    },
    ModifyMemberRole {
        aci: Aci,
        role: Role,
    },
    ModifyMemberProfileKey {
        aci: Aci,
        #[debug(ignore)]
        profile_key: ProfileKey,
    },
    NewPendingMember(PendingMember),
    DeletePendingMember(ServiceId),
    PromotePendingMember {
        aci: Aci,
        #[debug(ignore)]
        profile_key: ProfileKey,
    },
    Title(String),
    Avatar(String),
    Timer(Option<Timer>),
    AttributeAccess(AccessRequired),
    MemberAccess(AccessRequired),
    InviteLinkAccess(AccessRequired),
    NewRequestingMember(RequestingMember),
    DeleteRequestingMember(Aci),
    PromoteRequestingMember {
        aci: Aci,
        role: Role,
    },
    InviteLinkPassword(#[debug(ignore)] Vec<u8>),
    Description(Option<String>),
    AnnouncementOnly(bool),
    AddBannedMember(BannedMember),
    DeleteBannedMember(ServiceId),
    PromotePendingPniAciMemberProfileKey(PromotedMember),
    MemberLabel {
        aci: Aci,
        label_emoji: Option<String>,
        label_string: Option<String>,
    },
    MemberLabelAccess(AccessRequired),
    TerminateGroup {
        /// Only a member's message can say so: everyone should also delete the
        /// group's messages.
        delete_data: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Timer {
    pub duration: u32,
}

// Conversion from and to protobuf definitions

impl TryFrom<i32> for Role {
    type Error = GroupDecodingError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        use crate::proto::member::Role as ProtoRole;
        match crate::proto::member::Role::try_from(value) {
            Ok(ProtoRole::Unknown) => Ok(Role::Unknown),
            Ok(ProtoRole::Default) => Ok(Role::Default),
            Ok(ProtoRole::Administrator) => Ok(Role::Administrator),
            Err(_e) => Err(GroupDecodingError::WrongEnumValue),
        }
    }
}

impl From<Role> for i32 {
    fn from(val: Role) -> Self {
        use crate::proto::member::Role::*;
        match val {
            Role::Unknown => Unknown,
            Role::Default => Default,
            Role::Administrator => Administrator,
        }
        .into()
    }
}

impl TryFrom<i32> for AccessRequired {
    type Error = GroupDecodingError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        use crate::proto::access_control::AccessRequired as ProtoAccessRequired;
        match crate::proto::access_control::AccessRequired::try_from(value) {
            Ok(ProtoAccessRequired::Unknown) => Ok(AccessRequired::Unknown),
            Ok(ProtoAccessRequired::Any) => Ok(AccessRequired::Any),
            Ok(ProtoAccessRequired::Member) => Ok(AccessRequired::Member),
            Ok(ProtoAccessRequired::Administrator) => {
                Ok(AccessRequired::Administrator)
            },
            Ok(ProtoAccessRequired::Unsatisfiable) => {
                Ok(AccessRequired::Unsatisfiable)
            },
            Err(_e) => Err(GroupDecodingError::WrongEnumValue),
        }
    }
}

impl From<AccessRequired> for i32 {
    fn from(val: AccessRequired) -> Self {
        use crate::proto::access_control::AccessRequired::*;
        match val {
            AccessRequired::Unknown => Unknown,
            AccessRequired::Any => Any,
            AccessRequired::Member => Member,
            AccessRequired::Administrator => Administrator,
            AccessRequired::Unsatisfiable => Unsatisfiable,
        }
        .into()
    }
}

impl TryFrom<crate::proto::AccessControl> for AccessControl {
    type Error = GroupDecodingError;

    fn try_from(
        value: crate::proto::AccessControl,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            attributes: value.attributes.try_into()?,
            members: value.members.try_into()?,
            add_from_invite_link: value.add_from_invite_link.try_into()?,
            member_label: value.member_label.try_into()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn aci(id: u8) -> Aci {
        Aci::from_uuid_bytes([id; 16])
    }

    fn member(id: u8, role: Role) -> Member {
        Member {
            aci: aci(id),
            role,
            profile_key: ProfileKey::create([id; 32]),
            joined_at_version: 0,
            label: None,
            label_emoji: None,
        }
    }

    /// 1 is an administrator, 2 a member.
    fn group() -> Group {
        Group {
            title: "Fish".into(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            version: 4,
            members: vec![
                member(1, Role::Administrator),
                member(2, Role::Default),
            ],
            members_pending_profile_key: vec![],
            members_pending_admin_approval: vec![],
            invite_link_password: vec![],
            description_text: None,
            announcements_only: false,
            members_banned: vec![],
            terminated: false,
        }
    }

    fn changes(changes: Vec<GroupChange>) -> GroupChanges {
        GroupChanges {
            group_id: [0; 32],
            editor: aci(1).into(),
            version: 5,
            changes,
            change_epoch: 0,
        }
    }

    #[test]
    fn accepting_an_invite_by_pni_ends_the_one_by_aci_too() {
        let pni = Pni::from_uuid_bytes([3; 16]);
        let invite = |address| PendingMember {
            address,
            role: Role::Default,
            added_by_aci: aci(1),
            timestamp: 0,
        };
        let mut before = group();
        before.members_pending_profile_key =
            vec![invite(pni.into()), invite(aci(3).into())];
        let after = before
            .apply(&changes(vec![
                GroupChange::PromotePendingPniAciMemberProfileKey(
                    PromotedMember {
                        aci: aci(3),
                        pni,
                        profile_key: ProfileKey::create([3; 32]),
                    },
                ),
            ]))
            .unwrap();
        assert!(after.members_pending_profile_key.is_empty());
        assert_eq!(after.version, 5);
        let joined = &after.members[2];
        assert_eq!((joined.aci, joined.joined_at_version), (aci(3), 5));
        assert_eq!(joined.profile_key, ProfileKey::create([3; 32]));
    }

    #[test]
    fn a_removed_admin_leaves_the_rest() {
        let after = group()
            .apply(&changes(vec![
                GroupChange::DeleteMember {
                    aci: aci(1),
                    delete_data: false,
                },
                GroupChange::ModifyMemberRole {
                    aci: aci(2),
                    role: Role::Administrator,
                },
                GroupChange::AddBannedMember(BannedMember {
                    user_id: aci(1).into(),
                    timestamp: 0,
                }),
            ]))
            .unwrap();
        assert_eq!(after.members, [member(2, Role::Administrator)]);
        assert_eq!(after.members[0].role, Role::Administrator);
        assert_eq!(after.members_banned[0].user_id, aci(1));
    }

    #[test]
    fn an_approved_request_becomes_a_member() {
        let approval = changes(vec![GroupChange::PromoteRequestingMember {
            aci: aci(3),
            role: Role::Default,
        }]);
        assert_matches!(
            group().apply(&approval),
            Err(GroupDecodingError::UnknownMember)
        );
        let mut before = group();
        before.members_pending_admin_approval = vec![RequestingMember {
            aci: aci(3),
            profile_key: ProfileKey::create([3; 32]),
            timestamp: 0,
        }];
        let after = before.apply(&approval).unwrap();
        assert!(after.members_pending_admin_approval.is_empty());
        assert_eq!(after.members[2].aci, aci(3));
        assert_eq!(after.members[2].profile_key, ProfileKey::create([3; 32]));
    }
}
