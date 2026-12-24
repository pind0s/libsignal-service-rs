//! Everything needed to support [Signal Groups v2](https://signal.org/blog/new-groups/)
mod invite_link;
mod manager;
mod model;
mod operations;
pub mod utils;

pub use invite_link::{GroupInviteLink, GroupInviteLinkError};
pub use manager::{
    decrypt_group, CredentialsCache, CredentialsCacheError, GroupsManager,
    InMemoryCredentialsCache,
};
pub(crate) use model::SUPPORTED_CHANGE_EPOCH;
pub use model::{
    AccessControl, AccessRequired, BannedMember, Group, GroupChange,
    GroupChanges, GroupJoinInfo, GroupLogEntry, GroupLogPage,
    GroupMemberCandidate, Member, PendingMember, PromotedMember,
    RequestingMember, Role, SignedGroupChange, Timer,
};
pub use operations::{GroupDecodingError, GroupOperations};
