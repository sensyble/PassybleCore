//! Shared vaults: Family and Teams vaults, department vaults and direct shares. A shared vault is
//! an ordinary vault whose key is wrapped with HPKE for each member's keyset ([`UserKeyset`])
//! instead of a master password, under a members list that a manager signs.

pub(crate) mod contacts;
pub(crate) mod emergency;
pub(crate) mod handover;
pub(crate) mod keys;
pub(crate) mod members;
pub(crate) mod org_recovery;
pub(crate) mod xwing;

use serde::{Deserialize, Serialize};

pub use contacts::{
    ContactPin, MemberPin, PinProblem, PinSource, PinStatus, ORG_SCOPE_PREFIX, PERSONAL_SCOPE,
};
pub use emergency::{
    emergency_grant_needs_upgrade, emergency_grant_quantum_resistant, EmergencyAccess,
    EmergencyGrant, EmergencyGrantCreated, EMERGENCY_GRANT_V1, EMERGENCY_GRANT_V2,
};
pub use handover::{
    HandoverChoice, HandoverDecision, HandoverPreview, TakeoverPreview, VaultHandover,
    VaultHandoverCreated,
};
pub use keys::{
    all_have_kem, hybrid_open, hybrid_seal, public_keys_fingerprint, public_keys_has_kem,
    public_keys_verify, HybridWrap, PublicKeys, UserKeyset, WrapSuite,
};
pub(crate) use members::CertRef;
pub use org_recovery::{
    admin_recovery_approve, admin_recovery_request, org_recovery_create,
    org_recovery_quantum_resistant, org_recovery_rewrap, org_recovery_upgrade_ready,
    org_recovery_verify, recovery_approval_quantum_resistant, recovery_request_code,
    AdminRecoveryUse, AdminWrap, OrgKind, ORG_RECOVERY_V1, ORG_RECOVERY_V2,
    OrgRecoveryKey, RecoveryApproval,
    RecoveryEnrollment, RecoveryRequest, RecoveryRequestPublic,
};

/// What a member may do in a shared vault. Ordered from the most to the least access.
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    /// Edit, and add or remove people (sign the members list).
    Manage,
    /// Add, change and delete items.
    Edit,
    /// See everything, change nothing. The file's host refuses a viewer's upload; the vault key
    /// itself can't tell a viewer from an editor.
    View,
    /// Use logins without seeing their passwords. Enforced by the apps only: the device holds the
    /// vault key, so a modified app could read everything.
    Fill,
}

impl MemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            MemberRole::Manage => "manage",
            MemberRole::Edit => "edit",
            MemberRole::View => "view",
            MemberRole::Fill => "fill",
        }
    }

    /// A role as written in a members list. An unknown role (from a later version) is read as
    /// the least access, [`MemberRole::Fill`].
    pub fn parse(s: &str) -> MemberRole {
        match s {
            "manage" => MemberRole::Manage,
            "edit" => MemberRole::Edit,
            "view" => MemberRole::View,
            _ => MemberRole::Fill,
        }
    }

    /// May add, change and delete items.
    pub fn can_edit(self) -> bool {
        matches!(self, MemberRole::Manage | MemberRole::Edit)
    }

    /// May see and copy passwords and other secrets (not [`MemberRole::Fill`]).
    pub fn can_reveal(self) -> bool {
        self != MemberRole::Fill
    }

    /// May change the members list.
    pub fn can_manage(self) -> bool {
        self == MemberRole::Manage
    }
}

/// What kind of shared vault it is, for the apps' wording.
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedKind {
    /// An organisation's shared vault: a department vault of a team, or a family's vault.
    Org,
    /// A few people sharing with each other ("Shared with Bob"), usually two members.
    Direct,
}

impl SharedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SharedKind::Org => "org",
            SharedKind::Direct => "direct",
        }
    }

    /// An unknown kind (from a later version) reads as [`SharedKind::Org`].
    pub fn parse(s: &str) -> SharedKind {
        match s {
            "direct" => SharedKind::Direct,
            _ => SharedKind::Org,
        }
    }
}

/// One member as the apps show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct MemberInfo {
    pub account: String,
    pub role: MemberRole,
    /// The group the member was added through ("via Engineering"), if any.
    pub group: Option<String>,
    /// Fingerprint of the member's keys, to compare with them.
    pub fingerprint: String,
    pub added_by: String,
    pub added_at: i64,
    /// In a quantum-resistant vault: listed, but without access until they update Passyble (a
    /// manager upgraded the vault while they used an older version). A manager's app gives it
    /// back on its own once they have published X-Wing keys ([`crate::Vault::pq_maintain`]). Also
    /// for a member whose X-Wing key isn't signed by them, in a list by a test build of 0.2:
    /// [`Self::unsigned_key`]. In a classic vault: a member whose key in the list is unusable, until
    /// a manager replaces it: [`Self::unusable_key`].
    #[serde(default)]
    pub waiting: bool,
    /// Tells the two kinds of `waiting` apart. `true`: this member may still open the vault, but nothing
    /// shows that the X-Wing key in the list is theirs (somebody else may have put it there), so they are
    /// without access after the next change of the members or the key unless a manager's app sees their
    /// published keys first. `false` with `waiting`: no access.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub unsigned_key: bool,
    /// Nothing can be encrypted for the key listed for this member, so they have no access, and an update
    /// doesn't help: they sign in again, which makes them new keys, and a manager confirms those. Only in
    /// a classic vault; `waiting` is `true` too. `waiting` without this and without `unsigned_key`: they
    /// need to update Passyble, then a manager's app lets them in.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub unusable_key: bool,
}

/// A shared vault's members list and this device's place in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SharedInfo {
    pub vault_id: String,
    pub kind: SharedKind,
    /// The organisation it belongs to, if the creator named one.
    pub org: Option<String>,
    pub created_by: String,
    pub created_at: i64,
    /// Bumped with every list change; `key_epoch` with every key rotation.
    pub epoch: u64,
    pub key_epoch: u64,
    /// Who signed the current list.
    pub signed_by: String,
    /// This device's account and its role.
    pub account: String,
    pub role: MemberRole,
    /// Every member, sorted by account.
    pub members: Vec<MemberInfo>,
    /// `false` when the list could not be traced back to the vault's creation (first open on this
    /// device): the app should show the signer and fingerprint before the user relies on it.
    pub anchored: bool,
    /// Fingerprint of the signer's keys ([`Self::signed_by`]), to compare with them. `None` when
    /// the signer is no longer in the list; the app then shows the current managers' fingerprints.
    pub signer_fingerprint: Option<String>,
    /// The vault is quantum-resistant (file version 5): its key is wrapped with X-Wing (ML-KEM-768
    /// + X25519) for every member and with nothing else.
    #[serde(default)]
    pub quantum_resistant: bool,
    /// Somebody who left still has the vault key, and no manager's device has replaced it yet. Every
    /// member sees this. Until one does, what anybody saves is encrypted with the old key.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub key_change_due: bool,
    /// An older copy, open to read only ([`crate::Vault::open_old_copy`]).
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub old_copy: bool,
}

/// Whether a shared vault is quantum-resistant and who holds it back ([`crate::Vault::pq_status`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct QuantumStatus {
    /// File version 5: every wrap of the vault key is X-Wing.
    pub quantum_resistant: bool,
    /// Accounts, sorted. Not yet quantum-resistant: the members without published X-Wing keys
    /// (they use an older Passyble; "N members use an older Passyble"). Quantum-resistant: the
    /// members waiting for access ([`MemberInfo::waiting`]), this account left out.
    pub behind: Vec<String>,
    /// This device may press "Upgrade now": it manages the vault, has X-Wing keys, and the vault
    /// is not yet version 5.
    pub can_upgrade: bool,
    /// Some waiting member has published X-Wing keys: [`crate::Vault::pq_maintain`] gives them
    /// access (a manager's device).
    pub can_grant: bool,
}

impl SharedInfo {
    /// The other members of a direct share, for "Shared with Bob".
    pub fn others(&self) -> impl Iterator<Item = &MemberInfo> {
        self.members.iter().filter(|m| m.account != self.account)
    }
}

/// One change to a members list; [`crate::Vault::change_members`] applies several at once
/// under one signature (two, if this account leaves and makes somebody else a manager at once: its
/// leave is then a list of its own). JSON (WebAssembly): `{"op": "add", "keys", "role", "group"}`, `{"op":
/// "set_role", "account", "role"}`, `{"op": "set_group", "account", "group"}`, `{"op":
/// "replace_keys", "keys"}`, `{"op": "remove", "account"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum MemberChange {
    /// Adds an account with keys the manager has confirmed, optionally on behalf of a group.
    Add {
        keys: PublicKeys,
        role: MemberRole,
        group: Option<String>,
    },
    SetRole {
        account: String,
        role: MemberRole,
    },
    SetGroup {
        account: String,
        group: Option<String>,
    },
    /// The member set up new keys (a lost home vault). Rotates the vault key, as the old private
    /// key may be in someone else's hands.
    ReplaceKeys {
        keys: PublicKeys,
    },
    /// Removes the member and rotates the vault key. A manager may remove themselves (leave)
    /// while another manager remains; see [`crate::Vault::leave_shared`].
    Remove {
        account: String,
    },
}

impl MemberChange {
    /// The account it changes.
    pub(crate) fn account(&self) -> &str {
        match self {
            MemberChange::Add { keys, .. } | MemberChange::ReplaceKeys { keys } => &keys.account,
            MemberChange::SetRole { account, .. }
            | MemberChange::SetGroup { account, .. }
            | MemberChange::Remove { account } => account,
        }
    }
}

/// One member of a group (a department) as the account service lists it, with the keys the
/// manager confirmed: [`crate::Vault::sync_group`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct GroupMember {
    pub keys: PublicKeys,
    pub role: MemberRole,
}

/// A shared vault's file for an app that uploads it itself: [`crate::Vault::upload_copy_marked`].
#[cfg(feature = "sync-core")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct UploadCopy {
    /// The encrypted file for the server, without what only this device needs.
    pub file: Vec<u8>,
    /// For [`crate::Vault::mark_uploaded`] once the server has it.
    pub mark: String,
}

/// What a merge or an open did to the members list on this device's behalf, for a notice
/// ("Your change to Engineering was applied again"): [`crate::Vault::take_members_notice`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct MembersNotice {
    /// Changes that lost to a concurrent list and were applied again on top of the winner. Save
    /// and upload the vault.
    pub reapplied: Vec<MemberChange>,
    /// Changes that lost and could not be applied again (no longer a manager, or the change no
    /// longer makes sense). The app tells the user.
    pub dropped: Vec<MemberChange>,
    /// The vault key was rotated because a manager who left still had it (their device made the key it
    /// replaces). Save and upload the vault.
    pub rotated_after_leave: bool,
    /// Accounts that could open the vault before and can't now, since one of these changes made a new
    /// key and nothing shows that the X-Wing key listed for them is theirs (a list by a test build of
    /// 0.2), or in a classic vault the key listed for them can't be used
    /// ([`MemberInfo::unusable_key`]). They get it back as any waiting member
    /// ([`MemberInfo::waiting`]). Take the notice after [`crate::Vault::pq_maintain`]: with their
    /// published keys it keeps them in, or lets them back in, and only those still without access
    /// are named.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = []))]
    pub lost_access: Vec<String>,
    /// A manager who left still has the vault key, and this device could not replace it. It tries again
    /// with every save. Also said, once for each key, when this account is the only manager and the server
    /// takes no new list from it: what is added goes up with that key. Until it works or another manager's device does it, what is added stays readable
    /// for the one who left if they get the file. The app says so.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub key_change_failed: bool,
    /// A new key the user asked for ([`crate::Vault::rotate_shared_key`],
    /// [`crate::Vault::pq_upgrade_now`]) was given up, since the server takes no members list from this
    /// account any more: the vault has the key from before again. The app says so.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub own_key_change_undone: bool,
}

impl MembersNotice {
    pub(crate) fn is_empty(&self) -> bool {
        self.reapplied.is_empty()
            && self.dropped.is_empty()
            && !self.rotated_after_leave
            && self.lost_access.is_empty()
            && !self.key_change_failed
            && !self.own_key_change_undone
    }

    pub(crate) fn absorb(&mut self, other: MembersNotice) {
        self.reapplied.extend(other.reapplied);
        self.dropped.extend(other.dropped);
        self.rotated_after_leave |= other.rotated_after_leave;
        // A later try that worked settles it.
        self.key_change_failed =
            other.key_change_failed || (self.key_change_failed && !other.rotated_after_leave);
        self.own_key_change_undone |= other.own_key_change_undone;
        self.lost_access.extend(other.lost_access);
        self.lost_access.sort();
        self.lost_access.dedup();
    }
}

/// What a device remembers about a shared vault between opens, so a host can't hand it an older
/// members list (a removed member put back) or another vault under the same id: the vault's
/// genesis and the lists it accepted, the newest last. Kept in the home vault's settings
/// ([`crate::Vault::remember_share_trust`]), so the user's other devices know it too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareTrust {
    pub vault_id: String,
    /// Digest of the vault's genesis.
    pub genesis: String,
    pub(crate) path: Vec<CertRef>,
    /// Who manages the vault in the newest of these lists ([`manager_ids`]). `None` in a record by an app
    /// up to 0.1.4, or with more than [`MAX_MANAGER_IDS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) managers: Option<Vec<String>>,
}

/// The most managers a [`ShareTrust`] names: about 1 KB, where a setting has room for 16.
pub(crate) const MAX_MANAGER_IDS: usize = 64;

/// The managers of a list for a [`ShareTrust`]: a short hash of the account and its signing key each,
/// enough to recognise them and small enough to sync with the home vault's settings.
pub(crate) fn manager_ids(vault_id: &str, managers: &[members::ManagerFile]) -> Option<Vec<String>> {
    if managers.len() > MAX_MANAGER_IDS {
        return None;
    }
    let ids = managers.iter();
    Some(ids.map(|m| manager_id(vault_id, &m.account, &m.sig_pub)).collect())
}

fn manager_id(vault_id: &str, account: &str, sig_pub: &str) -> String {
    use sha2::{Digest, Sha256};
    let who = serde_json::to_vec(&(vault_id, account, sig_pub)).expect("plain strings");
    let hash = Sha256::new()
        .chain_update(b"pass/manager/v1:")
        .chain_update(who);
    crate::encoding::b64_encode(&hash.finalize()[..12])
}

impl ShareTrust {
    /// Epoch of the newest list accepted.
    pub fn epoch(&self) -> u64 {
        self.path.last().map_or(0, |c| c.epoch)
    }

    pub fn key_epoch(&self) -> u64 {
        self.path.last().map_or(0, |c| c.key_epoch)
    }

    /// Whether this user's devices have accepted a quantum-resistant list (file version 5) of
    /// the vault: from then on a classic copy is refused as a rollback.
    pub fn quantum_resistant_seen(&self) -> bool {
        self.path.last().is_some_and(|c| c.pq)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("plain strings and numbers")
    }

    pub fn from_json(json: &str) -> crate::Result<ShareTrust> {
        serde_json::from_str(json)
            .map_err(|_| crate::PassError::InvalidInput(crate::i18n::tr!("share.bad_trust")))
    }

    /// Whether the account with this signing key manages the vault in the newest list; `None` if this
    /// record doesn't say.
    pub(crate) fn is_manager(&self, vault_id: &str, account: &str, sig_pub: &str) -> Option<bool> {
        let id = manager_id(vault_id, account, sig_pub);
        self.managers.as_ref().map(|m| m.contains(&id))
    }

    /// Whether `self` is ahead of `other` ([`CertRef::order`]), or says more about the same list, for
    /// keeping one of two.
    pub(crate) fn ahead_of(&self, other: &ShareTrust) -> bool {
        match (self.path.last(), other.path.last()) {
            (Some(a), Some(b)) if a == b => self.managers.is_some() && other.managers.is_none(),
            (Some(a), Some(b)) => a.order() > b.order(),
            (Some(_), None) => true,
            _ => false,
        }
    }
}
