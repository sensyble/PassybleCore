//! The way out for a shared vault whose only copy is older than what this user's devices remember
//! (`share.members_rollback`): apps up to 0.1.4 could remember a list no other device ever got. The copy
//! opens to read, and a manager can make a new list from it once they have looked at it.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::shared::{
    directory_kem, invalid, not_shared, open_own_key, pq_plan, rejection, verify_file_list, Known,
    PqPlan, SharedState,
};
use super::{parse_file, PassError, Result, Vault, VaultFile};
use crate::encoding::hex;
use crate::i18n::tr;
use crate::share::keys::{fingerprint, key_bytes};
use crate::share::members::{list_before, takes_over, verify_genesis, verify_members, Verified};
use crate::share::{
    MemberChange, MemberInfo, MemberPin, MemberRole, MembersNotice, PinStatus, PublicKeys,
    ShareTrust, SharedInfo, UserKeyset, PERSONAL_SCOPE,
};

/// Whether this user may confirm an old copy ([`OldCopyPreview::can_confirm`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum CanConfirm {
    /// They manage the vault, in this copy and in the newer list their devices remember.
    Yes,
    /// They don't. The copy stays to read until a newer list comes.
    No,
    /// They manage it in this copy. Whether they still do in the newer list can't be told: an app up to
    /// 0.1.4 remembered it, or it has too many managers. Confirming works; the app says that it can't
    /// tell.
    Unknown,
}

/// What the user is told about an older copy of a shared vault, and asked before they make it the current
/// one ([`Vault::old_copy_preview`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OldCopyPreview {
    /// Who signed the copy's list, with which key, and what this user's pins say about it. No
    /// fingerprint and `NotPinned` if they left with that list.
    pub signed_by: String,
    pub signer_fingerprint: Option<String>,
    pub signer_status: PinStatus,
    /// The copy's list, and the newest one this user's devices remember.
    pub epoch: u64,
    pub key_epoch: u64,
    pub quantum_resistant: bool,
    pub remembered_epoch: u64,
    pub remembered_key_epoch: u64,
    pub remembered_quantum_resistant: bool,
    /// One of this user's devices accepted this very list before. `false`: it is on another branch, and
    /// the signer deserves a closer look.
    pub accepted_before: bool,
    /// How many lists older it is, if `accepted_before`.
    pub lists_behind: Option<u64>,
    /// The vault got a new key after this copy's, as happens when somebody leaves or is removed. They
    /// have the old one, so together with whoever keeps the file they could have changed or added items
    /// in this copy, and nothing in it would show that. [`Vault::confirm_old_copy`] needs the user's
    /// word on it.
    pub key_replaced_since: bool,
    /// When the file says its list was changed (Unix ms). Nobody signs that.
    pub written_at: i64,
    /// This user's role in the copy.
    pub role: MemberRole,
    pub can_confirm: CanConfirm,
    /// Everyone who has the vault in this copy, and what this user's pins say about their keys.
    pub members: Vec<MemberInfo>,
    pub pins: Vec<MemberPin>,
    /// Member changes made on this device that nobody has got yet, removals among them. Confirming makes
    /// them again.
    pub changes: Vec<MemberChange>,
    /// Goes to [`Vault::confirm_old_copy`]: stands for this list, what is remembered and `changes`.
    pub confirm: String,
}

/// An older copy, checked: signed step by step from a list this user's devices accepted.
struct CheckedCopy {
    parsed: VaultFile,
    keyset: Arc<UserKeyset>,
    trust: ShareTrust,
    genesis: String,
    verified: Verified,
}

fn not_needed() -> PassError {
    PassError::Conflict(tr!("share.old_copy_not_needed"))
}

fn changed() -> PassError {
    PassError::Conflict(tr!("share.old_copy_changed"))
}

fn check_old_copy(file: &[u8], home: &Vault, account: &str) -> Result<CheckedCopy> {
    let keyset = home
        .user_keyset(account)?
        .ok_or_else(|| PassError::NotFound(tr!("share.no_keyset")))?;
    let parsed = parse_file(file)?;
    let (Some(genesis), Some(members)) = (&parsed.genesis, &parsed.members) else {
        return Err(not_shared());
    };
    let vault_id = &parsed.vault_id;
    let trust = home
        .stored_share_trust(vault_id)
        .filter(|t| !t.path.is_empty())
        .ok_or_else(not_needed)?;
    let digest = verify_genesis(vault_id, genesis)?;
    if trust.genesis != digest {
        return Err(PassError::Conflict(tr!("share.genesis_changed")));
    }
    // With what is remembered: a copy that isn't tied to any of it could be made up.
    let verified = verify_members(vault_id, genesis, &digest, members, &trust.path)
        .map_err(|r| rejection(r, members, &trust.path))?;
    let Err(refused) = verify_file_list(vault_id, genesis, members, Some(&trust)) else {
        return Err(not_needed());
    };
    let older = trust
        .path
        .last()
        .is_some_and(|last| verified.current.order() < last.order());
    // Somebody who left made this user a manager with it: nothing to go back to without asking them.
    if !older || takes_over(vault_id, &digest, members, account) {
        return Err(refused);
    }
    Ok(CheckedCopy {
        genesis: digest,
        parsed,
        keyset,
        trust,
        verified,
    })
}

fn open_checked(c: CheckedCopy, home: &Vault, device_id: &str) -> Result<Arc<Vault>> {
    let (Some(genesis), Some(members)) = (c.parsed.genesis.clone(), c.parsed.members.clone())
    else {
        return Err(not_shared());
    };
    let vault_id = c.parsed.vault_id.clone();
    let vk = open_own_key(&vault_id, &members, &c.keyset)?;
    let pending = home.stored_pending_members(&vault_id);
    let path = c.verified.path;
    let mut shared = SharedState::new(
        &vault_id, &c.keyset, genesis, c.genesis, members, path, true,
    );
    shared.keep_local(&c.parsed, device_id, Some(&c.trust));
    shared.old = Some(c.trust);
    let vault = Vault::from_file(c.parsed, vk, device_id.to_string(), false, Some(shared))?;
    vault.lock().restore_pending(pending);
    Ok(vault)
}

impl SharedState {
    /// Whether this user still manages the vault, by this copy and by what is remembered.
    fn can_confirm(&self, vault_id: &str, remembered: &ShareTrust) -> CanConfirm {
        let Some(me) = self.members.entry(&self.account) else {
            return CanConfirm::No;
        };
        if me.role() != MemberRole::Manage {
            return CanConfirm::No;
        }
        match remembered.is_manager(vault_id, &me.account, &me.sig_pub) {
            Some(true) => CanConfirm::Yes,
            Some(false) => CanConfirm::No,
            None => CanConfirm::Unknown,
        }
    }

    /// This user's own changes that are still to be made, except to their own access: a new list needs
    /// them in it.
    fn own_changes(&self) -> Vec<MemberChange> {
        let others = self.lost.iter().filter(|c| c.account() != self.account);
        others.cloned().collect()
    }

    /// See [`OldCopyPreview::confirm`].
    fn confirm_text(&self, vault_id: &str, remembered: &ShareTrust) -> Result<String> {
        let (Some(list), Some(last)) = (self.path.last(), remembered.path.last()) else {
            return Err(invalid());
        };
        let shown = (vault_id, &list.digest, &last.digest, self.own_changes());
        let json = serde_json::to_vec(&shown).map_err(|_| invalid())?;
        let hash = Sha256::new()
            .chain_update(b"pass/old-copy/v1:")
            .chain_update(&json);
        Ok(hex(&hash.finalize()))
    }

    fn key_replaced_since(&self, remembered: &ShareTrust) -> bool {
        let old = self.path.last().map(|r| (r.pq, r.key_epoch));
        old < remembered.path.last().map(|r| (r.pq, r.key_epoch))
    }
}

/// An older copy of a shared vault, when there is nothing newer.
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// What to tell the user about the shared vault `file` that didn't open with
    /// `share.members_rollback`: how it differs from what their devices remember, and everyone who has
    /// it. This is their home vault, `account` theirs. Nothing is saved, changed or opened.
    ///
    /// If there is a copy of the vault that only this device can write, take that one and not the
    /// download: the download may have been changed by somebody who left
    /// ([`OldCopyPreview::key_replaced_since`]).
    ///
    /// Errors: `share.old_copy_not_needed` (`Conflict`) if the file isn't older: open it as usual. A list
    /// that isn't tied to one this user's devices accepted gives the error of
    /// [`Vault::open_shared_with_home`], since anybody could have made it, and so does one by which
    /// somebody who left made this user a manager.
    pub fn old_copy_preview(&self, file: Vec<u8>, account: &str) -> Result<OldCopyPreview> {
        let c = check_old_copy(&file, self, account)?;
        let trust = c.trust.clone();
        let written_at = c.parsed.header_updated_at;
        let device_id = self.lock().device_id.clone();
        let vault = open_checked(c, self, &device_id)?;
        let info = vault.shared_info().ok_or_else(not_shared)?;
        let inner = vault.lock();
        let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
        let (Some(list), Some(last)) = (shared.path.last(), trust.path.last()) else {
            return Err(invalid());
        };
        let accepted_before = trust.path.iter().any(|r| r.digest == list.digest);
        let cert = &shared.members.cert;
        // With the key it was signed with, as the list before has it.
        let signer = list_before(&inner.vault_id, &shared.genesis_digest, &shared.members)
            .map_or(&cert.managers, |c| &c.managers)
            .iter()
            .find(|m| m.account == cert.signed_by);
        let entry = shared.members.entry(&cert.signed_by);
        let entry = entry.filter(|e| signer.is_some_and(|s| s.sig_pub == e.sig_pub));
        let pin = |account: &str, enc_pub: &str, sig_pub: &str| {
            self.status_of(account, PERSONAL_SCOPE, enc_pub, sig_pub)
        };
        Ok(OldCopyPreview {
            signed_by: cert.signed_by.clone(),
            signer_fingerprint: entry.and_then(|e| {
                Some(fingerprint(
                    &key_bytes(&e.enc_pub).ok()?,
                    &key_bytes(&e.sig_pub).ok()?,
                ))
            }),
            signer_status: entry.map_or(PinStatus::NotPinned, |e| {
                pin(&e.account, &e.enc_pub, &e.sig_pub)
            }),
            epoch: list.epoch,
            key_epoch: list.key_epoch,
            quantum_resistant: list.pq,
            remembered_epoch: last.epoch,
            remembered_key_epoch: last.key_epoch,
            remembered_quantum_resistant: last.pq,
            accepted_before,
            lists_behind: accepted_before.then(|| last.epoch.saturating_sub(list.epoch)),
            key_replaced_since: shared.key_replaced_since(&trust),
            written_at,
            role: info.role,
            can_confirm: shared.can_confirm(&inner.vault_id, &trust),
            members: info.members,
            pins: shared
                .members
                .entries
                .iter()
                .map(|e| MemberPin {
                    account: e.account.clone(),
                    status: pin(&e.account, &e.enc_pub, &e.sig_pub),
                })
                .collect(),
            changes: shared.own_changes(),
            confirm: shared.confirm_text(&inner.vault_id, &trust)?,
        })
    }

    /// Opens the older copy `file` to read ([`Vault::old_copy_preview`], same errors). Nothing can be
    /// changed, saved, merged or uploaded (`share.old_copy`), and `home` keeps what it remembers,
    /// unconfirmed member changes included. Try [`Vault::open_shared_with_home`] with every new download:
    /// as soon as that works, drop this vault.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn open_old_copy(
        file: Vec<u8>,
        home: &Vault,
        account: &str,
        device_id: &str,
    ) -> Result<Arc<Vault>> {
        open_checked(check_old_copy(&file, home, account)?, home, device_id)
    }

    /// Whether this is an older copy, open to read only ([`Vault::open_old_copy`]).
    pub fn is_old_copy(&self) -> bool {
        self.lock().is_old_copy()
    }

    /// A manager makes this older copy the current vault: a new list with a new vault key that comes after
    /// everything their devices remember. `confirmed` is [`OldCopyPreview::confirm`]. `remove`: the people
    /// the manager struck out while looking at the list; they never get the new key. The changes in
    /// [`OldCopyPreview::changes`] are made too, except to people in `remove`. `directory`: the members'
    /// published keys, as for [`Vault::pq_maintain`]. If the vault was quantum-resistant already and this
    /// copy isn't, whoever has published no X-Wing key waits.
    ///
    /// `items_may_be_changed`: the user was told that somebody who left could have changed items in this
    /// copy, and goes on. Needed whenever [`OldCopyPreview::key_replaced_since`] is true
    /// (`share.old_copy_items`), whichever file it was opened from.
    ///
    /// Then it is a vault as any other: save it, upload it, then [`Vault::remember_trust_of`]. What the
    /// home vault remembers moves on only with the upload.
    ///
    /// Errors, with nothing changed: `share.old_copy_changed` (`Conflict`): look again;
    /// `share.old_copy_not_needed`; `share.not_manager`.
    pub fn confirm_old_copy(
        &self,
        home: &Vault,
        confirmed: &str,
        items_may_be_changed: bool,
        remove: Vec<String>,
        directory: Vec<PublicKeys>,
    ) -> Result<SharedInfo> {
        if home.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        home.check_writable()?;
        let vault_id = self.vault_id();
        // As it is now: another device may have moved it since the preview.
        let trust = home.stored_share_trust(&vault_id).ok_or_else(changed)?;
        let mut inner = self.lock();
        let shared = inner.shared.as_mut().ok_or_else(not_shared)?;
        if shared.old.is_none() {
            return Err(not_needed());
        }
        if trust.genesis != shared.genesis_digest
            || confirmed != shared.confirm_text(&vault_id, &trust)?
        {
            return Err(changed());
        }
        if shared.can_confirm(&vault_id, &trust) == CanConfirm::No {
            return Err(PassError::InvalidInput(tr!("share.not_manager")));
        }
        if shared.key_replaced_since(&trust) && !items_may_be_changed {
            return Err(PassError::InvalidInput(tr!("share.old_copy_items")));
        }
        for account in &remove {
            if *account == shared.account {
                return Err(PassError::InvalidInput(tr!("share.not_yourself")));
            }
            if shared.members.entry(account).is_none() {
                return Err(PassError::NotFound(tr!("share.no_member")));
            }
        }
        let mut struck = remove;
        struck.sort();
        struck.dedup();
        let mut own = shared.own_changes();
        own.retain(|c| !struck.iter().any(|a| a == c.account()));
        let struck = struck
            .into_iter()
            .map(|account| MemberChange::Remove { account })
            .collect();

        let mut plan = pq_plan(shared, &directory).unwrap_or_default();
        if trust.quantum_resistant_seen() && !shared.members.is_pq() {
            plan = PqPlan {
                upgrade: true,
                kem: directory_kem(shared, &directory),
            };
        }
        let old = shared.old.take();
        shared.floor = trust.path.last().cloned();
        let had_access = shared.with_access();
        let result = inner.make_again(own, struck, true, plan);
        let shared = inner.shared.as_mut().ok_or_else(not_shared)?;
        let (reapplied, dropped) = match result {
            Ok(made) => made,
            Err(e) => {
                shared.old = old;
                shared.floor = None;
                return Err(e);
            }
        };
        shared.lost.clear();
        let lost_access = shared.lost_access(&had_access);
        shared.notice.absorb(MembersNotice {
            reapplied,
            dropped,
            lost_access,
            ..Default::default()
        });
        // The new list is only here so far.
        shared.published = Known {
            path: trust.path,
            managers: trust.managers,
        };
        let info = inner.shared.as_ref().map(|s| s.info(&inner.vault_id));
        info.ok_or_else(not_shared)
    }
}
