//! Shared vaults inside [`Vault`]: creating and opening one with the user's keyset, the members
//! list in the file and its merge, member changes (with a key rotation when someone leaves), moving
//! and copying items between vaults, and the home vault's keyset and trust records.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use super::local_list::{ChangesByList, LocalList, Notes, PendingChanges};
use super::net_change::{already_done, classify_lost};
use super::{
    check_key, key_check_aad, open_previous_keys, parse_file, prev_key_aad, seal, Inner, Item,
    KdfParams, Key, PassError, RecordFile, Result, Sealed, Vault, VaultFile,
};
use crate::crypto;
use crate::encoding::{b64_encode, hex};
use crate::i18n::tr;
use crate::now_ms;
use crate::share::keys::{
    fingerprint, key_bytes, usable_enc_pub, valid_id, PublicKeys, UserKeyset,
};
use crate::share::members::{
    self, cert_ref, drop_unsigned, key_known_outside, sign_genesis, sign_members, takes_over,
    unwrap_member_key, verify_genesis, verify_members, wrap_member_key_classic,
    wrap_member_key_pq, CertFile, CertRef, GenesisFile, MemberFile, MembersFile, Rejected, SignedKem, Verified, MAX_MEMBERS,
};
use crate::share::contacts::PERSONAL_SCOPE;
#[cfg(feature = "sync-core")]
use crate::share::UploadCopy;
use crate::share::{
    manager_ids, GroupMember, MemberChange, MemberInfo, MemberRole, MembersNotice, QuantumStatus,
    ShareTrust, SharedInfo, SharedKind,
};

/// `access` of a shared vault's file.
pub(super) const ACCESS_MEMBERS: &str = "members";

/// Prefix of the home vault setting that holds a keyset; the rest is a hash of the account id.
pub(super) const KEYSET_SETTING: &str = crate::share::keys::KEYSET_SETTING_PREFIX;
/// Prefix of the home vault setting that holds a [`ShareTrust`]; the rest is a hash of the vault id.
const TRUST_SETTING: &str = "share.trust.v1.";

pub(super) fn setting_key(prefix: &str, id: &str) -> String {
    format!("{prefix}{}", &hex(&Sha256::digest(id.as_bytes()))[..32])
}

pub(super) fn invalid() -> PassError {
    PassError::Crypto(tr!("share.members_invalid"))
}

pub(super) fn not_shared() -> PassError {
    PassError::InvalidInput(tr!("share.not_shared"))
}

fn old_copy() -> PassError {
    PassError::InvalidInput(tr!("share.old_copy"))
}

/// Somebody who is no longer in the list made this account a manager, and the user hasn't said yes to
/// it: the app goes to [`Vault::handover_preview`], or without a handover to
/// [`Vault::takeover_preview`].
pub(super) fn not_confirmed() -> PassError {
    PassError::Conflict(tr!("share.handover_not_confirmed"))
}

/// A shared vault's members list and this device's place in it.
#[derive(Clone)]
pub(crate) struct SharedState {
    pub(super) account: String,
    /// The account's keyset: opens the wrapped key and signs list changes.
    pub(super) keyset: UserKeyset,
    pub(super) genesis: GenesisFile,
    pub(super) genesis_digest: String,
    /// The current list, verified.
    pub(super) members: MembersFile,
    /// The lists this vault accepted, the newest (the current) last.
    pub(super) path: Vec<CertRef>,
    /// The newest list the server is known to have: downloaded, merged from another copy, or uploaded.
    /// What the home vault may remember ([`SharedState::trust`]).
    pub(super) published: Known,
    /// The last file made for an upload: its fingerprint and its list, until it is there.
    sent: Option<(String, Known)>,
    /// See [`SharedInfo::anchored`].
    pub(super) anchored: bool,
    /// Member changes this device signed that no other copy has confirmed yet: the digest of the
    /// list each made, and the changes, the oldest first. Kept across restarts in the home
    /// vault's local file ([`Vault::remember_trust_of`], restored by
    /// [`Vault::open_shared_with_home`]). When a merge adopts a list that none of them is part
    /// of, they lost to a concurrent change and move to `lost`.
    pub(super) pending: Vec<(String, Vec<MemberChange>)>,
    /// Lost changes for [`Inner::make_due_change`] to apply again.
    pub(super) lost: Vec<MemberChange>,
    /// What to tell the user ([`Vault::take_members_notice`]).
    pub(super) notice: MembersNotice,
    /// `pending` and `lost` as they were last kept or read ([`SharedState::kept_changes`]).
    kept: PendingChanges,
    /// The same from the file this vault was opened from, until [`Inner::restore_pending`].
    local: Option<PendingChanges>,
    notes: Notes,
    /// The app may upload this vault ([`Vault::set_upload_allowed`]).
    uploads: bool,
    /// The app says the server lets this account change the members list ([`Vault::set_members_allowed`]).
    members_allowed: bool,
    /// The server refused a list this device made, since this account doesn't manage the vault there.
    members_refused: bool,
    /// The next sync looks at the server's list again, also if that hasn't changed: since the last time
    /// it became known that this device's own list can't go there ([`SharedState::gives_way`]).
    #[cfg_attr(not(feature = "webdav"), allow(dead_code))]
    look_again: bool,
    /// An older copy, open to read only, and what the user's devices remember instead
    /// ([`Vault::open_old_copy`]).
    pub(super) old: Option<ShareTrust>,
    /// The next list this device makes has to come after this one, whatever the current one is.
    pub(super) floor: Option<CertRef>,
}

/// A list the server has: the way to it, and who manages the vault there ([`ShareTrust`]).
#[derive(Clone)]
pub(super) struct Known {
    pub(super) path: Vec<CertRef>,
    pub(super) managers: Option<Vec<String>>,
}

impl Known {
    /// The last list of `path`, which is `members` or one in its chain.
    fn of(vault_id: &str, genesis: &str, members: &MembersFile, path: Vec<CertRef>) -> Known {
        let digest = |c: &CertFile| members::cert_digest(vault_id, genesis, c).ok();
        let last = path.last().map(|r| r.digest.clone());
        let cert = std::iter::once(&members.cert)
            .chain(&members.chain)
            .find(|c| last.is_some() && digest(c) == last);
        Known {
            managers: cert.and_then(|c| manager_ids(vault_id, &c.managers)),
            path,
        }
    }

    /// Of its last list ([`CertRef::order`]).
    fn order(&self) -> Option<(bool, u64, u64, &str)> {
        self.path.last().map(CertRef::order)
    }
}

impl SharedState {
    pub(super) fn new(
        vault_id: &str,
        keyset: &UserKeyset,
        genesis: GenesisFile,
        genesis_digest: String,
        members: MembersFile,
        path: Vec<CertRef>,
        anchored: bool,
    ) -> SharedState {
        SharedState {
            account: keyset.account().to_string(),
            keyset: keyset.clone(),
            published: Known::of(vault_id, &genesis_digest, &members, path.clone()),
            genesis,
            genesis_digest,
            members,
            path,
            sent: None,
            anchored,
            pending: Vec::new(),
            lost: Vec::new(),
            notice: MembersNotice::default(),
            kept: PendingChanges::default(),
            local: None,
            notes: Notes::default(),
            uploads: true,
            members_allowed: true,
            members_refused: false,
            look_again: false,
            old: None,
            floor: None,
        }
    }

    pub(super) fn role(&self) -> Option<MemberRole> {
        self.members.entry(&self.account).map(MemberFile::role)
    }

    /// Whether this account manages the vault and has to replace its key, since somebody who left has
    /// it ([`key_known_outside`]).
    pub(super) fn needs_new_key(&self, vault_id: &str) -> bool {
        self.role() == Some(MemberRole::Manage)
            && key_known_outside(vault_id, &self.genesis_digest, &self.members)
    }

    /// Settles [`SharedState::pending`] against `remote`'s list: changes whose list is in it
    /// (its current certificate or its chain) are confirmed and forgotten. With `adopted` (the
    /// remote list replaces this one), the rest lost and go to [`SharedState::lost`].
    fn settle_pending(&mut self, vault_id: &str, remote: &MembersFile, adopted: bool) {
        if self.pending.is_empty() {
            return;
        }
        let digests: BTreeSet<String> = std::iter::once(&remote.cert)
            .chain(remote.chain.iter())
            .filter_map(|c| members::cert_digest(vault_id, &self.genesis_digest, c).ok())
            .collect();
        if let Some(i) = self.pending.iter().rposition(|(d, _)| digests.contains(d)) {
            self.pending.drain(..=i);
        }
        if adopted {
            for (_, changes) in self.pending.drain(..) {
                self.lost.extend(changes);
            }
        }
    }

    /// The current list replaced those this device had made ([`SharedState::gives_way`]). What the user
    /// hasn't been told of them yet is no longer true.
    fn undone(&mut self, vault_id: &str, same_key: bool) {
        let lost = &self.lost;
        self.notice.reapplied.retain(|c| !lost.contains(c));
        self.notice.own_key_change_undone |= !self.notes.own_keys.is_empty();
        if !same_key {
            self.notice.rotated_after_leave = false;
            if key_known_outside(vault_id, &self.genesis_digest, &self.members) {
                self.notice.key_change_failed = true;
            }
        }
    }

    /// Whether another manager could sign the next list, by the current one alone: the server could name
    /// anybody. Not somebody who can't open the vault, or who left with a list that lost to this one.
    fn another_can_sign(&self) -> bool {
        self.members.entries.iter().any(|e| {
            e.account != self.account
                && e.role() == MemberRole::Manage
                && !no_access(&self.members, e)
                && !self.notes.leaving.contains(&e.account)
        })
    }

    /// Whether this account has to replace the key ([`SharedState::needs_new_key`]) and the server takes no
    /// list from it.
    fn key_stays(&self, vault_id: &str) -> bool {
        self.old.is_none() && !self.may_change_members() && self.needs_new_key(vault_id)
    }

    /// The vault goes up with a key that somebody who left has, since nobody else could replace it
    /// ([`Inner::upload_refused`]). The user is told, once for each key: until the app has taken the notice
    /// ([`SharedState::note_told`]) that stays to be done, also after a restart.
    fn note_key_stays(&mut self, vault_id: &str) {
        let told = self.notes.told_key.as_ref() == Some(&self.members.cert.vk_commitment);
        self.notice.key_change_failed |= !told && self.key_stays(vault_id);
    }

    /// The app has `notice` now, to tell the user. `true` if that is to be remembered.
    fn note_told(&mut self, vault_id: &str, notice: &MembersNotice) -> bool {
        let key = Some(&self.members.cert.vk_commitment);
        // The key may have been replaced since: nobody has been told anything about the new one.
        let news = notice.key_change_failed
            && self.notes.told_key.as_ref() != key
            && key_known_outside(vault_id, &self.genesis_digest, &self.members);
        if news {
            self.notes.told_key = key.cloned();
        }
        news
    }

    /// The user asked for the new key of the current list.
    fn note_own_key(&mut self) {
        self.notes.own_keys.extend(self.path.last().map(|r| r.digest.clone()));
        self.notice.own_key_change_undone = false;
    }

    /// The digest of the last list that the current one has in common with `path`, if `who` has been a
    /// manager in every list since.
    fn managed_since(&self, vault_id: &str, who: &str, path: &[CertRef]) -> Option<String> {
        for cert in std::iter::once(&self.members.cert).chain(&self.members.chain) {
            let digest = members::cert_digest(vault_id, &self.genesis_digest, cert).ok()?;
            if path.iter().any(|r| r.digest == digest) {
                return Some(digest);
            }
            if !cert.managers.iter().any(|m| m.account == who) {
                return None;
            }
        }
        None
    }

    /// Notes the manager who left with `theirs`, a verified list ([`Verified::path`]) that lost to the current
    /// one. Not if they were out for real since then and came back: then this is an old list.
    fn note_leave(&mut self, vault_id: &str, theirs: &MembersFile, path: &[CertRef]) {
        let who = &theirs.cert.signed_by;
        if theirs.entry(who).is_some() || self.notes.leaving.contains(who) {
            return;
        }
        let parted = self.managed_since(vault_id, who, path);
        // The current one built on `theirs` isn't concurrent with it.
        if parted.is_some_and(|d| path.last().is_some_and(|r| r.digest != d)) {
            self.notes.leaving.push(who.clone());
        }
    }

    /// `list`, verified with `path`, is the current one now.
    fn take_list(&mut self, vault_id: &str, list: MembersFile, path: Vec<CertRef>) {
        let old = std::mem::replace(&mut self.members, list);
        let old_path = std::mem::replace(&mut self.path, path);
        let last = old_path.last().cloned();
        let leaving = std::mem::take(&mut self.notes.leaving);
        let still = |who: &String| {
            let since = self.managed_since(vault_id, who, last.as_slice());
            since.is_some()
        };
        self.notes.leaving = leaving.into_iter().filter(still).collect();
        self.note_leave(vault_id, &old, &old_path);
    }

    /// The server has the lists up to the last one of `path`, not the one this vault opened with, which was
    /// made here ([`Vault::open_handover`]).
    pub(super) fn only_published(&mut self, vault_id: &str, path: Vec<CertRef>) {
        self.published = Known::of(vault_id, &self.genesis_digest, &self.members, path);
    }

    /// Takes from `file`, which this vault is opened from, what only this device knows
    /// ([`LocalList`]). `trust`: what the user's devices remember.
    pub(super) fn keep_local(
        &mut self,
        file: &VaultFile,
        device_id: &str,
        trust: Option<&ShareTrust>,
    ) {
        let Some(local) = LocalList::of(file, &self.keyset, device_id) else {
            return;
        };
        let path = match local.published(&self.path) {
            Some(path) => path.to_vec(),
            None => trust.map(|t| t.path.clone()).unwrap_or_default(),
        };
        self.published = Known::of(&file.vault_id, &self.genesis_digest, &self.members, path);
        self.local = Some(local.pending);
        self.notes = local.notes;
    }

    /// What the user's devices remember may be later than what this device's own file says: the file was
    /// perhaps not stored any more after an upload, or another device uploaded a list.
    pub(super) fn note_remembered(&mut self, vault_id: &str, record: Option<ShareTrust>) {
        if let Some(t) = record {
            let known = Known::of(vault_id, &self.genesis_digest, &self.members, t.path);
            self.note_published(Known {
                managers: t.managers.or(known.managers),
                path: known.path,
            });
        }
    }

    /// The other way round, for this device's own file.
    pub(super) fn local_list(
        &mut self,
        vault_id: &str,
        device_id: &str,
        vk: &Key,
        items: &[RecordFile],
    ) -> Result<Sealed> {
        let kept = self.kept_changes();
        let list = self.path.last().ok_or_else(invalid)?;
        let notes = self.notes.clone();
        LocalList::new(list, self.published.path.last(), kept, notes, items)?.seal(
            &self.keyset,
            vault_id,
            &self.genesis_digest,
            device_id,
            vk,
        )
    }

    /// What the home vault may remember: never a list that only this device has. The record goes to the
    /// user's other devices, and to them the file on the server would be a rollback. `None` if the
    /// server isn't known to have any, or this is an older copy.
    fn trust(&self, vault_id: &str) -> Option<ShareTrust> {
        if self.old.is_some() || self.published.path.is_empty() {
            return None;
        }
        Some(ShareTrust {
            vault_id: vault_id.to_string(),
            genesis: self.genesis_digest.clone(),
            path: self.published.path.clone(),
            managers: self.published.managers.clone(),
        })
    }

    /// The server has this list. `true` if that is news.
    fn note_published(&mut self, known: Known) -> bool {
        let later = known.order() > self.published.order();
        if later {
            self.published = known;
            // It took one of this device's.
            self.members_refused &= self.unpublished();
            let had = |d: &String| self.published.path.iter().any(|r| &r.digest == d);
            self.notes.own_keys.retain(|d| !had(d));
        }
        later
    }

    /// Whether this account may change the members list, as far as the server is concerned.
    fn may_change_members(&self) -> bool {
        self.members_allowed && !self.members_refused
    }

    pub(super) fn check_may_change_members(&self) -> Result<()> {
        if self.may_change_members() {
            Ok(())
        } else {
            Err(PassError::InvalidInput(tr!("share.members_not_allowed")))
        }
    }

    /// The server isn't known to have, or to have had, the current list.
    fn unpublished(&self) -> bool {
        let Some(current) = self.path.last() else {
            return true;
        };
        !self.published.path.iter().any(|r| r.digest == current.digest)
    }

    /// This device has a list the server doesn't take from this account.
    fn list_refused(&self) -> bool {
        self.old.is_none() && !self.may_change_members() && self.unpublished()
    }

    /// Whether this device gives up its own lists for `theirs`, the server's, which verified with `path`
    /// but comes before them in [`CertRef::order`]. Otherwise this account's items would never reach the
    /// others. Only if all of this holds:
    ///
    /// * The server doesn't take the current list from this account, and never had it.
    /// * `theirs` isn't older than what the server is known to have had.
    /// * `theirs`, which a manager signed, doesn't have this account as a manager. The server can't make
    ///   that up, but it can show such a list again after the role was given back, and keep the later one
    ///   to itself: then this device undoes a removal. Only if no device of the user has seen the later
    ///   list and synced that ([`Vault::recall_trust_of`]). While the list still has them as a manager,
    ///   this device waits for the next one.
    /// * This account signed every list that is given up. A handover that isn't uploaded yet is somebody
    ///   else's ([`Vault::open_handover`]), and the server may only be late to know the new manager.
    fn gives_way(&self, vault_id: &str, theirs: &MembersFile, path: &[CertRef]) -> bool {
        let mine = theirs.entry(&self.account);
        if !self.list_refused()
            || path.last().map(CertRef::order) < self.published.order()
            || mine.is_some_and(|e| e.role() == MemberRole::Manage)
        {
            return false;
        }
        let shared = |c: &&CertFile| {
            let digest = members::cert_digest(vault_id, &self.genesis_digest, c);
            digest.is_ok_and(|d| path.iter().any(|r| r.digest == d))
        };
        std::iter::once(&self.members.cert)
            .chain(&self.members.chain)
            .take_while(|c| !shared(c))
            .all(|c| c.signed_by == self.account)
    }

    /// `file`, another copy of this vault, has a list that verified with `path`. The server has it too,
    /// unless it is this device's own file: that says so itself.
    fn note_copy(&mut self, file: &VaultFile, device_id: &str, path: &[CertRef]) {
        let Some(members) = &file.members else {
            return;
        };
        let path = match LocalList::of(file, &self.keyset, device_id) {
            None => {
                self.look_again = false;
                path
            }
            Some(local) => match local.published(path) {
                Some(path) => path,
                None => return,
            },
        };
        let known = Known::of(&file.vault_id, &self.genesis_digest, members, path.to_vec());
        self.note_published(known);
    }

    /// The unconfirmed changes as they are kept: [`SharedState::lost`] first, under no list, then
    /// [`SharedState::pending`].
    fn unconfirmed(&self) -> ChangesByList {
        let lost = (!self.lost.is_empty()).then(|| (String::new(), self.lost.clone()));
        lost.into_iter().chain(self.pending.iter().cloned()).collect()
    }

    /// The same with the time they changed.
    fn kept_changes(&mut self) -> PendingChanges {
        self.kept.update(self.unconfirmed());
        self.kept.clone()
    }

    /// Whether something is to be done about the list ([`Inner::change_due`]), by whoever may.
    fn due(&self, vault_id: &str) -> bool {
        self.old.is_none() && (!self.lost.is_empty() || self.needs_new_key(vault_id))
    }

    /// The key epoch, and who can open the vault.
    pub(super) fn with_access(&self) -> (u64, BTreeSet<String>) {
        let can = self.members.entries.iter().filter(|e| !e.waiting());
        let accounts = can.map(|e| e.account.clone()).collect();
        (self.members.cert.key_epoch, accounts)
    }

    /// Those of `before` ([`SharedState::with_access`]) who can't any more.
    pub(super) fn lost_access(&self, before: &(u64, BTreeSet<String>)) -> Vec<String> {
        let (key_epoch, had) = before;
        // In a classic list the old key still opens for them, whatever it was wrapped with.
        if !self.members.is_pq() && self.members.cert.key_epoch == *key_epoch {
            return Vec::new();
        }
        let entries = self.members.entries.iter();
        entries
            .filter(|e| no_access(&self.members, e) && had.contains(&e.account))
            .map(|e| e.account.clone())
            .collect()
    }

    pub(super) fn info(&self, vault_id: &str) -> SharedInfo {
        let cert = &self.members.cert;
        SharedInfo {
            vault_id: vault_id.to_string(),
            kind: SharedKind::parse(&self.genesis.kind),
            org: self.genesis.org.clone(),
            created_by: self.genesis.created_by.clone(),
            created_at: self.genesis.created_at,
            epoch: cert.epoch,
            key_epoch: cert.key_epoch,
            signed_by: cert.signed_by.clone(),
            account: self.account.clone(),
            role: self.role().unwrap_or(MemberRole::Fill),
            members: member_infos(&self.members, &self.account),
            anchored: self.anchored,
            quantum_resistant: self.members.is_pq(),
            key_change_due: key_known_outside(vault_id, &self.genesis_digest, &self.members),
            old_copy: self.old.is_some(),
            signer_fingerprint: self.members.entry(&cert.signed_by).and_then(|e| {
                Some(fingerprint(
                    &key_bytes(&e.enc_pub).ok()?,
                    &key_bytes(&e.sig_pub).ok()?,
                ))
            }),
        }
    }
}

/// Whether `e`, a member in `list`, has no way to the vault key: no wrap for them yet, or in a classic
/// list, which needs a wrap for everyone, one for a key nobody has.
fn no_access(list: &MembersFile, e: &MemberFile) -> bool {
    if list.is_pq() {
        e.waiting()
    } else {
        !key_bytes(&e.enc_pub).is_ok_and(|k| usable_enc_pub(&k))
    }
}

/// The members of `list` as the apps show them to `me`. Somebody whose X-Wing key isn't signed by them
/// (a list by a 0.2 test build) counts as waiting, whatever wrap they have: the next key isn't wrapped
/// for that key, and the apps fetch the published keys of those who wait ([`Vault::pq_maintain`]).
/// This device needs nothing from the account service to sign its own. In a classic list, somebody with
/// an X25519 key nothing can be wrapped for.
pub(super) fn member_infos(list: &MembersFile, me: &str) -> Vec<MemberInfo> {
    list.entries
        .iter()
        .map(|e| {
            let no_access = no_access(list, e);
            let unsigned = list.is_pq() && e.kem_sig.is_none() && e.account != me;
            MemberInfo {
                account: e.account.clone(),
                role: e.role(),
                group: e.group.clone(),
                fingerprint: match (key_bytes(&e.enc_pub), key_bytes(&e.sig_pub)) {
                    (Ok(enc), Ok(sig)) => fingerprint(&enc, &sig),
                    _ => String::new(),
                },
                added_by: e.added_by.clone(),
                added_at: e.added_at,
                waiting: no_access || unsigned,
                unsigned_key: unsigned && !e.waiting(),
                unusable_key: no_access && !list.is_pq(),
            }
        })
        .collect()
}

/// The `kdf` written into a shared vault's file. No password opens a shared vault; the field is
/// there so clients without sharing can read the file far enough to see its version and say it
/// needs a newer Passyble (their reader requires `kdf` and `wrapped_key`).
pub(super) fn stub_kdf() -> KdfParams {
    KdfParams {
        alg: "none".into(),
        m_kib: 0,
        t: 0,
        p: 0,
        salt: String::new(),
    }
}

/// The `wrapped_key` written into a shared vault's file; see [`stub_kdf`].
pub(super) fn stub_wrapped_key() -> Sealed {
    Sealed {
        nonce: String::new(),
        ct: String::new(),
    }
}

/// The items' fingerprint with the members list's signature mixed in (a shared vault only), so
/// a copy with another list differs.
pub(super) fn with_members_fingerprint(content: String, sig: Option<&str>) -> String {
    let Some(sig) = sig else {
        return content;
    };
    let mut h = Sha256::new();
    h.update(content.as_bytes());
    h.update(b"\0members");
    h.update(sig.as_bytes());
    b64_encode(&h.finalize()[..16])
}

/// A shared vault's file can't be opened with a password, a device key or a recovery code.
pub(super) fn refuse_shared(file: &VaultFile) -> Result<()> {
    if file.is_shared() {
        Err(PassError::InvalidInput(tr!("share.needs_keys")))
    } else {
        Ok(())
    }
}

/// A shared vault has no master password and no recovery code.
pub(super) fn refuse_password(inner: &Inner) -> Result<()> {
    if inner.shared.is_some() {
        Err(PassError::InvalidInput(tr!("share.no_password")))
    } else {
        Ok(())
    }
}

/// Opens the vault key wrapped for `keyset` in `members` and checks it against the list's
/// commitment. In a quantum-resistant list only an X-Wing wrap opens; a member who is waiting
/// for access (no wrap yet, or no X-Wing keys on this device) gets `share.waiting_update`.
pub(super) fn open_own_key(vault_id: &str, members: &MembersFile, keyset: &UserKeyset) -> Result<Key> {
    let entry = members
        .entry(keyset.account())
        .ok_or_else(|| PassError::Crypto(tr!("share.not_a_member")))?;
    if key_bytes(&entry.enc_pub)? != *keyset.enc_pub()
        || key_bytes(&entry.sig_pub)? != *keyset.sig_pub()
    {
        return Err(PassError::Crypto(tr!("share.keys_mismatch")));
    }
    let pq = members.is_pq();
    let waiting = || PassError::Crypto(tr!("share.waiting_update"));
    let wrap = entry.wrapped_key.as_ref().ok_or_else(waiting)?;
    if pq && keyset.kem_pub().is_none() {
        return Err(waiting());
    }
    let key_epoch = members.cert.key_epoch;
    let vk =
        unwrap_member_key(keyset, wrap, vault_id, key_epoch, pq).ok_or_else(invalid)?;
    let commitment = members::vk_commitment(&vk, vault_id, key_epoch);
    if !crypto::ct_eq(commitment.as_bytes(), members.cert.vk_commitment.as_bytes()) {
        return Err(invalid());
    }
    Ok(vk)
}

/// What a members list that didn't verify means for the device: a rollback when it is not newer
/// than what the device accepted, otherwise a list the device can't tie to what it knows.
pub(super) fn rejection(r: Rejected, theirs: &MembersFile, trusted: &[CertRef]) -> PassError {
    match r {
        Rejected::Invalid => invalid(),
        Rejected::Unanchored => {
            let theirs = (theirs.cert.key_epoch, theirs.cert.epoch);
            match trusted.last() {
                Some(last) if theirs <= (last.key_epoch, last.epoch) => {
                    PassError::Conflict(tr!("share.members_rollback"))
                }
                _ => PassError::Crypto(tr!("share.members_unverified")),
            }
        }
    }
}

/// Checks the members list of a file against what this user's devices remember (`trust`): the
/// genesis, every signature back to a list accepted before, and that it is no rollback. The digest
/// of the genesis and the verified list. It doesn't need this account to be in the list.
pub(super) fn verify_file_list(
    vault_id: &str,
    genesis: &GenesisFile,
    members: &MembersFile,
    trust: Option<&ShareTrust>,
) -> Result<(String, Verified)> {
    let genesis_digest = verify_genesis(vault_id, genesis)?;
    let trusted: &[CertRef] = match trust {
        Some(t) => {
            if t.vault_id != vault_id {
                return Err(PassError::InvalidInput(tr!("share.bad_trust")));
            }
            if t.genesis != genesis_digest {
                return Err(PassError::Conflict(tr!("share.genesis_changed")));
            }
            &t.path
        }
        None => &[],
    };
    let verified = verify_members(vault_id, genesis, &genesis_digest, members, trusted)
        .map_err(|r| rejection(r, members, trusted))?;
    if let Some(last) = trusted.last() {
        // A classic list after a quantum-resistant one was seen is a rollback too, however
        // its epochs compare ([`CertRef::order`] puts every v2 list after every v1 list).
        if verified.current.order() < last.order() || (last.pq && !members.is_pq()) {
            return Err(PassError::Conflict(tr!("share.members_rollback")));
        }
    }
    Ok((genesis_digest, verified))
}

/// What [`Inner::change_members_pq`] does about the list's format.
#[derive(Clone, Default)]
pub(super) struct PqPlan {
    /// Make a quantum-resistant (v2) list from a v1 one: rotates the key.
    pub(super) upgrade: bool,
    /// X-Wing public keys by account, from [`directory_kem`], for members whose entry has none, or
    /// one they didn't sign.
    pub(super) kem: BTreeMap<String, SignedKem>,
}

/// A new members list, made and checked but not in the vault yet ([`Inner::next_lists`]).
struct NextList {
    members: MembersFile,
    path: Vec<CertRef>,
    digest: String,
    /// The vault key it is for, if that is a new one.
    new_key: Option<Key>,
    /// What was asked for, for [`SharedState::pending`].
    changes: Vec<MemberChange>,
}

/// The X-Wing public keys the account service's `directory` has for the members of
/// `shared`'s list, by account, and this device's own. A key counts only when its keys verify,
/// name the member, have the very enc_pub and sig_pub the signed list has for them (the person
/// the managers already vouch for) and carry a `kem_pub` signed by that sig_pub (`sig2`). So no
/// pin is needed and the host can't slip in a key of its own.
pub(super) fn directory_kem(
    shared: &SharedState,
    directory: &[PublicKeys],
) -> BTreeMap<String, SignedKem> {
    let mut out = BTreeMap::new();
    for e in &shared.members.entries {
        let (Ok(enc), Ok(sig)) = (key_bytes(&e.enc_pub), key_bytes(&e.sig_pub)) else {
            continue;
        };
        let kem = if e.account == shared.account {
            (enc == *shared.keyset.enc_pub() && sig == *shared.keyset.sig_pub())
                .then(|| SignedKem::of(&shared.keyset.public_keys()))
                .flatten()
        } else {
            directory
                .iter()
                .filter(|k| k.account == e.account && k.verify().is_ok())
                .filter(|k| {
                    key_bytes(&k.enc_pub).ok() == Some(enc) && key_bytes(&k.sig_pub).ok() == Some(sig)
                })
                .find_map(SignedKem::of)
        };
        if let Some(kem) = kem {
            out.insert(e.account.clone(), kem);
        }
    }
    out
}

/// What [`Vault::pq_maintain`] can do in a quantum-resistant vault: the signed X-Wing keys from
/// `directory` for the members whose entry has none. In a list by a 0.2 test build that is everybody,
/// and the next list can't keep a key without a signature, so nothing happens there until there is one
/// for each member who has a wrap: nobody loses access by it.
fn pq_grants(shared: &SharedState, directory: &[PublicKeys]) -> BTreeMap<String, SignedKem> {
    let mut kem = directory_kem(shared, directory);
    let unsigned = |e: &MemberFile| e.kem_sig.is_none();
    if shared
        .members
        .entries
        .iter()
        .any(|e| unsigned(e) && !e.waiting() && !kem.contains_key(&e.account))
    {
        return BTreeMap::new();
    }
    kem.retain(|account, _| shared.members.entry(account).is_some_and(unsigned));
    kem
}

/// What [`Vault::pq_maintain`] does with `directory` now: nothing if this account doesn't manage the
/// vault, or nobody would gain anything by it.
pub(super) fn pq_plan(shared: &SharedState, directory: &[PublicKeys]) -> Option<PqPlan> {
    if shared.role() != Some(MemberRole::Manage) || shared.keyset.kem_pub().is_none() {
        return None;
    }
    if shared.members.is_pq() {
        let kem = pq_grants(shared, directory);
        return (!kem.is_empty()).then_some(PqPlan {
            upgrade: false,
            kem,
        });
    }
    let kem = directory_kem(shared, directory);
    let entries = &shared.members.entries;
    let all = entries.iter().all(|e| kem.contains_key(&e.account));
    all.then_some(PqPlan { upgrade: true, kem })
}

impl Inner {
    /// `Ok` unless this is a shared vault where this device's role doesn't allow edits.
    pub(super) fn check_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(PassError::InvalidInput(tr!("emergency.view_only")));
        }
        match &self.shared {
            None => Ok(()),
            Some(s) if s.old.is_some() => Err(old_copy()),
            Some(s) if s.role().is_some_and(MemberRole::can_edit) => Ok(()),
            Some(_) => Err(PassError::InvalidInput(tr!("share.read_only"))),
        }
    }

    pub(super) fn is_old_copy(&self) -> bool {
        self.shared.as_ref().is_some_and(|s| s.old.is_some())
    }

    /// An older copy leaves this device in no form, and nothing goes into it.
    pub(super) fn refuse_old_copy(&self) -> Result<()> {
        if self.is_old_copy() {
            return Err(old_copy());
        }
        Ok(())
    }

    pub(super) fn can_reveal(&self) -> bool {
        self.shared
            .as_ref()
            .is_none_or(|s| s.role().is_some_and(MemberRole::can_reveal))
    }

    /// Whether `file` is encrypted with this vault's key or one it replaced. A copy on a replaced
    /// key adds no items to a shared vault, but its list still merges.
    fn knows_key_of(&self, file: &VaultFile) -> bool {
        check_key(file, &self.vk).is_ok()
            || self
                .previous_keys
                .iter()
                .any(|(k, _)| check_key(file, k).is_ok())
    }

    /// Keeps `key` as an earlier key (sealed with the current one), so copies encrypted with it
    /// can still be read (their lists merge, their items don't).
    fn add_previous_key(&mut self, key: Key) -> Result<()> {
        if key.as_slice() == self.vk.as_slice()
            || self
                .previous_keys
                .iter()
                .any(|(k, _)| k.as_slice() == key.as_slice())
        {
            return Ok(());
        }
        let sealed = seal(&self.vk, key.as_slice(), &prev_key_aad(&self.vault_id))?;
        self.previous_keys.push((key, sealed));
        self.mark_dirty();
        Ok(())
    }

    /// Takes over the earlier keys of `remote` when it has this vault's current key: keys of
    /// concurrent lists that another device kept ([`Inner::merge_members`]).
    fn adopt_previous_keys(&mut self, remote: &VaultFile) -> Result<()> {
        if check_key(remote, &self.vk).is_err() {
            return Ok(());
        }
        for (key, _) in open_previous_keys(remote, &self.vk).unwrap_or_default() {
            self.add_previous_key(key)?;
        }
        Ok(())
    }

    /// Merges the members list of `remote`, before its items.
    ///
    /// A list is adopted only if it verifies against the lists this vault accepted (every step
    /// signed by a manager of the step before) and comes later in [`CertRef::order`]: a later
    /// key epoch, then a later epoch, then the greater digest, so of two lists made at the same
    /// time from the same one every device picks the same. Adopting a list with a new key
    /// re-keys this vault (the old keys stay as earlier keys). A list that loses but verifies
    /// may still bring a key of its own (a key rotation that lost to a concurrent change): that
    /// key is kept as an earlier key. A list that doesn't verify is ignored with its key. Either
    /// way, items on any key but the current one don't merge: a member removed with a rotation
    /// still has the old key. The members who stay re-encrypt their own edits once their devices
    /// adopt the winning list.
    ///
    /// The one exception from that order: a list only this device has and that the server doesn't take
    /// from this account gives way to the server's ([`SharedState::gives_way`]). The vault goes back to
    /// the key of that list, its own becomes an earlier key, and everything is encrypted again before it
    /// is next written. The member changes made here are dropped, and the user is told.
    ///
    /// `Err` when the winning list no longer has this device's account (removed) or has other
    /// keys for it: the vault can't follow it. Also when it is a handover to this account that the
    /// user hasn't confirmed ([`takes_over`]): adopting it would give everyone in it a new key.
    pub(super) fn merge_members(&mut self, remote: &VaultFile) -> Result<()> {
        let vault_id = self.vault_id.clone();
        let shared = self.shared.as_ref().ok_or_else(not_shared)?;
        let (Some(genesis), Some(theirs)) = (&remote.genesis, &remote.members) else {
            return Err(PassError::Corrupt(tr!("vault.not_a_vault")));
        };
        if *genesis != shared.genesis {
            return Err(PassError::Conflict(tr!("share.genesis_changed")));
        }
        if theirs.cert == shared.members.cert {
            let shared = self.shared.as_mut().expect("checked above");
            shared.settle_pending(&vault_id, theirs, false);
            let path = shared.path.clone();
            shared.note_copy(remote, &self.device_id, &path);
            return self.adopt_previous_keys(remote);
        }
        let own_file = LocalList::of(remote, &shared.keyset, &self.device_id).is_some();
        let verify = |known: &[CertRef]| {
            let genesis = (&shared.genesis, &shared.genesis_digest);
            verify_members(&vault_id, genesis.0, genesis.1, theirs, known).ok()
        };
        // After many lists of its own, the way here no longer has the last one the server knows.
        let known = Some(&shared.published.path).filter(|p| shared.list_refused() && !p.is_empty());
        let Some(verified) = verify(&shared.path).or_else(|| verify(known?)) else {
            // Looking again at a list this device can't check wouldn't help.
            if let Some(shared) = self.shared.as_mut().filter(|_| !own_file) {
                shared.look_again = false;
            }
            return Ok(());
        };
        let ours = shared.path.last().cloned().ok_or_else(invalid)?;
        let keyset = shared.keyset.clone();
        let gives_way = shared.gives_way(&vault_id, theirs, &verified.path);
        if verified.current.order() > ours.order() || gives_way {
            let entry = theirs
                .entry(keyset.account())
                .ok_or_else(|| PassError::Crypto(tr!("share.removed")))?;
            if key_bytes(&entry.enc_pub)? != *keyset.enc_pub()
                || key_bytes(&entry.sig_pub)? != *keyset.sig_pub()
            {
                return Err(PassError::Crypto(tr!("share.keys_mismatch")));
            }
            if takes_over(&vault_id, &shared.genesis_digest, theirs, keyset.account()) {
                return Err(not_confirmed());
            }
            let same_key = theirs.cert.key_epoch == shared.members.cert.key_epoch
                && theirs.cert.vk_commitment == shared.members.cert.vk_commitment;
            if same_key {
                self.adopt_previous_keys(remote)?;
            } else {
                let vk = open_own_key(&vault_id, theirs, &keyset)?;
                check_key(remote, &vk).map_err(|_| invalid())?;
                let extra: Vec<Key> = open_previous_keys(remote, &vk)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect();
                self.replace_key(vk, extra)?;
            }
            let shared = self.shared.as_mut().expect("checked above");
            shared.settle_pending(&vault_id, theirs, true);
            shared.take_list(&vault_id, theirs.clone(), verified.path);
            if gives_way {
                shared.undone(&vault_id, same_key);
            }
            shared.notes.own_keys.clear();
            let path = shared.path.clone();
            shared.note_copy(remote, &self.device_id, &path);
            // A late save of a closed copy of this vault, still with the list that was given up.
            shared.look_again = shared.list_refused();
            self.header_updated_at = self.header_updated_at.max(remote.header_updated_at);
            self.note_ts(remote.header_updated_at);
            self.changed();
        } else {
            let shared = self.shared.as_mut().expect("checked above");
            shared.note_leave(&vault_id, theirs, &verified.path);
            shared.settle_pending(&vault_id, theirs, false);
            shared.note_copy(remote, &self.device_id, &verified.path);
            if !self.knows_key_of(remote) {
                if let Ok(vk) = open_own_key(&vault_id, theirs, &keyset) {
                    if check_key(remote, &vk).is_ok() {
                        self.add_previous_key(vk)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Takes back the unconfirmed member changes across a restart: those in the file this vault was
    /// opened from, or `home`, those the home vault kept, whichever were kept later. Checked against
    /// the list this copy opened with. In this device's own file, those that went into the list stay
    /// unconfirmed (only another copy can confirm them). In any other file, changes the list was built on
    /// (in its chain) are confirmed, and only the one that made the current list stays. Any other change
    /// lost to a list merged in before the restart, or its own list was never stored, and is due again
    /// when it still makes sense ([`Inner::change_due`]).
    pub(super) fn restore_pending(&mut self, home: PendingChanges) {
        let vault_id = self.vault_id.clone();
        let Some(shared) = self.shared.as_mut() else {
            return;
        };
        let own_file = shared.local.is_some();
        shared.kept = match shared.local.take() {
            Some(local) if local.rev > 0 && local.rev >= home.rev => local,
            _ => home,
        };
        let pending = shared.kept.lists.clone();
        if pending.is_empty() || !shared.pending.is_empty() {
            return;
        }
        let digest =
            |c: &CertFile| members::cert_digest(&vault_id, &shared.genesis_digest, c).ok();
        let current = digest(&shared.members.cert);
        let chain: BTreeSet<String> = shared.members.chain.iter().filter_map(digest).collect();
        // Those under no list were lost already ([`SharedState::unconfirmed`]).
        let (mut lost, mut pending): (Vec<_>, Vec<_>) =
            pending.into_iter().partition(|(d, _)| d.is_empty());
        // Not always up to the last: the lists after it may never have been stored.
        let made_current = |d: &String| Some(d) == current.as_ref();
        let mut keep = Vec::new();
        if own_file {
            // Each was built on the one before, also those further back than the chain goes.
            let in_list = |(d, _): &(String, _)| chain.contains(d) || made_current(d);
            let made = pending.iter().rposition(in_list).map_or(0, |i| i + 1);
            keep.extend(pending.drain(..made));
        } else {
            if let Some(i) = pending.iter().rposition(|(d, _)| chain.contains(d)) {
                pending.drain(..=i);
            }
            let made = pending.iter().position(|(d, _)| made_current(d));
            keep.extend(made.map(|i| pending.remove(i)));
        }
        lost.append(&mut pending);
        let lost = lost.into_iter().flat_map(|(_, changes)| changes).collect();
        let (redo, dropped) = classify_lost(&shared.members, &shared.account, lost);
        shared.lost = redo;
        shared.notice.dropped.extend(dropped);
        shared.pending.extend(keep);
    }

    /// Whether this device has a change to make to the members list by itself, which
    /// [`Inner::make_due_change`] does: member changes of its own that lost to a concurrent list, or a
    /// new key because somebody who left has the current one.
    ///
    /// Opening a vault only finds that out. It is done when the vault is next written (every file this
    /// vault makes goes through [`Inner::encode_file`]) or an app asks for it ([`Vault::pq_maintain`]).
    /// So where this device may make a list, nothing is encrypted with a key somebody outside knows, and a
    /// vault that is opened and closed again leaves nothing behind that no other copy has.
    ///
    /// Never while the app may not upload the vault ([`Vault::set_upload_allowed`]): the new list would
    /// help nobody, and this file with the old key stays on this device. Nor while the server lets this
    /// account change no members ([`Vault::set_members_allowed`]): it would refuse the file, and the items
    /// in it wouldn't reach anybody. Items are then encrypted with the key somebody outside knows, on this
    /// device. Whether they leave it: [`Inner::upload_refused`].
    pub(super) fn change_due(&self) -> bool {
        let may = |s: &SharedState| s.uploads && s.may_change_members();
        let due = |s: &SharedState| may(s) && s.due(&self.vault_id);
        self.shared.as_ref().is_some_and(due)
    }

    /// The same, whether this device may do it now or not.
    pub(super) fn change_waits(&self) -> bool {
        self.shared.as_ref().is_some_and(|s| s.due(&self.vault_id))
    }

    /// Makes the change that is due ([`Inner::change_due`]), if one is. A list that needs the user's
    /// yes first ([`takes_over`]) never gets this far.
    ///
    /// * The member changes of this device that lost to a concurrent list are applied again on top of
    ///   the winner when they still make sense and this account still manages the vault.
    /// * The key is replaced if somebody who left has it. A manager who leaves signs the list without
    ///   themselves, and their device made its key (it re-encrypts the vault for the upload). The
    ///   first remaining manager whose device sees that replaces it, so the one who left can't read
    ///   what is added later, even with the host's help.
    ///
    /// Both in one list where possible: a change applied again with the old key would hide that its
    /// maker left. If the changes can't be made, the key is replaced all the same. All of it goes into
    /// the notice, also a key that couldn't be replaced; the vault stays usable then, and the next
    /// write tries again. `plan`: what [`Vault::pq_maintain`] adds. The changes that were applied again.
    fn make_due_change(&mut self, plan: PqPlan) -> Vec<MemberChange> {
        self.drop_lost();
        if !self.change_due() {
            return Vec::new();
        }
        let Some(shared) = self.shared.as_mut() else {
            return Vec::new();
        };
        let lost = std::mem::take(&mut shared.lost);
        let (redo, dropped) = classify_lost(&shared.members, &shared.account, lost);
        let new_key = shared.needs_new_key(&self.vault_id);
        let had_access = shared.with_access();
        let mut notice = MembersNotice {
            dropped,
            ..Default::default()
        };
        match self.make_again(redo.clone(), Vec::new(), new_key, plan) {
            Ok((made, failed)) => {
                notice.reapplied = made;
                notice.dropped.extend(failed);
                notice.rotated_after_leave = new_key;
            }
            Err(_) => {
                notice.dropped.extend(redo);
                notice.key_change_failed = new_key;
            }
        }
        let reapplied = notice.reapplied.clone();
        if let Some(shared) = self.shared.as_mut() {
            notice.lost_access = shared.lost_access(&had_access);
            shared.notice.absorb(notice);
        }
        reapplied
    }

    /// Nobody applies the lost changes of somebody who no longer manages the vault again. The user is told
    /// now, also while no list may be made.
    fn drop_lost(&mut self) {
        let Some(shared) = self.shared.as_mut() else {
            return;
        };
        if shared.old.is_none() && shared.role() != Some(MemberRole::Manage) {
            let lost = std::mem::take(&mut shared.lost);
            let (_, dropped) = classify_lost(&shared.members, &shared.account, lost);
            shared.notice.dropped.extend(dropped);
        }
    }

    /// Makes `own`, changes of this user that are due ([`classify_lost`]), and `with`, which has to be in
    /// the first list made here, as has a new key if `rotate`. In one list if possible. If not, one
    /// person at a time, removals first, so that a change that no longer works keeps nobody else's from
    /// being made. The changes made and those that couldn't be; `Err` if nothing changed although `with`
    /// or `rotate` asked for it.
    pub(super) fn make_again(
        &mut self,
        own: Vec<MemberChange>,
        with: Vec<MemberChange>,
        rotate: bool,
        plan: PqPlan,
    ) -> Result<(Vec<MemberChange>, Vec<MemberChange>)> {
        if own.is_empty() && with.is_empty() && !rotate {
            return Ok((own, Vec::new()));
        }
        let all: Vec<_> = with.iter().chain(&own).cloned().collect();
        if self.change_members_pq(all, rotate, plan.clone()).is_ok() {
            return Ok((own, Vec::new()));
        }
        let mut people: Vec<Vec<MemberChange>> = Vec::new();
        for change in own {
            match people.iter_mut().find(|p| p[0].account() == change.account()) {
                Some(theirs) => theirs.push(change),
                None => people.push(vec![change]),
            }
        }
        // Who is removed and added again, too: at least out.
        people.sort_by_key(|p| !matches!(p[0], MemberChange::Remove { .. }));
        let mut first = Some((with, rotate, plan));
        let (mut made, mut failed) = (Vec::new(), Vec::new());
        for mut theirs in people {
            loop {
                let (mut changes, rotate, plan) = first.clone().unwrap_or_default();
                changes.extend(theirs.iter().cloned());
                if self.change_members_pq(changes, rotate, plan).is_ok() {
                    first = None;
                    made.append(&mut theirs);
                    break;
                }
                failed.extend(theirs.pop());
                if !matches!(theirs[..], [MemberChange::Remove { .. }]) {
                    failed.append(&mut theirs);
                    break;
                }
            }
        }
        if let Some((with, rotate, plan)) = first {
            if rotate || !with.is_empty() {
                self.change_members_pq(with, rotate, plan)?;
            }
        }
        Ok((made, failed))
    }

    /// [`Inner::make_due_change`] after a merge, once its items are in, and before anything is encrypted.
    pub(super) fn settle_members(&mut self) {
        self.make_due_change(PqPlan::default());
    }

    /// The same for a file that is about to be uploaded, whatever the app said about uploads. What it said
    /// about members ([`Vault::set_members_allowed`]) still counts.
    pub(super) fn settle_for_upload(&mut self) {
        let allow = |inner: &mut Inner, uploads| {
            let shared = inner.shared.as_mut();
            shared.is_none_or(|s| std::mem::replace(&mut s.uploads, uploads))
        };
        let before = allow(self, true);
        self.settle_members();
        allow(self, before);
    }

    /// [`SharedState::note_remembered`]
    pub(super) fn note_remembered(&mut self, record: Option<ShareTrust>) {
        if let Some(shared) = self.shared.as_mut() {
            shared.note_remembered(&self.vault_id, record);
        }
    }

    /// Whether nothing of this vault may go up now:
    ///
    /// * The app said that the server would refuse the current list ([`Vault::set_members_allowed`]).
    /// * Or somebody who left has the key, this account should replace it by the signed list, and only the
    ///   server says it can't. The server could say so to get new items under that key. Another manager in
    ///   the list can end the wait with a new key, as can the server by giving the role back. If there is
    ///   no other, nobody could, so the vault goes up ([`Inner::note_key_stays`]).
    #[cfg(feature = "sync-core")]
    pub(super) fn upload_refused(&self) -> bool {
        self.shared.as_ref().is_some_and(|s| {
            (!s.members_allowed && s.list_refused())
                || (s.key_stays(&self.vault_id) && s.another_can_sign())
        })
    }

    /// [`SharedState::note_key_stays`], for a file that goes up.
    #[cfg(feature = "sync-core")]
    pub(super) fn note_key_stays(&mut self) {
        if let Some(shared) = self.shared.as_mut() {
            shared.note_key_stays(&self.vault_id);
        }
    }

    /// A file with this fingerprint was made for an upload, for [`Inner::note_members_uploaded`].
    #[cfg(feature = "sync-core")]
    pub(super) fn note_members_sent(&mut self, fingerprint: &str) {
        if let Some(s) = self.shared.as_mut() {
            let known = Known::of(&self.vault_id, &s.genesis_digest, &s.members, s.path.clone());
            s.sent = Some((fingerprint.to_string(), known));
        }
    }

    /// The server has the file with this fingerprint. `true` if its list is news.
    #[cfg(feature = "sync-core")]
    pub(super) fn note_members_uploaded(&mut self, fingerprint: &str) -> bool {
        let Some(s) = self.shared.as_mut() else {
            return false;
        };
        let sent = s.sent.take_if(|(f, _)| f == fingerprint);
        sent.is_some_and(|(_, known)| s.note_published(known))
    }

    /// Applies `changes` to the members list as a new list signed by this device's keyset,
    /// with a new vault key when `rotate` or any change needs one. All of them or none. They make two
    /// lists when this account leaves and makes somebody else a manager in one go.
    fn change_members(&mut self, changes: Vec<MemberChange>, rotate: bool) -> Result<()> {
        self.change_members_pq(changes, rotate, PqPlan::default())
    }

    /// [`Inner::change_members`] with `plan`: an upgrade to a quantum-resistant list (a new key
    /// wrapped with X-Wing for everyone `plan.kem` has a key for; the others wait), and X-Wing
    /// keys for waiting members of a quantum-resistant list (the current key wrapped for them).
    fn change_members_pq(
        &mut self,
        changes: Vec<MemberChange>,
        rotate: bool,
        plan: PqPlan,
    ) -> Result<()> {
        let shared = self.shared.as_ref().ok_or_else(not_shared)?;
        if shared.old.is_some() {
            return Err(old_copy());
        }
        shared.check_may_change_members()?;
        if !shared.uploads {
            return Err(PassError::InvalidInput(tr!("share.no_upload")));
        }
        let mut lists = self.next_lists(shared, &self.vk, changes, rotate, plan)?;
        // Every list is made and checked by now. Only the new key can still fail, before it changes
        // anything, so the vault takes all of it or none.
        let mut keys: Vec<Key> = lists.iter_mut().filter_map(|l| l.new_key.take()).collect();
        if let Some(vk) = keys.pop() {
            self.replace_key(vk, keys)?;
        }
        if lists.is_empty() {
            return Ok(());
        }
        let shared = self.shared.as_mut().expect("checked above");
        for list in lists {
            if !list.changes.is_empty() {
                shared.pending.push((list.digest, list.changes));
            }
            shared.members = list.members;
            shared.path = list.path;
        }
        let header = self.header_updated_at;
        self.header_updated_at = self.next_ts(header);
        self.changed();
        Ok(())
    }

    /// The lists that make `changes` ([`Inner::change_members_pq`]) after the one in `shared`, whose
    /// vault key is `current`: none if nothing changes, two if this account leaves and somebody else
    /// becomes a manager with it, else one. Changes nothing here.
    fn next_lists(
        &self,
        shared: &SharedState,
        current: &Key,
        changes: Vec<MemberChange>,
        mut rotate: bool,
        plan: PqPlan,
    ) -> Result<Vec<NextList>> {
        let requested = changes.clone();
        let vault_id = self.vault_id.clone();
        let me = shared.account.clone();
        let was_pq = shared.members.is_pq();
        let pq = was_pq || plan.upgrade;
        if plan.upgrade && !was_pq {
            rotate = true;
        }
        let current_order = shared.path.last().map(CertRef::order);
        let floor = shared.floor.as_ref().filter(|f| Some(f.order()) > current_order);
        rotate |= floor.is_some();
        let own_kem = pq
            .then(|| SignedKem::of(&shared.keyset.public_keys()))
            .flatten();
        if pq && own_kem.is_none() {
            return Err(PassError::InvalidInput(tr!("share.pq_keys_missing")));
        }
        // An X-Wing key for an added or re-keyed person in a quantum-resistant list.
        let kem_of = |keys: &PublicKeys| -> Result<Option<SignedKem>> {
            if !pq {
                return Ok(None);
            }
            match SignedKem::of(keys) {
                Some(kem) => Ok(Some(kem)),
                None => Err(PassError::InvalidInput(tr!(
                    "share.needs_update",
                    account = keys.account.clone()
                ))),
            }
        };
        let mine = shared
            .members
            .entry(&me)
            .ok_or_else(|| PassError::Crypto(tr!("share.not_a_member")))?;
        if mine.role() != MemberRole::Manage {
            return Err(PassError::InvalidInput(tr!("share.not_manager")));
        }
        if key_bytes(&mine.sig_pub)? != *shared.keyset.sig_pub() {
            return Err(PassError::Crypto(tr!("share.keys_mismatch")));
        }
        let mut entries = shared.members.entries.clone();
        let mut rewrap: BTreeSet<String> = BTreeSet::new();
        // Whose keys the user is adding: those have to work.
        let mut added: BTreeSet<String> = BTreeSet::new();
        let now = now_ms();
        let find = |entries: &[MemberFile], account: &str| -> Result<usize> {
            entries
                .iter()
                .position(|e| e.account == account)
                .ok_or_else(|| PassError::NotFound(tr!("share.no_member")))
        };
        let check_group = |group: &Option<String>| -> Result<()> {
            if group.as_deref().is_some_and(|g| !valid_id(g)) {
                return Err(PassError::InvalidInput(tr!("share.bad_group")));
            }
            Ok(())
        };
        for change in changes {
            match change {
                MemberChange::Add { keys, role, group } => {
                    keys.verify()?;
                    check_group(&group)?;
                    if entries.iter().any(|e| e.account == keys.account) {
                        return Err(PassError::InvalidInput(tr!("share.member_exists")));
                    }
                    let kem = kem_of(&keys)?;
                    rewrap.insert(keys.account.clone());
                    added.insert(keys.account.clone());
                    let mut entry = MemberFile {
                        account: keys.account,
                        role: role.as_str().into(),
                        enc_pub: keys.enc_pub,
                        sig_pub: keys.sig_pub,
                        kem_pub: None,
                        kem_sig: None,
                        group,
                        // Wrapped below.
                        wrapped_key: None,
                        added_by: me.clone(),
                        added_at: now,
                    };
                    entry.set_kem(kem);
                    entries.push(entry);
                }
                MemberChange::SetRole { account, role } => {
                    let i = find(&entries, &account)?;
                    entries[i].role = role.as_str().into();
                }
                MemberChange::SetGroup { account, group } => {
                    check_group(&group)?;
                    let i = find(&entries, &account)?;
                    entries[i].group = group;
                }
                MemberChange::ReplaceKeys { keys } => {
                    keys.verify()?;
                    if keys.account == me {
                        return Err(PassError::InvalidInput(tr!("share.not_yourself")));
                    }
                    let kem = kem_of(&keys)?;
                    let i = find(&entries, &keys.account)?;
                    added.insert(keys.account.clone());
                    entries[i].enc_pub = keys.enc_pub;
                    entries[i].sig_pub = keys.sig_pub;
                    entries[i].set_kem(kem);
                    rotate = true;
                }
                MemberChange::Remove { account } => {
                    // A manager may leave while another manager remains (checked below).
                    let i = find(&entries, &account)?;
                    entries.remove(i);
                    rotate = true;
                }
            }
        }
        // Nothing to do, and no reason to touch the X-Wing keys either.
        if !rotate && plan.kem.is_empty() && entries == shared.members.entries {
            return Ok(Vec::new());
        }
        // The first list with signed X-Wing keys after one without (a 0.2 test build's) gets a new
        // vault key: the old one was wrapped for keys that may be anybody's.
        if was_pq && !shared.members.kem_signed() {
            rotate = true;
        }
        if pq {
            // X-Wing keys: this device's own, then those the plan brings for members without one they
            // signed (everyone on an upgrade or in a list by a 0.2 test build, waiting members
            // later). Whoever has none then waits: an unsigned key may be anybody's.
            for e in entries.iter_mut().filter(|e| e.kem_sig.is_none()) {
                let kem = if e.account == me {
                    own_kem.clone()
                } else {
                    plan.kem.get(&e.account).cloned()
                };
                if kem.is_some() {
                    e.set_kem(kem);
                    rewrap.insert(e.account.clone());
                }
            }
            drop_unsigned(&mut entries);
        }
        // A list keeps a manager who can open it.
        if !entries
            .iter()
            .any(|e| e.role() == MemberRole::Manage && (!pq || e.kem_pub.is_some()))
        {
            return Err(PassError::InvalidInput(tr!("share.last_manager")));
        }
        if entries.len() > MAX_MEMBERS {
            return Err(PassError::InvalidInput(tr!("share.too_many_members")));
        }
        // A list that names a new manager and no longer its signer is what a handover looks like, and
        // the new manager's app wouldn't open it without asking ([`takes_over`]). So this account
        // makes them a manager first and leaves with a list of its own.
        let managers = &shared.members.cert.managers;
        let made_manager = |e: &MemberFile| {
            e.role() == MemberRole::Manage && !managers.iter().any(|m| m.account == e.account)
        };
        if entries.iter().all(|e| e.account != me)
            && entries.iter().any(made_manager)
            && requested.iter().any(|c| c.account() != me)
        {
            let (mine, others) = requested.into_iter().partition(|c| c.account() == me);
            // The leave gets a new key by itself, so `rotate` asks nothing more of the first list.
            let mut lists = self.next_lists(shared, current, others, false, plan)?;
            let mut after = shared.clone();
            let mut key = current.clone();
            if let Some(list) = lists.last() {
                after.members = list.members.clone();
                after.path = list.path.clone();
                if let Some(new_key) = &list.new_key {
                    key = new_key.clone();
                }
            }
            lists.extend(self.next_lists(&after, &key, mine, false, PqPlan::default())?);
            return Ok(lists);
        }
        entries.sort_by(|a, b| a.account.cmp(&b.account));
        if !rotate && entries == shared.members.entries {
            return Ok(Vec::new());
        }
        let old_key_epoch = shared.members.cert.key_epoch;
        let (vk, key_epoch) = if rotate {
            let last = floor.map_or(old_key_epoch, |f| f.key_epoch.max(old_key_epoch));
            let next = last.checked_add(1);
            let next = next.ok_or_else(|| PassError::Crypto(tr!("error.internal")))?;
            (crypto::random_key(), next)
        } else {
            (current.clone(), old_key_epoch)
        };
        for e in entries.iter_mut() {
            if !rotate && !rewrap.contains(&e.account) {
                continue;
            }
            // Waiting: no wrap until they publish X-Wing keys (never a classic one).
            if pq && e.kem_pub.is_none() {
                e.wrapped_key = None;
                continue;
            }
            let account = e.account.clone();
            let classic = |enc_pub: &[u8; 32]| {
                wrap_member_key_classic(enc_pub, &vault_id, &account, key_epoch, &vk)
            };
            let wrap = if pq {
                wrap_member_key_pq(e, &vault_id, key_epoch, &vk)
            } else {
                key_bytes(&e.enc_pub).and_then(|k| classic(&k))
            };
            e.wrapped_key = match wrap {
                Ok(wrap) => Some(wrap),
                Err(err) if added.contains(&e.account) => return Err(err),
                // A key nothing can be wrapped for, perhaps put into the list to keep everybody on
                // the old vault key. That member goes without, not the others. A classic list needs
                // a wrap for everyone, so theirs is for a key nobody has.
                Err(_) if pq => {
                    e.set_kem(None);
                    None
                }
                Err(_) => Some(classic(&crypto::random_bytes())?),
            };
        }
        let signed = sign_members(
            &vault_id,
            &shared.genesis_digest,
            &shared.keyset,
            Some(&shared.members),
            entries,
            key_epoch,
            &vk,
            pq,
        )?;
        // What every other member's device will check.
        let verified = verify_members(
            &vault_id,
            &shared.genesis,
            &shared.genesis_digest,
            &signed,
            &shared.path,
        )
        .map_err(|_| PassError::Crypto(tr!("error.internal")))?;
        if floor.is_some_and(|f| verified.current.order() <= f.order()) {
            return Err(PassError::Crypto(tr!("error.internal")));
        }
        Ok(vec![NextList {
            members: signed,
            path: verified.path,
            digest: verified.current.digest,
            new_key: rotate.then_some(vk),
            changes: requested,
        }])
    }
}

/// Shared vaults, as the apps use them (UniFFI).
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// A new, empty shared vault made by `keyset`'s account, its first manager. `kind` decides the
    /// apps' wording (an organisation's vault or a direct share); `org` names its organisation, if
    /// any. Save and upload it. Quantum-resistant (file version 5) when the creator has X-Wing
    /// keys; [`Vault::create_shared_for`] when the first members are known.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn create_shared(
        keyset: &UserKeyset,
        kind: SharedKind,
        org: Option<String>,
        device_id: &str,
    ) -> Result<Arc<Vault>> {
        Vault::create_shared_for(keyset, kind, org, device_id, Vec::new())
    }

    /// [`Vault::create_shared`] for the people about to be added (`members`, their public keys;
    /// add them afterwards as usual). Quantum-resistant (file version 5) when the creator and every
    /// one of them have published X-Wing keys ([`PublicKeys::has_kem`]). Otherwise, with someone
    /// still on an older Passyble, it starts classic (version 2) so they can be added, and a
    /// manager's [`Vault::pq_maintain`] upgrades it once everyone has updated, as any older vault.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn create_shared_for(
        keyset: &UserKeyset,
        kind: SharedKind,
        org: Option<String>,
        device_id: &str,
        members: Vec<PublicKeys>,
    ) -> Result<Arc<Vault>> {
        if org.as_deref().is_some_and(|o| !valid_id(o)) {
            return Err(PassError::InvalidInput(tr!("share.bad_org")));
        }
        let vault_id = uuid::Uuid::new_v4().to_string();
        let vk = crypto::random_key();
        let key_check = seal(&vk, vault_id.as_bytes(), &key_check_aad(&vault_id))?;
        let now = now_ms();
        let genesis = sign_genesis(&vault_id, keyset, now, kind.as_str(), org)?;
        let genesis_digest = verify_genesis(&vault_id, &genesis)?;
        let id = vault_id.clone();
        let account = keyset.account().to_string();
        // Quantum-resistant from the start (file version 5) when the creator has X-Wing keys, as
        // every keyset of Passyble 0.2 has, and so has everyone about to be added. A version 5
        // vault never takes classic keys, so with someone on an older Passyble it starts classic.
        let others_ready = members
            .iter()
            .filter(|k| k.account != account)
            .all(PublicKeys::has_kem);
        let pq = others_ready && keyset.kem_pub().is_some();
        let mut me = MemberFile {
            account: account.clone(),
            role: MemberRole::Manage.as_str().into(),
            enc_pub: b64_encode(keyset.enc_pub()),
            sig_pub: b64_encode(keyset.sig_pub()),
            kem_pub: None,
            kem_sig: None,
            group: None,
            wrapped_key: None,
            added_by: account.clone(),
            added_at: now,
        };
        me.wrapped_key = Some(if pq {
            me.set_kem(SignedKem::of(&keyset.public_keys()));
            wrap_member_key_pq(&me, &vault_id, 1, &vk)?
        } else {
            wrap_member_key_classic(keyset.enc_pub(), &vault_id, &account, 1, &vk)?
        });
        let members =
            sign_members(&vault_id, &genesis_digest, keyset, None, vec![me], 1, &vk, pq)?;
        let path = vec![cert_ref(&vault_id, &genesis_digest, &members.cert)?];
        let inner = Inner {
            vault_id,
            device_id: device_id.to_string(),
            vk,
            kdf: stub_kdf(),
            wrapped_key: stub_wrapped_key(),
            key_check,
            header_updated_at: now,
            records: Default::default(),
            dirty: true,
            dirty_generation: 0,
            last_ts: now,
            sync: None,
            pending_members: Default::default(),
            breach_watch: None,
            drafts: Default::default(),
            files: Default::default(),
            revision: 0,
            previous_keys: Vec::new(),
            header_auth: None,
            usage: Default::default(),
            usage_since: None,
            recovery: None,
            settings: None,
            read_only: false,
            caches: Default::default(),
            account: None,
            account_recovery: None,
            // No other copy can have a list before the first one, so that one counts as known.
            shared: Some(SharedState::new(
                &id,
                keyset,
                genesis,
                genesis_digest,
                members,
                path,
                true,
            )),
        };
        Ok(Arc::new(Vault {
            inner: Mutex::new(inner),
        }))
    }

    /// [`Vault::open_shared`] with the keyset and the trust record kept in `home`, the user's
    /// personal vault; records the accepted list in `home` (save `home` afterwards). What the
    /// apps use to open a shared vault.
    ///
    /// If a member change of this device is still to be made again, or somebody who left has the vault
    /// key, the vault is dirty right after this ([`Vault::is_dirty`]). The change is made when the
    /// vault is next written ([`Vault::serialize`], [`Vault::save_snapshot`], a sync), so store and
    /// upload it soon: other members keep using the old key until then. A manager's app calls
    /// [`Vault::pq_maintain`] first. An app that only opens and closes the vault changes nothing.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn open_shared_with_home(
        file: Vec<u8>,
        home: &Vault,
        account: &str,
        device_id: &str,
    ) -> Result<Arc<Vault>> {
        let keyset = home
            .user_keyset(account)?
            .ok_or_else(|| PassError::NotFound(tr!("share.no_keyset")))?;
        let parsed = parse_file(&file)?;
        let trust = home.stored_share_trust(&parsed.vault_id);
        let pending = home.stored_pending_members(&parsed.vault_id);
        let vault = Self::open_shared_parsed(parsed, &keyset, trust.as_ref(), device_id, false)?;
        {
            let mut inner = vault.lock();
            inner.note_remembered(trust);
            inner.restore_pending(pending);
            // Only marked: to be stored, and changed by that.
            if inner.change_due() {
                inner.mark_dirty();
            }
        }
        home.remember_trust_of(&vault)?;
        Ok(vault)
    }

    pub fn is_shared(&self) -> bool {
        self.lock().shared.is_some()
    }

    /// Whether the app may upload this shared vault (`true` from the start). Say `false` right after
    /// opening it if the server takes no uploads for it (the plan ended, no access to write), and `true`
    /// once it does again.
    ///
    /// Until then no member change is made here: one the user asks for is refused (`share.no_upload`),
    /// and the app has to show that, or they think somebody was removed who still has the vault. A new key
    /// that is due after a manager left ([`SharedInfo::key_change_due`]) waits, as do changes to make
    /// again. Such a list would be on this device only, nobody would be kept out by it, and the next real
    /// one would come after another. Items are still saved here, with the key everybody has; a file made
    /// for an upload never is.
    pub fn set_upload_allowed(&self, allowed: bool) {
        let mut inner = self.lock();
        let Some(shared) = inner.shared.as_mut() else {
            return;
        };
        shared.uploads = allowed;
        if inner.change_due() {
            inner.mark_dirty();
        }
    }

    /// Whether the server lets this account change who has access (`true` from the start, and always for a
    /// vault that isn't on a Passyble server). A Passyble server says it in `whoami` (`manage`): pass that on
    /// right after opening the vault, before anything is written, and after every `whoami`. The role in the
    /// members list can be another one for a while, until a manager's app has signed the new list.
    ///
    /// While `false`, this device makes no members list at all, not even for an upload: a change the user asks
    /// for is refused (`share.members_not_allowed`; show it, nobody was added or removed), and a change that is
    /// due stays due. The server would refuse the file (`members_manager_only`), and with it every item
    /// changed here. Items can still be edited and uploaded, with one exception: if somebody who left has
    /// the key ([`SharedInfo::key_change_due`]), this account manages the vault by its signed list, and so
    /// does somebody else, uploads wait (`server.members_manager_only`) until one of them has replaced the
    /// key. If this account is the only manager, they go up, and [`MembersNotice::key_change_failed`] says
    /// so once.
    ///
    /// If this device has made such a list already, the next sync looks at the server's again. The vault
    /// goes back to that one if it no longer has this account as a manager. All items are kept, and the
    /// member changes made here are in [`MembersNotice::dropped`]. Otherwise nothing of the vault can be
    /// uploaded (`server.members_manager_only`) until a manager's app has synced. An app that syncs by itself says `false`
    /// here too when the server answers `members_manager_only`, then downloads and merges once more.
    pub fn set_members_allowed(&self, allowed: bool) {
        let mut inner = self.lock();
        let Some(shared) = inner.shared.as_mut() else {
            return;
        };
        let before = std::mem::replace(&mut shared.members_allowed, allowed);
        if before != allowed {
            shared.members_refused &= !allowed;
            shared.look_again = shared.list_refused();
            if inner.change_due() {
                inner.mark_dirty();
            }
        }
    }

    /// Whether this device may change the members as far as the server is concerned: `false` after
    /// [`Vault::set_members_allowed`] with `false`, and since a sync in which the server refused a list. An
    /// app that said `true` then says `false`, so that the `true` of the next `whoami` counts again.
    pub fn members_allowed(&self) -> bool {
        let inner = self.lock();
        inner.shared.as_ref().is_none_or(SharedState::may_change_members)
    }

    /// The members list and this device's role; `None` for a personal vault.
    pub fn shared_info(&self) -> Option<SharedInfo> {
        let inner = self.lock();
        inner.shared.as_ref().map(|s| s.info(&inner.vault_id))
    }

    /// This device's role in a shared vault; `None` for a personal vault.
    pub fn shared_role(&self) -> Option<MemberRole> {
        self.lock().shared.as_ref().and_then(SharedState::role)
    }

    /// Whether items may be added, changed and deleted here (always in a personal vault).
    pub fn can_edit(&self) -> bool {
        self.lock().check_writable().is_ok()
    }

    /// Whether the apps may show and copy this vault's secrets: `false` for a fill-only member. The
    /// core can't enforce it (the item still holds the password for filling), so the apps hide
    /// Reveal, Copy, Export and the password history.
    pub fn can_reveal_secrets(&self) -> bool {
        self.lock().can_reveal()
    }

    /// Applies `changes` that wrap the key to no one new (roles, groups, removals) as one new
    /// members list signed with this device's keyset (managers only). A removal also rotates the
    /// vault key (the old one kept as an earlier key). Save and upload afterwards. `Add` and
    /// `ReplaceKeys` are refused (`InvalidInput`): use [`Vault::change_members_pinned`], which
    /// checks the keys against the user's pins. This account's own leave is a second list if somebody
    /// else becomes a manager with it. If any change isn't possible, none is made.
    pub fn change_members(&self, changes: Vec<MemberChange>) -> Result<SharedInfo> {
        if changes
            .iter()
            .any(|c| matches!(c, MemberChange::Add { .. } | MemberChange::ReplaceKeys { .. }))
        {
            return Err(PassError::InvalidInput(tr!("share.needs_verified_keys")));
        }
        self.apply_member_changes(changes)
    }

    /// [`Vault::change_members`] for any change, after checking every key it would wrap the
    /// vault key to against the pins in `home`, the user's home vault: keys the user compared, or
    /// the user's own. Anything else is refused (`Crypto`)
    /// and nothing changes; [`Vault::unpinned_changes`] lists those people for the app to show
    /// with their fingerprints. A "confirmed" flag from the account service doesn't count.
    pub fn change_members_pinned(
        &self,
        changes: Vec<MemberChange>,
        home: &Vault,
    ) -> Result<SharedInfo> {
        if home.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        for change in &changes {
            if let MemberChange::Add { keys, .. } | MemberChange::ReplaceKeys { keys } = change {
                home.require_pinned(keys, PERSONAL_SCOPE)?;
            }
        }
        self.apply_member_changes(changes)
    }

    /// Adds `keys` (pinned in `home`, [`Vault::change_members_pinned`]) with `role`.
    pub fn add_member(
        &self,
        keys: PublicKeys,
        role: MemberRole,
        group: Option<String>,
        home: &Vault,
    ) -> Result<SharedInfo> {
        self.change_members_pinned(vec![MemberChange::Add { keys, role, group }], home)
    }

    pub fn set_member_role(&self, account: &str, role: MemberRole) -> Result<SharedInfo> {
        self.change_members(vec![MemberChange::SetRole {
            account: account.to_string(),
            role,
        }])
    }

    /// Removes a member and rotates the vault key. The removed member keeps what their devices
    /// already downloaded; the apps offer to change the passwords they could see.
    pub fn remove_member(&self, account: &str) -> Result<SharedInfo> {
        self.change_members(vec![MemberChange::Remove {
            account: account.to_string(),
        }])
    }

    /// This device's account leaves the shared vault (a manager, while another manager remains): a
    /// new list without it, with a new key for everyone else. Upload, then delete this device's
    /// copy and tell the account service. The first remaining manager who syncs replaces the key
    /// again, since this device made it ([`MembersNotice::rotated_after_leave`]). A member who
    /// doesn't manage the vault leaves through the account service.
    pub fn leave_shared(&self) -> Result<()> {
        let me = {
            let inner = self.lock();
            let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
            shared.account.clone()
        };
        self.change_members(vec![MemberChange::Remove { account: me }])
            .map(|_| ())
    }

    /// What merges and opens did to the members list on this device's behalf since the last
    /// call (changes applied again after losing to a concurrent change, changes dropped, a key
    /// replaced after a manager left or that couldn't be, members who lost access by it); `None` when
    /// nothing happened or for a personal vault. After an open it is complete once the vault was
    /// written: ask after [`Vault::pq_maintain`] and the save, not before.
    pub fn take_members_notice(&self) -> Option<MembersNotice> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let shared = inner.shared.as_mut().filter(|s| s.old.is_none())?;
        let mut notice = std::mem::take(&mut shared.notice);
        let told = shared.note_told(&inner.vault_id, &notice);
        // Only those who are still without it.
        let waits = |account: &String| {
            let entry = shared.members.entry(account);
            entry.is_some_and(|e| no_access(&shared.members, e))
        };
        notice.lost_access.retain(waits);
        if told {
            inner.mark_dirty();
        }
        (!notice.is_empty()).then_some(notice)
    }

    /// A new vault key for the same members (a manager only), e.g. after a device was lost.
    pub fn rotate_shared_key(&self) -> Result<SharedInfo> {
        let mut inner = self.lock();
        inner.settle_members();
        inner.change_members(Vec::new(), true)?;
        if let Some(shared) = inner.shared.as_mut() {
            shared.note_own_key();
        }
        let info = inner.shared.as_ref().map(|s| s.info(&inner.vault_id));
        info.ok_or_else(not_shared)
    }

    /// Whether this shared vault is quantum-resistant (file version 5) and who holds it back.
    /// `directory`: the members' public keys as the account service hands them out (a manager's
    /// app fetches them; others may pass none). Before the upgrade, `behind` lists the members
    /// without published X-Wing keys there (they use an older Passyble); after it, the members
    /// still waiting for access, or whose X-Wing key a 0.2 test build listed without their signature:
    /// they lose access with the next change unless [`Vault::pq_maintain`] sees their published keys
    /// first. `None` for a personal vault.
    pub fn pq_status(&self, directory: Vec<PublicKeys>) -> Option<QuantumStatus> {
        let inner = self.lock();
        let shared = inner.shared.as_ref()?;
        let manager = shared.role() == Some(MemberRole::Manage)
            && shared.old.is_none()
            && shared.may_change_members();
        let own_kem = shared.keyset.kem_pub().is_some();
        if shared.members.is_pq() {
            let behind: Vec<String> = shared
                .members
                .entries
                .iter()
                .filter(|e| e.kem_sig.is_none() && e.account != shared.account)
                .map(|e| e.account.clone())
                .collect();
            return Some(QuantumStatus {
                quantum_resistant: true,
                can_grant: manager
                    && own_kem
                    && pq_grants(shared, &directory)
                        .keys()
                        .any(|a| behind.contains(a)),
                behind,
                can_upgrade: false,
            });
        }
        let kem = directory_kem(shared, &directory);
        Some(QuantumStatus {
            quantum_resistant: false,
            behind: shared
                .members
                .entries
                .iter()
                .filter(|e| !kem.contains_key(&e.account))
                .map(|e| e.account.clone())
                .collect(),
            can_upgrade: manager && own_kem,
            can_grant: false,
        })
    }

    /// What a manager's app calls after every open and sync of a shared vault, with the members'
    /// public keys from the account service (`directory`): once every member has published
    /// X-Wing keys, upgrades the vault to version 5 ([`Vault::pq_upgrade_now`], nobody waits);
    /// in a quantum-resistant vault, wraps the current key for waiting members who have published
    /// X-Wing keys since, and puts everybody's signed X-Wing key into a list by a 0.2 test build, with
    /// a new vault key.
    ///
    /// It also makes the change an open found to be due ([`Vault::open_shared_with_home`]): a new key
    /// after a manager left, member changes to apply again. Call it for every vault this account
    /// manages, also with an empty `directory`, and take the notice ([`Vault::take_members_notice`])
    /// afterwards. `true` when the list changed: save and upload. `false` (nothing to do) for a member
    /// who doesn't manage the vault, a personal vault, or members still on older apps, and while the vault
    /// can't be uploaded ([`Vault::set_upload_allowed`]) or the server takes no members list from this
    /// account ([`Vault::set_members_allowed`]).
    pub fn pq_maintain(&self, directory: Vec<PublicKeys>) -> Result<bool> {
        let mut inner = self.lock();
        let shared = inner.shared.as_ref();
        let may = |s: &&SharedState| s.uploads && s.may_change_members() && s.old.is_none();
        let Some(shared) = shared.filter(may) else {
            return Ok(false);
        };
        let before = shared.members.cert.clone();
        let plan = pq_plan(shared, &directory);
        // One list for all of it: with their published keys, nobody loses access by a new vault key.
        inner.make_due_change(plan.clone().unwrap_or_default());
        let changed = |inner: &Inner| {
            let cert = inner.shared.as_ref().map(|s| &s.members.cert);
            cert != Some(&before)
        };
        if let Some(plan) = plan.filter(|_| !changed(&inner)) {
            inner.change_members_pq(Vec::new(), false, plan)?;
        }
        Ok(changed(&inner))
    }

    /// "Upgrade now" (a manager): makes the vault quantum-resistant (file version 5) at once. A
    /// new vault key, every item re-encrypted on the next save (the old key kept as an earlier
    /// key), the key wrapped with X-Wing for every member with published X-Wing keys in
    /// `directory`. Members without them stay listed with their role but get no wrap: they lose
    /// access until they update Passyble, and a manager's [`Vault::pq_maintain`] gives it back
    /// once they have published. Save and upload afterwards. Nothing changes in a vault that is
    /// already quantum-resistant.
    pub fn pq_upgrade_now(&self, directory: Vec<PublicKeys>) -> Result<SharedInfo> {
        let mut inner = self.lock();
        inner.refuse_old_copy()?;
        inner.settle_members();
        let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
        if !shared.members.is_pq() {
            let kem = directory_kem(shared, &directory);
            inner.change_members_pq(Vec::new(), true, PqPlan { upgrade: true, kem })?;
            if let Some(shared) = inner.shared.as_mut() {
                shared.note_own_key();
            }
        }
        let info = inner.shared.as_ref().map(|s| s.info(&inner.vault_id));
        info.ok_or_else(not_shared)
    }

    /// Brings the members added through `group` (a department) in line with the group's members as
    /// the account service lists them, with the keys the manager confirmed: adds the missing ones,
    /// updates their role, removes those who left the group (which rotates the key). Members added
    /// directly or through another group are left alone. Every key it adds must be pinned in `home`
    /// ([`Vault::change_members_pinned`]) or the whole sync is refused, so leave members whose keys
    /// the user hasn't compared out of `members`. `Ok(None)` when nothing changes.
    pub fn sync_group(
        &self,
        group: &str,
        members: Vec<GroupMember>,
        home: &Vault,
    ) -> Result<Option<SharedInfo>> {
        if !valid_id(group) {
            return Err(PassError::InvalidInput(tr!("share.bad_group")));
        }
        let changes = {
            let mut inner = self.lock();
            inner.settle_members();
            let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
            let current = &shared.members.entries;
            let pq = shared.members.is_pq();
            let mut changes = Vec::new();
            for GroupMember { keys, role } in &members {
                match current.iter().find(|e| e.account == keys.account) {
                    // A quantum-resistant vault adds them once they publish X-Wing keys (they
                    // use an older Passyble): a later sync of the group does.
                    None if pq && keys.verified_kem_pub().is_none() => {}
                    None => changes.push(MemberChange::Add {
                        keys: keys.clone(),
                        role: *role,
                        group: Some(group.to_string()),
                    }),
                    Some(e) if e.group.as_deref() == Some(group) && e.role() != *role => changes
                        .push(MemberChange::SetRole {
                            account: e.account.clone(),
                            role: *role,
                        }),
                    Some(_) => {}
                }
            }
            for e in current {
                if e.group.as_deref() == Some(group)
                    && e.account != shared.account
                    && !members.iter().any(|m| m.keys.account == e.account)
                {
                    changes.push(MemberChange::Remove {
                        account: e.account.clone(),
                    });
                }
            }
            changes
        };
        if changes.is_empty() {
            return Ok(None);
        }
        self.change_members_pinned(changes, home).map(Some)
    }

    /// Copies item `id` into `target` (another vault) as a new item with a new id, keeping its
    /// contents, password history, passkeys and creation date. Needs a role here that may see
    /// secrets and one in `target` that may edit. Save both vaults afterwards.
    pub fn copy_item_to(&self, id: &str, target: &Vault) -> Result<Item> {
        self.transfer_item(id, target, false)
    }

    /// [`Vault::copy_item_to`], then deletes the original for good (a tombstone that syncs), so
    /// the item lives on only in `target`. Needs a role here that may edit.
    pub fn move_item_to(&self, id: &str, target: &Vault) -> Result<Item> {
        self.transfer_item(id, target, true)
    }
}

/// Shared vaults: the Rust-only part (the trust record as a value, the transfer itself).
impl Vault {
    fn apply_member_changes(&self, mut changes: Vec<MemberChange>) -> Result<SharedInfo> {
        let mut inner = self.lock();
        // What was still due comes first, in a list of its own; the user may just have asked for the
        // same again.
        let done = inner.make_due_change(PqPlan::default());
        changes.retain(|c| !already_done(c, &done));
        inner.change_members(changes, false)?;
        let info = inner.shared.as_ref().map(|s| s.info(&inner.vault_id));
        info.ok_or_else(not_shared)
    }

    /// Any change without the pin check, for tests that are about the members list itself.
    #[cfg(test)]
    pub(crate) fn change_members_unchecked(&self, changes: Vec<MemberChange>) -> Result<SharedInfo> {
        self.apply_member_changes(changes)
    }

    #[cfg(test)]
    pub(crate) fn add_member_unchecked(
        &self,
        keys: PublicKeys,
        role: MemberRole,
        group: Option<String>,
    ) -> Result<SharedInfo> {
        self.apply_member_changes(vec![MemberChange::Add { keys, role, group }])
    }

    /// This vault's file for an app that uploads it itself (the browser extension; a sync by the core does
    /// this on its own), without what only this device needs, and a mark for [`Vault::mark_uploaded`].
    /// `server.members_manager_only` (`Network`) if it has a members list the server is known to refuse
    /// ([`Vault::set_members_allowed`]): download and merge instead.
    #[cfg(feature = "sync-core")]
    pub fn upload_copy(&self) -> Result<(Vec<u8>, String)> {
        self.snapshot()
    }

    /// The server refused an upload since this account may not change the members list. `true` if a sync
    /// should look at the server's list once more: this vault may go back to it.
    #[cfg(feature = "webdav")]
    pub(crate) fn note_members_refused(&self) -> bool {
        let mut inner = self.lock();
        let Some(shared) = inner.shared.as_mut() else {
            return false;
        };
        if !std::mem::replace(&mut shared.members_refused, true) {
            shared.look_again = shared.list_refused();
        }
        shared.look_again
    }

    /// Whether to merge the server's copy even if it hasn't changed.
    #[cfg(feature = "webdav")]
    pub(crate) fn looks_again(&self) -> bool {
        self.lock().shared.as_ref().is_some_and(|s| s.look_again)
    }

    /// Whether this vault still has a list the server refuses.
    #[cfg(feature = "webdav")]
    pub(crate) fn has_refused_list(&self) -> bool {
        self.lock().shared.as_ref().is_some_and(SharedState::list_refused)
    }

    /// The account and public keys (base64) of the manager who signed the current list, if they
    /// are still in it.
    pub(crate) fn signer_keys(&self) -> Option<(String, String, String)> {
        let inner = self.lock();
        let shared = inner.shared.as_ref()?;
        let e = shared.members.entry(&shared.members.cert.signed_by)?;
        Some((e.account.clone(), e.enc_pub.clone(), e.sig_pub.clone()))
    }

    /// Whether `enc_pub`, `sig_pub` are the public keys of a keyset kept in this (home) vault.
    pub(crate) fn is_own_keys(&self, enc_pub: &[u8; 32], sig_pub: &[u8; 32]) -> bool {
        self.setting_keys(KEYSET_SETTING)
            .into_iter()
            .filter_map(|k| self.setting(&k).map(zeroize::Zeroizing::new))
            .filter_map(|stored| UserKeyset::from_stored(&stored).ok())
            .any(|k| k.enc_pub() == enc_pub && k.sig_pub() == sig_pub)
    }

    /// Opens a shared vault's file with the member's keyset.
    ///
    /// `trust` is what this user's devices remember about the vault ([`Vault::share_trust`],
    /// kept in the home vault with [`Vault::remember_share_trust`]); `None` the first time. The
    /// genesis must be the remembered one, and the members list must verify against the lists
    /// accepted before and not be older than the newest of them (a rollback is `Conflict`, try a
    /// fresh download). The first time, the list is checked back to the vault's creation as far
    /// as the file reaches ([`SharedInfo::anchored`]).
    ///
    /// Errors: `InvalidInput` for a personal vault's file; `Crypto` when the list doesn't verify,
    /// the account isn't a member (or no longer is), or the list has other keys for it;
    /// `Conflict` for a rollback or another vault under the same id, and for a vault somebody who is
    /// no longer in it made this account a manager of, without the user having confirmed it
    /// (`share.handover_not_confirmed`: [`Vault::handover_preview`] and [`Vault::open_handover`] with
    /// the handover from the account service; [`Vault::takeover_preview`] and
    /// [`Vault::open_takeover`] if it has none).
    ///
    /// Rust only: it makes a new key at once if somebody who left has the current one. The apps use
    /// [`Vault::open_shared_with_home`].
    pub fn open_shared(
        file: &[u8],
        keyset: &UserKeyset,
        trust: Option<&ShareTrust>,
        device_id: &str,
    ) -> Result<Arc<Vault>> {
        let parsed = parse_file(file)?;
        let vault = Self::open_shared_parsed(parsed, keyset, trust, device_id, false)?;
        {
            let mut inner = vault.lock();
            inner.note_remembered(trust.cloned());
            inner.restore_pending(PendingChanges::default());
            inner.settle_members();
        }
        Ok(vault)
    }

    /// `confirmed`: the user said yes to this very list, so it may take the vault over
    /// ([`takes_over`]). The caller sees to a change that is due ([`Inner::change_due`]).
    pub(super) fn open_shared_parsed(
        parsed: VaultFile,
        keyset: &UserKeyset,
        trust: Option<&ShareTrust>,
        device_id: &str,
        confirmed: bool,
    ) -> Result<Arc<Vault>> {
        let (Some(genesis), Some(members)) = (parsed.genesis.clone(), parsed.members.clone())
        else {
            return Err(not_shared());
        };
        let vault_id = parsed.vault_id.clone();
        let (genesis_digest, verified) =
            match verify_file_list(&vault_id, &genesis, &members, trust) {
                Ok(checked) => checked,
                // This device's own file may be further from what is remembered than the chain goes. It
                // had checked every list on the way, which is what its signature says.
                Err(e) => {
                    let known = trust.filter(|_| LocalList::of(&parsed, keyset, device_id).is_some());
                    let Some(mut known) = known.cloned() else {
                        return Err(e);
                    };
                    let own = cert_ref(&vault_id, &known.genesis, &members.cert)?;
                    if known.path.last().is_none_or(|last| own.order() <= last.order()) {
                        return Err(e);
                    }
                    known.path.push(own);
                    verify_file_list(&vault_id, &genesis, &members, Some(&known))?
                }
            };
        if !confirmed && takes_over(&vault_id, &genesis_digest, &members, keyset.account()) {
            return Err(not_confirmed());
        }
        let vk = open_own_key(&vault_id, &members, keyset)?;
        let mut shared = SharedState::new(
            &vault_id,
            keyset,
            genesis,
            genesis_digest,
            members,
            verified.path,
            verified.anchored,
        );
        shared.keep_local(&parsed, device_id, trust);
        Self::from_file(parsed, vk, device_id.to_string(), false, Some(shared))
    }

    /// What to remember about this shared vault between opens ([`Vault::remember_share_trust`]
    /// in the home vault); `None` for a personal vault. It moves on when a merge adopts a newer
    /// list, so store it again after syncing.
    pub fn share_trust(&self) -> Option<ShareTrust> {
        let inner = self.lock();
        inner.shared.as_ref().and_then(|s| s.trust(&inner.vault_id))
    }

    fn transfer_item(&self, id: &str, target: &Vault, remove: bool) -> Result<Item> {
        let (item, source) = {
            let inner = self.lock();
            if remove {
                inner.check_writable()?;
            } else if !inner.can_reveal() {
                return Err(PassError::InvalidInput(tr!("share.fill_only")));
            }
            // A quarantined copy goes nowhere: in another vault it would be an ordinary item.
            let item = inner
                .live(id)
                .filter(|_| !inner.quarantined(id))
                .cloned()
                .ok_or_else(|| PassError::NotFound(tr!("vault.no_item")))?;
            (item, inner.vault_id.clone())
        };
        if target.vault_id() == source {
            return Err(PassError::InvalidInput(tr!("share.same_vault")));
        }
        target.lock().check_writable()?;
        let copy = Item {
            id: String::new(),
            trashed_at: None,
            ..item
        };
        let added = target.upsert_with(copy, true)?;
        // The files go along: `target` uploads them to its own storage at its next sync.
        crate::attachments::adopt(self, target, &added);
        if remove {
            self.delete_permanently(id.to_string())?;
        }
        Ok(added)
    }
}

/// For an app that uploads a shared vault's file by itself: Android taking a vault over (UniFFI).
#[cfg(feature = "sync-core")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// [`Vault::upload_copy`] as a record. Never upload [`Vault::serialize`]: that is the file for this
    /// device.
    pub fn upload_copy_marked(&self) -> Result<UploadCopy> {
        let (file, mark) = self.upload_copy()?;
        Ok(UploadCopy { file, mark })
    }

    /// The server took the [`Vault::upload_copy`] with this mark: its members list is one the user's
    /// other devices can get. Then store the vault again if it is dirty, and
    /// [`Vault::remember_trust_of`]. An older mark than the last one does nothing.
    pub fn mark_uploaded(&self, mark: &str) {
        let mut inner = self.lock();
        if inner.note_members_uploaded(mark) {
            inner.mark_dirty();
        }
    }
}

/// The user's keyset and trust records in the home vault (a personal vault).
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// Keeps `keyset` (private keys included) in this vault's settings: sealed with the vault
    /// key and synced with it. Only in a personal vault. Save afterwards.
    pub fn store_user_keyset(&self, keyset: &UserKeyset) -> Result<()> {
        if self.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        let stored = keyset.to_stored();
        self.put_setting(
            &setting_key(KEYSET_SETTING, keyset.account()),
            Some(stored.to_string()),
        )?;
        Ok(())
    }

    /// The keyset of `account` kept in this vault, if any.
    pub fn user_keyset(&self, account: &str) -> Result<Option<Arc<UserKeyset>>> {
        let Some(stored) = self
            .setting(&setting_key(KEYSET_SETTING, account))
            .map(zeroize::Zeroizing::new)
        else {
            return Ok(None);
        };
        let keyset = UserKeyset::from_stored(&stored)?;
        if keyset.account() != account {
            return Err(PassError::Corrupt(tr!("share.bad_keys")));
        }
        Ok(Some(Arc::new(keyset)))
    }

    /// The keyset of `account`, made and stored here first if there is none (joining an
    /// organisation). Upload its [`UserKeyset::public_keys`] to the account service, and save.
    ///
    /// A keyset from Passyble 0.1 gets its X-Wing seed here: the one the keysets of this person's
    /// other account ids already have, else a new random one. Call it after syncing the home
    /// vault, so a seed another device made comes in first (two made at once both stay, see
    /// [`crate::share::keys::merge_stored`]); then [`UserKeyset::needs_publish`] says whether to
    /// upload the keys again.
    pub fn ensure_user_keyset(&self, account: &str) -> Result<Arc<UserKeyset>> {
        let kept = self.user_keyset(account)?;
        if let Some(keyset) = kept.as_ref().filter(|k| k.has_kem_seed()) {
            return Ok(keyset.clone());
        }
        // One person, one keyset: the keys kept for another backend's account id (Passyble
        // Cloud and a self-hosted server name the person differently) under this id too, with
        // their X-Wing seeds.
        let siblings: Vec<UserKeyset> = self
            .setting_keys(KEYSET_SETTING)
            .into_iter()
            .filter_map(|k| self.setting(&k).map(zeroize::Zeroizing::new))
            .filter_map(|stored| UserKeyset::from_stored(&stored).ok())
            .filter(|k| k.account() != account)
            .collect();
        let mut keyset = match (kept, siblings.first()) {
            (Some(kept), _) => (*kept).clone(),
            (None, Some(other)) => other.with_account(account)?,
            (None, None) => UserKeyset::generate(account)?,
        };
        for sibling in &siblings {
            keyset.adopt_seeds(sibling);
        }
        if !keyset.has_kem_seed() {
            keyset.add_kem_seed();
        }
        self.store_user_keyset(&keyset)?;
        Ok(Arc::new(keyset))
    }

    /// Whether the keys the account service has for `account` (`published`, `None` if it has
    /// none) need uploading again ([`UserKeyset::needs_publish`]): `true` too when this vault
    /// keeps no keyset for `account` yet, or one from 0.1 without an X-Wing seed
    /// ([`Vault::publish_keys_for`] makes or upgrades it). Ask after each sync of this vault.
    pub fn keys_need_publish(&self, account: &str, published: Option<PublicKeys>) -> Result<bool> {
        Ok(match self.user_keyset(account)? {
            Some(keyset) => !keyset.has_kem_seed() || keyset.needs_publish(published),
            None => true,
        })
    }

    /// The public keys to publish on the backend that knows this user as `account` (Passyble
    /// Cloud: the `acc_` id; a self-hosted Passyble Server: the user name there), self-signed for
    /// that id; the keyset is made or reused first ([`Vault::ensure_user_keyset`]). Save after.
    pub fn publish_keys_for(&self, account: &str) -> Result<PublicKeys> {
        Ok(self.ensure_user_keyset(account)?.public_keys())
    }

    /// Remembers in this home vault the members list `shared` now has
    /// ([`Vault::remember_share_trust`]) and the member changes this device made there that no
    /// other copy has confirmed yet (local file only, never uploaded), so a change that loses to a
    /// concurrent one is applied again even after a restart. `true` if that changed what is kept;
    /// `false` for a personal `shared`.
    ///
    /// Only a list the server is known to have is remembered: one that was downloaded, merged from another
    /// copy or uploaded (a sync, or [`Vault::mark_uploaded`]). One that only this device has stays out,
    /// or the user's other devices would refuse the file on the server. So this can be called at any
    /// time. Best both before `shared` is stored and after its upload, and save this vault each time.
    pub fn remember_trust_of(&self, shared: &Vault) -> Result<bool> {
        let (vault_id, trust, pending) = {
            let mut inner = shared.lock();
            let vault_id = inner.vault_id.clone();
            let Some(s) = inner.shared.as_mut().filter(|s| s.old.is_none()) else {
                return Ok(false);
            };
            (vault_id.clone(), s.trust(&vault_id), s.kept_changes())
        };
        let trusted = match trust {
            Some(trust) => self.remember_share_trust(&trust)?,
            None => false,
        };
        let kept = self.put_pending_members(&vault_id, pending);
        Ok(trusted || kept)
    }

    /// The other way round: tells the open vault `shared` what this home vault remembers of it. Another
    /// device of the user may have seen a later list, which came here with the home vault's sync, and
    /// `shared` then takes no older one from a server that keeps it back. Before every sync of `shared`.
    pub fn recall_trust_of(&self, shared: &Vault) {
        let Some(trust) = self.stored_share_trust(&shared.vault_id()) else {
            return;
        };
        let mut inner = shared.lock();
        let ours = inner.shared.as_ref().filter(|s| s.old.is_none());
        if ours.is_some_and(|s| s.genesis_digest == trust.genesis) {
            inner.note_remembered(Some(trust));
        }
    }

    /// Forgets what this vault remembers about the shared vault `vault_id`, so the next open
    /// trusts the file as on a first open. For when the user confirmed, with the person who
    /// signed it, a list this device can't check (`share.members_unverified`). Not for
    /// `share.members_rollback`: an older list is genuine, whoever was removed since is in it, and this
    /// forgets removals nobody has got yet. That is what [`Vault::old_copy_preview`] is for.
    pub fn forget_share_trust(&self, vault_id: &str) -> Result<()> {
        self.put_setting(&setting_key(TRUST_SETTING, vault_id), None)?;
        self.put_pending_members(vault_id, PendingChanges::default());
        Ok(())
    }
}

/// The trust records as values (Rust only; the apps use [`Vault::remember_trust_of`]).
impl Vault {
    /// What this vault remembers about the shared vault `vault_id`.
    pub fn stored_share_trust(&self, vault_id: &str) -> Option<ShareTrust> {
        self.setting(&setting_key(TRUST_SETTING, vault_id))
            .and_then(|json| ShareTrust::from_json(&json).ok())
            .filter(|t| t.vault_id == vault_id)
    }

    /// The unconfirmed member changes this home vault keeps for shared vault `vault_id`.
    pub(super) fn stored_pending_members(&self, vault_id: &str) -> PendingChanges {
        self.lock()
            .pending_members
            .get(vault_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Keeps `pending` for shared vault `vault_id` (none: forgets it); `true` if that changed
    /// anything, which marks this vault to be saved (not to be synced: local file only).
    fn put_pending_members(&self, vault_id: &str, pending: PendingChanges) -> bool {
        let mut inner = self.lock();
        if inner.shared.is_some() || inner.pending_members.get(vault_id) == Some(&pending) {
            return false;
        }
        if pending.lists.is_empty() {
            if inner.pending_members.remove(vault_id).is_none() {
                return false;
            }
        } else {
            inner.pending_members.insert(vault_id.to_string(), pending);
        }
        inner.mark_dirty();
        true
    }

    /// Remembers `trust` unless what is kept is already as new; `true` if it stored it. A record
    /// for another genesis under the same id is `Conflict` (forget it first, after asking the
    /// user). Save afterwards.
    pub fn remember_share_trust(&self, trust: &ShareTrust) -> Result<bool> {
        if self.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        if let Some(kept) = self.stored_share_trust(&trust.vault_id) {
            if kept.genesis != trust.genesis {
                return Err(PassError::Conflict(tr!("share.genesis_changed")));
            }
            if !trust.ahead_of(&kept) {
                return Ok(false);
            }
        }
        self.put_setting(
            &setting_key(TRUST_SETTING, &trust.vault_id),
            Some(trust.to_json()),
        )
    }
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "shared_pq_tests.rs"]
mod pq_tests;

#[cfg(test)]
#[path = "kem_sig_tests.rs"]
mod kem_sig_tests;

#[cfg(test)]
#[path = "leave_tests.rs"]
mod leave_tests;

#[cfg(test)]
#[path = "unsent_tests.rs"]
mod unsent_tests;

#[cfg(test)]
#[path = "net_change_tests.rs"]
mod net_change_tests;

#[cfg(test)]
#[path = "old_copy_tests.rs"]
mod old_copy_tests;

#[cfg(test)]
#[path = "server_role_tests.rs"]
mod server_role_tests;

#[cfg(test)]
#[path = "own_file_tests.rs"]
mod own_file_tests;
