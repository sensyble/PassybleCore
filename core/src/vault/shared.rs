//! Shared vaults inside [`Vault`]: creating and opening one with the user's keyset, the members
//! list in the file and its merge, member changes (with a key rotation when someone leaves), moving
//! and copying items between vaults, and the home vault's keyset and trust records.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use super::{
    check_key, key_check_aad, open_previous_keys, parse_file, prev_key_aad, seal, Inner, Item,
    KdfParams, Key, PassError, Result, Sealed, Vault, VaultFile,
};
use crate::crypto;
use crate::encoding::{b64_encode, hex};
use crate::i18n::tr;
use crate::now_ms;
use crate::share::keys::{
    fingerprint, key_bytes, usable_enc_pub, valid_id, PublicKeys, UserKeyset,
};
use crate::share::members::{
    self, cert_ref, drop_unsigned, key_known_outside, sign_genesis, sign_members, takes_over, unwrap_member_key,
    verify_genesis, verify_members, wrap_member_key_classic, wrap_member_key_pq, CertRef,
    GenesisFile, MemberFile, MembersFile, Rejected, SignedKem, Verified, MAX_MEMBERS,
};
use crate::share::contacts::PERSONAL_SCOPE;
use crate::share::{
    GroupMember, MemberChange, MemberInfo, MemberRole, MembersNotice, QuantumStatus, ShareTrust,
    SharedInfo, SharedKind,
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
    /// [`SharedState::path`] as of the newest list that exists outside this process: read from a file,
    /// merged from another copy, or handed out to be stored or uploaded. What the home vault may
    /// remember ([`SharedState::trust`]).
    stored: Vec<CertRef>,
    /// The path of the last [`Vault::save_snapshot`] and its generation, until it is stored.
    written: Option<(u64, Vec<CertRef>)>,
    /// The path of the last file made for an upload and its fingerprint, until it is there.
    sent: Option<(String, Vec<CertRef>)>,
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
}

impl SharedState {
    pub(super) fn new(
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
            genesis,
            genesis_digest,
            members,
            stored: path.clone(),
            path,
            written: None,
            sent: None,
            anchored,
            pending: Vec::new(),
            lost: Vec::new(),
            notice: MembersNotice::default(),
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

    /// What the home vault may remember: never a list that is only in memory. If that were lost, the
    /// file everybody still has would count as a rollback, on all of this user's devices.
    fn trust(&self, vault_id: &str) -> ShareTrust {
        ShareTrust {
            vault_id: vault_id.to_string(),
            genesis: self.genesis_digest.clone(),
            path: self.stored.clone(),
        }
    }

    /// The list at the end of `path` is stored somewhere.
    fn note_stored(&mut self, path: Vec<CertRef>) {
        if path.last().map(CertRef::order) > self.stored.last().map(CertRef::order) {
            self.stored = path;
        }
    }

    /// The unconfirmed changes as the home vault keeps them: [`SharedState::lost`] first, under no
    /// list, then [`SharedState::pending`].
    fn unconfirmed(&self) -> Vec<(String, Vec<MemberChange>)> {
        let lost = (!self.lost.is_empty()).then(|| (String::new(), self.lost.clone()));
        lost.into_iter().chain(self.pending.iter().cloned()).collect()
    }

    fn info(&self, vault_id: &str) -> SharedInfo {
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
            signer_fingerprint: self.members.entry(&cert.signed_by).and_then(|e| {
                Some(fingerprint(
                    &key_bytes(&e.enc_pub).ok()?,
                    &key_bytes(&e.sig_pub).ok()?,
                ))
            }),
        }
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
            let waiting = if list.is_pq() {
                e.waiting() || (e.kem_sig.is_none() && e.account != me)
            } else {
                !key_bytes(&e.enc_pub).is_ok_and(|k| usable_enc_pub(&k))
            };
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
                waiting,
                unsigned_key: waiting && list.is_pq() && !e.waiting(),
            }
        })
        .collect()
}

/// Splits changes that lost to a concurrent list into those to apply again on top of `members`
/// and those that no longer make sense; changes the winner already made are neither.
fn classify_lost(
    members: &MembersFile,
    me: &str,
    lost: Vec<MemberChange>,
) -> (Vec<MemberChange>, Vec<MemberChange>) {
    let manager = members
        .entry(me)
        .is_some_and(|e| e.role() == MemberRole::Manage);
    let mut redo = Vec::new();
    let mut dropped = Vec::new();
    let same_keys =
        |e: &MemberFile, k: &PublicKeys| e.enc_pub == k.enc_pub && e.sig_pub == k.sig_pub;
    // A quantum-resistant winner takes new keys only with an X-Wing key.
    let usable = |k: &PublicKeys| !members.is_pq() || k.verified_kem_pub().is_some();
    for change in lost {
        // `None`: already so in the winning list; `Some(true)`: apply again; `Some(false)`: no
        // longer possible.
        let verdict = match &change {
            MemberChange::Add { keys, .. } => match members.entry(&keys.account) {
                None => Some(usable(keys)),
                Some(e) if same_keys(e, keys) => None,
                Some(_) => Some(false),
            },
            MemberChange::SetRole { account, role } => match members.entry(account) {
                None => Some(false),
                Some(e) if e.role() == *role => None,
                Some(_) => Some(true),
            },
            MemberChange::SetGroup { account, group } => match members.entry(account) {
                None => Some(false),
                Some(e) if e.group == *group => None,
                Some(_) => Some(true),
            },
            MemberChange::ReplaceKeys { keys } => match members.entry(&keys.account) {
                None => Some(false),
                Some(e) if same_keys(e, keys) => None,
                Some(_) => Some(usable(keys)),
            },
            MemberChange::Remove { account } => members.entry(account).map(|_| true),
        };
        match verdict {
            None => {}
            Some(true) if manager => redo.push(change),
            Some(_) => dropped.push(change),
        }
    }
    (redo, dropped)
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
fn rejection(r: Rejected, theirs: &MembersFile, trusted: &[CertRef]) -> PassError {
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
struct PqPlan {
    /// Make a quantum-resistant (v2) list from a v1 one: rotates the key.
    upgrade: bool,
    /// X-Wing public keys by account, from [`directory_kem`], for members whose entry has none, or
    /// one they didn't sign.
    kem: BTreeMap<String, SignedKem>,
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
fn directory_kem(shared: &SharedState, directory: &[PublicKeys]) -> BTreeMap<String, SignedKem> {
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
fn pq_plan(shared: &SharedState, directory: &[PublicKeys]) -> Option<PqPlan> {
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
            Some(s) if s.role().is_some_and(MemberRole::can_edit) => Ok(()),
            Some(_) => Err(PassError::InvalidInput(tr!("share.read_only"))),
        }
    }

    fn can_reveal(&self) -> bool {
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
            shared.note_stored(shared.path.clone());
            return self.adopt_previous_keys(remote);
        }
        let Ok(verified) = verify_members(
            &vault_id,
            &shared.genesis,
            &shared.genesis_digest,
            theirs,
            &shared.path,
        ) else {
            return Ok(());
        };
        let ours = shared.path.last().cloned().ok_or_else(invalid)?;
        let keyset = shared.keyset.clone();
        if verified.current.order() > ours.order() {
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
            shared.members = theirs.clone();
            shared.path = verified.path;
            shared.note_stored(shared.path.clone());
            self.header_updated_at = self.header_updated_at.max(remote.header_updated_at);
            self.note_ts(remote.header_updated_at);
            self.changed();
        } else {
            let shared = self.shared.as_mut().expect("checked above");
            shared.settle_pending(&vault_id, theirs, false);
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

    /// Takes back the unconfirmed member changes the home vault kept for this vault across a
    /// restart, checked against the list this copy opened with: changes the list was built on
    /// (in its chain) are confirmed; the change that made the current list stays unconfirmed
    /// (only another copy can confirm it); any other change lost to a list merged in before the
    /// restart, or its own list was never stored, and is due again when it still makes sense
    /// ([`Inner::change_due`]).
    fn restore_pending(&mut self, pending: Vec<(String, Vec<MemberChange>)>) {
        let vault_id = self.vault_id.clone();
        let Some(shared) = self.shared.as_mut() else {
            return;
        };
        if pending.is_empty() || !shared.pending.is_empty() {
            return;
        }
        let digest =
            |c: &members::CertFile| members::cert_digest(&vault_id, &shared.genesis_digest, c).ok();
        let current = digest(&shared.members.cert);
        let chain: BTreeSet<String> = shared.members.chain.iter().filter_map(digest).collect();
        // Those under no list were lost already ([`SharedState::unconfirmed`]).
        let (mut lost, mut pending): (Vec<_>, Vec<_>) =
            pending.into_iter().partition(|(d, _)| d.is_empty());
        if let Some(i) = pending.iter().rposition(|(d, _)| chain.contains(d)) {
            pending.drain(..=i);
        }
        // Not always the last: the lists after it may never have been stored.
        let made_current = pending.iter().position(|(d, _)| Some(d) == current.as_ref());
        let keep = made_current.map(|i| pending.remove(i));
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
    /// So nothing is ever encrypted with a key somebody outside knows, and a vault that is opened and
    /// closed again leaves nothing behind that no other copy has.
    pub(super) fn change_due(&self) -> bool {
        let due = |s: &SharedState| !s.lost.is_empty() || s.needs_new_key(&self.vault_id);
        self.shared.as_ref().is_some_and(due)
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
        if !self.change_due() {
            return Vec::new();
        }
        let Some(shared) = self.shared.as_mut() else {
            return Vec::new();
        };
        let lost = std::mem::take(&mut shared.lost);
        let (redo, dropped) = classify_lost(&shared.members, &shared.account, lost);
        let new_key = shared.needs_new_key(&self.vault_id);
        let had_access: BTreeSet<String> = shared
            .members
            .entries
            .iter()
            .filter(|e| !e.waiting())
            .map(|e| e.account.clone())
            .collect();
        let mut notice = MembersNotice {
            dropped,
            ..Default::default()
        };
        if !redo.is_empty() {
            match self.change_members_pq(redo.clone(), new_key, plan.clone()) {
                Ok(()) => {
                    notice.reapplied = redo;
                    notice.rotated_after_leave = new_key;
                }
                Err(_) => notice.dropped.extend(redo),
            }
        }
        if new_key && !notice.rotated_after_leave {
            let done = self.change_members_pq(Vec::new(), true, plan).is_ok();
            notice.rotated_after_leave = done;
            notice.key_change_failed = !done;
        }
        let reapplied = notice.reapplied.clone();
        if let Some(shared) = self.shared.as_mut() {
            notice.lost_access = shared
                .members
                .entries
                .iter()
                .filter(|e| e.waiting() && had_access.contains(&e.account))
                .map(|e| e.account.clone())
                .collect();
            shared.notice.absorb(notice);
        }
        reapplied
    }

    /// [`Inner::make_due_change`] after a merge, once its items are in, and before anything is encrypted.
    pub(super) fn settle_members(&mut self) {
        self.make_due_change(PqPlan::default());
    }

    /// This vault's file as of now is in the app's hands to be stored ([`Vault::serialize`]).
    pub(super) fn note_members_stored(&mut self) {
        if let Some(s) = self.shared.as_mut() {
            s.note_stored(s.path.clone());
        }
    }

    /// A snapshot was made of this vault as of now, for [`Inner::note_members_written`].
    pub(super) fn note_members_snapshot(&mut self) {
        let generation = self.dirty_generation;
        if let Some(s) = self.shared.as_mut() {
            s.written = Some((generation, s.path.clone()));
        }
    }

    /// The snapshot with this generation is stored ([`Vault::mark_saved`]).
    pub(super) fn note_members_written(&mut self, generation: u64) {
        if let Some(s) = self.shared.as_mut() {
            if let Some((_, path)) = s.written.take_if(|(g, _)| *g == generation) {
                s.note_stored(path);
            }
        }
    }

    /// A file with this fingerprint was made for an upload, for [`Inner::note_members_uploaded`].
    #[cfg(feature = "sync-core")]
    pub(super) fn note_members_sent(&mut self, fingerprint: &str) {
        if let Some(s) = self.shared.as_mut() {
            s.sent = Some((fingerprint.to_string(), s.path.clone()));
        }
    }

    /// The server has the file with this fingerprint.
    #[cfg(feature = "sync-core")]
    pub(super) fn note_members_uploaded(&mut self, fingerprint: &str) {
        if let Some(s) = self.shared.as_mut() {
            if let Some((_, path)) = s.sent.take_if(|(f, _)| f == fingerprint) {
                s.note_stored(path);
            }
        }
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
            (crypto::random_key(), old_key_epoch + 1)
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
            shared: Some(SharedState::new(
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
        let mut inner = self.lock();
        let shared = inner.shared.as_mut()?;
        let mut notice = std::mem::take(&mut shared.notice);
        // Only those who are still without it.
        let waits = |account: &String| {
            let entry = shared.members.entry(account);
            entry.is_some_and(MemberFile::waiting)
        };
        notice.lost_access.retain(waits);
        (!notice.is_empty()).then_some(notice)
    }

    /// A new vault key for the same members (a manager only), e.g. after a device was lost.
    pub fn rotate_shared_key(&self) -> Result<SharedInfo> {
        let mut inner = self.lock();
        inner.settle_members();
        inner.change_members(Vec::new(), true)?;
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
        let manager = shared.role() == Some(MemberRole::Manage);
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
    /// who doesn't manage the vault, a personal vault, or members still on older apps.
    pub fn pq_maintain(&self, directory: Vec<PublicKeys>) -> Result<bool> {
        let mut inner = self.lock();
        let Some(shared) = inner.shared.as_ref() else {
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
        inner.settle_members();
        let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
        if !shared.members.is_pq() {
            let kem = directory_kem(shared, &directory);
            inner.change_members_pq(Vec::new(), true, PqPlan { upgrade: true, kem })?;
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
        changes.retain(|c| !done.contains(c));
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
        vault.lock().settle_members();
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
        let (genesis_digest, verified) = verify_file_list(&vault_id, &genesis, &members, trust)?;
        if !confirmed && takes_over(&vault_id, &genesis_digest, &members, keyset.account()) {
            return Err(not_confirmed());
        }
        let vk = open_own_key(&vault_id, &members, keyset)?;
        let shared = SharedState::new(
            keyset,
            genesis,
            genesis_digest,
            members,
            verified.path,
            verified.anchored,
        );
        Self::from_file(parsed, vk, device_id.to_string(), false, Some(shared))
    }

    /// What to remember about this shared vault between opens ([`Vault::remember_share_trust`]
    /// in the home vault); `None` for a personal vault. It moves on when a merge adopts a newer
    /// list, so store it again after syncing.
    pub fn share_trust(&self) -> Option<ShareTrust> {
        let inner = self.lock();
        inner.shared.as_ref().map(|s| s.trust(&inner.vault_id))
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
    /// A list that is only in memory isn't remembered: the newest one that is counts, of those `shared`
    /// was opened with, merged, handed out by [`Vault::serialize`], or stored or uploaded
    /// ([`Vault::mark_saved`], a sync). So the order is: store `shared`, upload it, call this, save this
    /// vault. Too early, it only remembers less, and the next open or sync makes up for it.
    pub fn remember_trust_of(&self, shared: &Vault) -> Result<bool> {
        let Some(trust) = shared.share_trust() else {
            return Ok(false);
        };
        let trusted = self.remember_share_trust(&trust)?;
        let pending = shared.lock().shared.as_ref().map(SharedState::unconfirmed);
        let kept = self.put_pending_members(&trust.vault_id, pending.unwrap_or_default());
        Ok(trusted || kept)
    }

    /// Forgets what this vault remembers about the shared vault `vault_id`, so the next open
    /// trusts the file as on a first open. For when the user confirmed, with the person who
    /// signed it, a list this device can't check.
    pub fn forget_share_trust(&self, vault_id: &str) -> Result<()> {
        self.put_setting(&setting_key(TRUST_SETTING, vault_id), None)?;
        self.put_pending_members(vault_id, Vec::new());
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
    fn stored_pending_members(&self, vault_id: &str) -> Vec<(String, Vec<MemberChange>)> {
        self.lock()
            .pending_members
            .get(vault_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Keeps `pending` for shared vault `vault_id` (none: forgets it); `true` if that changed
    /// anything, which marks this vault to be saved (not to be synced: local file only).
    fn put_pending_members(
        &self,
        vault_id: &str,
        pending: Vec<(String, Vec<MemberChange>)>,
    ) -> bool {
        let mut inner = self.lock();
        if inner.shared.is_some() || inner.pending_members.get(vault_id) == Some(&pending) {
            return false;
        }
        if pending.is_empty() {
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
