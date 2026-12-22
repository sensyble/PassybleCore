//! The vault side of the sealed handover ([`crate::share::handover`]): the member's choice in their
//! home vault, making a handover of a shared vault only they manage, and the Team owner opening it
//! after the member departed.

use std::sync::Arc;

use super::shared::{not_shared, setting_key, verify_file_list, SharedState};
use super::{parse_file, Inner, PassError, Result, Vault};
use crate::encoding::{b64_decode, b64_encode};
use crate::i18n::tr;
use crate::now_ms;
use crate::share::handover::{
    self, HandoverChoice, HandoverContents, HandoverDecision, VaultHandover, VaultHandoverCreated,
    HANDOVER_V1,
};
use crate::share::keys::{key_bytes, valid_id};
use crate::share::members::{
    cert_digest, sign_members, verify_members, wrap_member_key_classic, wrap_member_key_pq,
    CertFile, MemberFile, MembersFile, MAX_CHAIN,
};
use crate::share::{MemberRole, PublicKeys, PERSONAL_SCOPE};

/// Prefix of the home vault setting that holds a [`HandoverChoice`]; the rest is a hash of the Team's
/// group id.
const CHOICE_SETTING: &str = "share.handover.v1.";

fn internal() -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

/// The shared vault in `inner` and its Team, if this account may hand it over: it belongs to a Team
/// and this account is its one and only manager.
fn only_manager(inner: &Inner) -> Result<(&SharedState, &str)> {
    let shared = inner.shared.as_ref().ok_or_else(not_shared)?;
    if shared.role() != Some(MemberRole::Manage) {
        return Err(PassError::InvalidInput(tr!("share.not_manager")));
    }
    inner.check_writable()?;
    let org = shared
        .genesis
        .org
        .as_deref()
        .ok_or_else(|| PassError::InvalidInput(tr!("share.handover_no_team")))?;
    let other_manager =
        |e: &MemberFile| e.role() == MemberRole::Manage && e.account != shared.account;
    if shared.members.entries.iter().any(other_manager) {
        return Err(PassError::InvalidInput(tr!("share.handover_other_manager")));
    }
    Ok((shared, org))
}

/// The list the handover signed, put together from the file's list `base`: its entries without the
/// departing member and with the owner's, and its certificate at the head of the chain. `Err` (final)
/// unless every field of the handover says the same as the list it follows and the one it holds.
fn next_list(
    h: &VaultHandover,
    contents: &HandoverContents,
    base: &MembersFile,
    org: Option<&str>,
) -> Result<MembersFile> {
    let (cert, entry) = (&contents.cert, &contents.entry);
    let only =
        |c: &CertFile, account: &str| c.managers.len() == 1 && c.managers[0].account == account;
    let consistent = org == Some(h.org.as_str())
        && h.from != h.to
        && h.base_epoch == base.cert.epoch
        && h.key_epoch == base.cert.key_epoch
        && cert.key_epoch == base.cert.key_epoch
        && cert.vk_commitment == base.cert.vk_commitment
        && cert.is_pq() == base.is_pq()
        && cert.prev.as_deref() == Some(h.base_digest.as_str())
        && cert.signed_by == h.from
        && only(&base.cert, &h.from)
        && only(cert, &h.to)
        && entry.account == h.to
        && entry.role() == MemberRole::Manage;
    if !consistent {
        return Err(handover::invalid());
    }
    let mut entries: Vec<MemberFile> = base
        .entries
        .iter()
        .filter(|e| e.account != h.from && e.account != h.to)
        .cloned()
        .collect();
    entries.push(entry.clone());
    entries.sort_by(|a, b| a.account.cmp(&b.account));
    let mut chain = Vec::with_capacity((base.chain.len() + 1).min(MAX_CHAIN));
    chain.push(base.cert.clone());
    chain.extend(base.chain.iter().take(MAX_CHAIN - 1).cloned());
    Ok(MembersFile {
        cert: cert.clone(),
        entries,
        chain,
    })
}

/// Handing over a shared vault whose only manager departs.
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// What this user (this is their home vault) chose for the Team `org`: whether its owner gets the
    /// shared vaults only this user manages. `None` when they never chose, which has the effect of a
    /// refusal. The choice names one owner: with another owner now, or the same one with other keys
    /// ([`HandoverChoice::owner`], [`HandoverChoice::owner_fingerprint`]), treat it as not chosen and
    /// ask again.
    pub fn handover_choice(&self, org: &str) -> Option<HandoverChoice> {
        if self.is_shared() {
            return None;
        }
        self.setting(&setting_key(CHOICE_SETTING, org))
            .and_then(|json| serde_json::from_str(&json).ok())
    }

    /// Keeps this user's choice for the Team `org` in their home vault. It syncs to their other
    /// devices, where the later call wins. Only for what the user chose themselves, or to copy a
    /// refusal they made on the web: never to copy an "allow" from the account service. Save
    /// afterwards. After a refusal, delete the handovers the service has and give each of those vaults
    /// a new key ([`Vault::rotate_shared_key`]).
    pub fn set_handover_choice(&self, org: &str, choice: HandoverChoice) -> Result<()> {
        if self.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        if !valid_id(org) {
            return Err(PassError::InvalidInput(tr!("share.bad_org")));
        }
        if !valid_id(&choice.owner) {
            return Err(PassError::InvalidInput(tr!("share.bad_account")));
        }
        if choice.choice == HandoverDecision::Allow && !valid_id(&choice.owner_fingerprint) {
            return Err(PassError::InvalidInput(tr!("share.fingerprint_mismatch")));
        }
        let json = serde_json::to_string(&choice).map_err(|_| internal())?;
        self.put_setting(&setting_key(CHOICE_SETTING, org), Some(json))?;
        Ok(())
    }

    /// Seals the handover of this shared vault to the Team owner `owner`, for the day this user
    /// leaves the Team or is removed. Send both parts to the account service. Nothing changes in the
    /// vault, and nothing needs saving. Sync the vault first: the handover follows the list this copy
    /// has, and is stale ([`Vault::handover_current`]) after the next change of access or key.
    ///
    /// Refused, with nothing made, unless all of this holds:
    /// * this is a Team's shared vault, and this account is its only manager;
    /// * `home` is this user's own home vault, open for changes;
    /// * `owner` is someone else, with keys this user compared (pinned in `home`);
    /// * `home` holds the choice "allow" for exactly this owner and these keys
    ///   ([`Vault::set_handover_choice`]; else `share.handover_not_allowed`);
    /// * for a quantum-resistant vault, the owner has published an X-Wing key
    ///   (else `share.needs_update`).
    pub fn handover_create(&self, owner: PublicKeys, home: &Vault) -> Result<VaultHandoverCreated> {
        let (org, me, keyset) = {
            let inner = self.lock();
            let (shared, org) = only_manager(&inner)?;
            (
                org.to_string(),
                shared.account.clone(),
                shared.keyset.clone(),
            )
        };
        if home.is_shared() {
            return Err(PassError::InvalidInput(tr!("share.keys_in_shared")));
        }
        home.check_writable()?;
        // The choice has to be this member's own, not one in whatever vault is at hand.
        if !home
            .user_keyset(&me)?
            .is_some_and(|k| k.enc_pub() == keyset.enc_pub() && k.sig_pub() == keyset.sig_pub())
        {
            return Err(PassError::NotFound(tr!("share.no_keyset")));
        }
        owner.verify()?;
        if owner.account == me
            || home.is_own_keys(&key_bytes(&owner.enc_pub)?, &key_bytes(&owner.sig_pub)?)
        {
            return Err(PassError::InvalidInput(tr!("share.handover_to_self")));
        }
        home.require_pinned(&owner, PERSONAL_SCOPE)?;
        if !home.handover_choice(&org).is_some_and(|c| c.allows(&owner)) {
            return Err(PassError::InvalidInput(tr!("share.handover_not_allowed")));
        }

        let inner = self.lock();
        // Again: the list may have changed since the first look.
        let (shared, _) = only_manager(&inner)?;
        let (vault_id, base) = (&inner.vault_id, &shared.members);
        let key_epoch = base.cert.key_epoch;
        // The owner's entry is always made from the keys just checked, with a fresh wrap, whatever
        // the list has for them. It belongs to no group, or a department's sync could demote the only
        // manager later.
        let (kem_pub, wrapped_key) = if base.is_pq() {
            let kem = owner.verified_kem_pub().ok_or_else(|| {
                PassError::InvalidInput(tr!("share.needs_update", account = owner.account.clone()))
            })?;
            let wrap = wrap_member_key_pq(&kem, vault_id, &owner.account, key_epoch, &inner.vk)?;
            (Some(b64_encode(&kem)), wrap)
        } else {
            let enc_pub = key_bytes(&owner.enc_pub)?;
            let wrap =
                wrap_member_key_classic(&enc_pub, vault_id, &owner.account, key_epoch, &inner.vk)?;
            (None, wrap)
        };
        let now = now_ms();
        let (added_by, added_at) = base
            .entry(&owner.account)
            .map_or_else(|| (me.clone(), now), |e| (e.added_by.clone(), e.added_at));
        let entry = MemberFile {
            account: owner.account.clone(),
            role: MemberRole::Manage.as_str().into(),
            enc_pub: owner.enc_pub.clone(),
            sig_pub: owner.sig_pub.clone(),
            kem_pub,
            group: None,
            wrapped_key: Some(wrapped_key),
            added_by,
            added_at,
        };
        let entries: Vec<MemberFile> = base
            .entries
            .iter()
            .filter(|e| e.account != me && e.account != owner.account)
            .cloned()
            .chain(std::iter::once(entry.clone()))
            .collect();
        let signed = sign_members(
            vault_id,
            &shared.genesis_digest,
            &shared.keyset,
            Some(base),
            entries,
            key_epoch,
            &inner.vk,
            base.is_pq(),
        )?;
        // What every other member's device will check.
        verify_members(
            vault_id,
            &shared.genesis,
            &shared.genesis_digest,
            &signed,
            &shared.path,
        )
        .map_err(|_| internal())?;
        handover::seal(
            VaultHandover {
                v: HANDOVER_V1,
                handover_id: uuid::Uuid::new_v4().to_string(),
                vault_id: vault_id.clone(),
                org,
                from: me,
                to: owner.account.clone(),
                to_fingerprint: owner.fingerprint(),
                base_digest: cert_digest(vault_id, &shared.genesis_digest, &base.cert)?,
                base_epoch: base.cert.epoch,
                key_epoch,
                created_at: now,
                blob: String::new(),
            },
            &HandoverContents {
                cert: signed.cert,
                entry,
            },
        )
    }

    /// Whether `h` is this account's handover of this vault and still follows the list the vault has
    /// now. `false`: make a new one ([`Vault::handover_create`]). It doesn't look at the choice or at
    /// the owner's present keys: compare those with [`Vault::handover_choice`] and `h`.
    pub fn handover_current(&self, h: VaultHandover) -> bool {
        let inner = self.lock();
        let Some(shared) = inner.shared.as_ref() else {
            return false;
        };
        let cert = &shared.members.cert;
        h.v == HANDOVER_V1
            && h.vault_id == inner.vault_id
            && h.from == shared.account
            && h.base_epoch == cert.epoch
            && h.key_epoch == cert.key_epoch
            && cert_digest(&inner.vault_id, &shared.genesis_digest, cert)
                .is_ok_and(|d| d == h.base_digest)
    }

    /// The Team owner opens the vault `file` with a released handover: checks it, puts the list it
    /// holds after the file's, and makes a new vault key at once, since the member who left knows the
    /// old one. `home` is the owner's home vault (keyset and trust record), `account` their account.
    ///
    /// Then: save the vault, upload it with `If-Match` on the version `file` was, and only after
    /// that upload call [`Vault::remember_trust_of`] on `home` and save it. If the upload meets a
    /// newer version, drop this vault, download again and call this again: merging instead would lose
    /// what a member saved in between. On a device that comes second it opens the vault the first one
    /// finished.
    ///
    /// Only two errors are about the handover itself and final, so only these go to the account
    /// service as a result: `share.handover_stale` (`Conflict`; the list changed since) and
    /// `share.handover_invalid` (`Crypto`; altered, damaged, someone else's or a wrong secret). Any
    /// other is about the download or this device (an old or damaged copy of the file, a home vault
    /// that hasn't synced its keys yet): sync and try again. `home` never changes here.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn open_handover(
        file: Vec<u8>,
        h: VaultHandover,
        release_secret: &str,
        home: &Vault,
        account: &str,
        device_id: &str,
    ) -> Result<Arc<Vault>> {
        let keyset = home
            .user_keyset(account)?
            .ok_or_else(|| PassError::NotFound(tr!("share.no_keyset")))?;
        let contents = handover::open(&h, release_secret)?;
        if h.to != account {
            return Err(handover::invalid());
        }
        if h.to_fingerprint != keyset.fingerprint() {
            return Err(PassError::Crypto(tr!("share.keys_mismatch")));
        }
        let mut parsed = parse_file(&file)?;
        if parsed.vault_id != h.vault_id {
            return Err(PassError::InvalidInput(tr!("emergency.wrong_vault")));
        }
        let (Some(genesis), Some(base)) = (parsed.genesis.clone(), parsed.members.clone()) else {
            return Err(not_shared());
        };
        let trust = home.stored_share_trust(&h.vault_id);
        let (genesis_digest, _) = verify_file_list(&h.vault_id, &genesis, &base, trust.as_ref())?;
        let digest = |c: &CertFile| cert_digest(&h.vault_id, &genesis_digest, c);
        let current = digest(&base.cert)?;
        let made = digest(&contents.cert).map_err(|_| handover::invalid())?;
        // Another device of the owner was first: an ordinary open, nothing is left to hand over.
        let done = current == made
            || base
                .chain
                .iter()
                .any(|c| digest(c).is_ok_and(|d| d == made));
        if !done {
            if current != h.base_digest {
                let behind = base.cert.epoch < h.base_epoch && base.cert.key_epoch <= h.key_epoch;
                return Err(if behind {
                    PassError::Conflict(tr!("share.members_rollback"))
                } else {
                    handover::stale()
                });
            }
            let next = next_list(&h, &contents, &base, genesis.org.as_deref())?;
            verify_file_list(&h.vault_id, &genesis, &next, trust.as_ref())
                .map_err(|_| handover::invalid())?;
            parsed.members = Some(next);
        }
        let vault =
            Self::open_shared_parsed(parsed, &keyset, trust.as_ref(), device_id).map_err(|e| {
                match e {
                    PassError::Crypto(_) if !done => {
                        // The key is wrapped for an X-Wing key this device may not have synced yet.
                        let wrapped_for = contents.entry.kem_pub.as_deref().map(b64_decode);
                        let mine = keyset.kem_pub().map(|k| k.to_vec());
                        if wrapped_for.is_some_and(|k| k.ok() != mine) {
                            PassError::InvalidInput(tr!("share.pq_keys_missing"))
                        } else {
                            handover::invalid()
                        }
                    }
                    e => e,
                }
            })?;
        {
            // Opening rotates when the signer left. Never hand out a vault still on the old key.
            let inner = vault.lock();
            let rotated = inner.shared.as_ref().is_some_and(|s| {
                s.role() != Some(MemberRole::Manage)
                    || s.members.entry(&s.members.cert.signed_by).is_some()
            });
            if !rotated {
                return Err(internal());
            }
        }
        Ok(vault)
    }
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod tests;
