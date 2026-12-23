//! The vault side of the sealed handover ([`crate::share::handover`]): the member's choice in their
//! home vault, making a handover of a shared vault only they manage, and the Team owner opening it
//! after the member departed. Also the same question for a list like it without a handover
//! ([`Vault::takeover_preview`]).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::shared::{
    invalid, member_infos, not_confirmed, not_shared, open_own_key, setting_key, verify_file_list,
    SharedState,
};
use super::{decrypt_settings, parse_file, Inner, Key, PassError, Result, Vault, VaultFile};
use crate::crypto;
use crate::encoding::{b64_decode, hex};
use crate::i18n::tr;
use crate::now_ms;
use crate::share::handover::{
    self, HandoverChoice, HandoverContents, HandoverDecision, HandoverPreview, TakeoverPreview,
    VaultHandover, VaultHandoverCreated, HANDOVER_V1,
};
use crate::share::keys::{fingerprint, key_bytes, valid_id};
use crate::share::members::{
    cert_digest, chain_after, drop_unsigned, list_before, sign_members, takes_over, verify_members,
    wrap_member_key_classic, wrap_member_key_pq, CertFile, ManagerFile, MemberFile, MembersFile,
    SignedKem,
};
use crate::share::{
    MemberInfo, MemberPin, MemberRole, PublicKeys, ShareTrust, UserKeyset, PERSONAL_SCOPE,
};

/// Prefix of the home vault setting that holds the member's last "allow" ([`StoredAllow`]); the rest
/// is a hash of the Team's group id. The later one wins a merge.
const ALLOW_SETTING: &str = "share.handover.v1.";
/// Prefix of the home vault settings that hold the member's refusals ([`StoredRefusal`]): the same
/// hash, a dot and a random id. Each refusal is a setting of its own and none is ever changed or
/// removed, so a merge keeps every one of them, in older versions of the app too. With the id a key
/// has exactly the 64 characters a setting may have.
const REFUSAL_SETTING: &str = "handover.no.v1.";

/// An "allow" as it is stored. It counts only while it names every refusal the home vault has: a
/// refusal it doesn't name was made without knowing of it (or after it), whatever the clocks of the
/// two devices say. A field this version doesn't know makes it no choice at all, so nothing is ever
/// prepared on a half-understood record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAllow {
    owner: String,
    owner_fingerprint: String,
    at: i64,
    /// Ids of the refusals this replaces.
    replaces: Vec<String>,
}

/// A refusal as it is stored. That it is there is what counts; what it says is only shown.
#[derive(Serialize, Deserialize)]
struct StoredRefusal {
    owner: String,
    owner_fingerprint: String,
    at: i64,
}

/// How many refusals a home vault takes from copies on a key it replaced ([`Inner::take_refusals`]).
const MAX_OLD_KEY_REFUSALS: usize = 256;
/// Longest text of a refusal taken from such a copy.
const MAX_REFUSAL_LEN: usize = 1024;

/// The hash that stands for the Team `org` in the settings above.
fn team_of(org: &str) -> String {
    setting_key("", org)
}

/// The Team's hash in the setting key of a refusal; `None` for any other key.
fn refused_team(key: &str) -> Option<&str> {
    let (team, id) = key.strip_prefix(REFUSAL_SETTING)?.split_once('.')?;
    let hex =
        |s: &str, len| s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (hex(team, 32) && hex(id, 16)).then_some(team)
}

/// Every refusal for the Team with the hash `team` in this home vault: its id and its text. A removed
/// one counts too: nothing removes one, so in doubt it stands.
fn refusals<'a>(inner: &'a Inner, team: &str) -> Vec<(&'a str, Option<&'a str>)> {
    let prefix = format!("{REFUSAL_SETTING}{team}.");
    inner
        .settings
        .iter()
        .flat_map(|s| &s.data.entries)
        .filter_map(|(k, e)| Some((k.strip_prefix(&prefix)?, e.value.as_deref())))
        .collect()
}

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
    // As when it was signed ([`Vault::seal_handover`]).
    if entry.kem_sig.is_some() {
        drop_unsigned(&mut entries);
    }
    entries.push(entry.clone());
    entries.sort_by(|a, b| a.account.cmp(&b.account));
    Ok(MembersFile {
        cert: cert.clone(),
        entries,
        chain: chain_after(base),
    })
}

/// [`Vault::handover_choice`] for the Team with the hash `team`.
fn choice_of(inner: &Inner, team: &str) -> Option<HandoverChoice> {
    let allow: Option<StoredAllow> = inner
        .setting(&format!("{ALLOW_SETTING}{team}"))
        .and_then(|json| serde_json::from_str(json).ok());
    let answered = |id: &str| {
        allow
            .as_ref()
            .is_some_and(|a| a.replaces.iter().any(|r| r == id))
    };
    let refused = refusals(inner, team)
        .into_iter()
        .filter(|(id, _)| !answered(id))
        .map(|(_, json)| {
            let known = json.and_then(|j| serde_json::from_str(j).ok());
            known.unwrap_or(StoredRefusal {
                owner: String::new(),
                owner_fingerprint: String::new(),
                at: 0,
            })
        })
        .max_by_key(|r| r.at);
    if let Some(r) = refused {
        return Some(HandoverChoice {
            choice: HandoverDecision::Refuse,
            owner: r.owner,
            owner_fingerprint: r.owner_fingerprint,
            at: r.at,
        });
    }
    allow.map(|a| HandoverChoice {
        choice: HandoverDecision::Allow,
        owner: a.owner,
        owner_fingerprint: a.owner_fingerprint,
        at: a.at,
    })
}

impl Inner {
    /// Takes the refusals of `remote`, a copy of this home vault on `remote_key`, a key it replaced:
    /// one made offline while another device changed the master password. Nothing else of that copy's
    /// settings counts. Whoever kept the old key can make refusals up, which only denies, and the user
    /// can allow again. Beyond [`MAX_OLD_KEY_REFUSALS`] only what changes an "allow" is taken, so
    /// made-up ones neither fill the vault nor keep a real one out.
    pub(super) fn take_refusals(&mut self, remote: &VaultFile, remote_key: &Key) {
        let Some(theirs) = remote
            .settings
            .as_ref()
            .and_then(|f| decrypt_settings(&remote.vault_id, remote_key, f))
        else {
            return;
        };
        for (key, entry) in &theirs.data.entries {
            let Some(team) = refused_team(key) else {
                continue;
            };
            let ours = self.settings.as_ref().map(|s| &s.data.entries);
            if ours.is_some_and(|e| e.contains_key(key)) {
                continue;
            }
            let kept = ours.map_or(0, |e| {
                e.keys().filter(|k| refused_team(k).is_some()).count()
            });
            let allowed =
                || choice_of(self, team).is_some_and(|c| c.choice == HandoverDecision::Allow);
            if kept >= MAX_OLD_KEY_REFUSALS && !allowed() {
                continue;
            }
            // Under a version of this device's own: the copy's dates prove nothing.
            let text = entry
                .value
                .as_deref()
                .filter(|v| v.len() <= MAX_REFUSAL_LEN)
                .unwrap_or("{}");
            self.set_setting(key, Some(text.to_string()));
        }
    }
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
        let inner = self.lock();
        if inner.shared.is_some() {
            return None;
        }
        choice_of(&inner, &team_of(org))
    }

    /// Keeps this user's choice for the Team `org` in their home vault, which syncs it to their other
    /// devices. An "allow" replaces the refusals this device knows at that moment and no others: a
    /// refusal made on another device without knowing of it wins, whatever the clocks say, and the
    /// user has to allow again. Only for what the user chose themselves, or to copy a refusal they
    /// made on the web (once: every call keeps another one). Never copy an "allow" from the account
    /// service. Save afterwards. After a refusal, delete the handovers the service has and give each
    /// of those vaults a new key ([`Vault::rotate_shared_key`]).
    ///
    /// A home vault restored from an old backup, with no other device to merge with, can't know of a
    /// refusal made since. So also ask the account service, and prepare nothing while it has a
    /// refusal.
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
        let mut inner = self.lock();
        inner.check_writable()?;
        let HandoverChoice {
            choice,
            owner,
            owner_fingerprint,
            at,
        } = choice;
        let (key, json) = match choice {
            HandoverDecision::Allow => (
                setting_key(ALLOW_SETTING, org),
                serde_json::to_string(&StoredAllow {
                    owner,
                    owner_fingerprint,
                    at,
                    replaces: refusals(&inner, &team_of(org))
                        .into_iter()
                        .map(|(id, _)| id.to_string())
                        .collect(),
                }),
            ),
            HandoverDecision::Refuse => (
                format!(
                    "{}.{}",
                    setting_key(REFUSAL_SETTING, org),
                    hex(&crypto::random_bytes::<8>())
                ),
                serde_json::to_string(&StoredRefusal {
                    owner,
                    owner_fingerprint,
                    at,
                }),
            ),
        };
        let json = json.map_err(|_| internal())?;
        if json.len() > crate::settings::MAX_VALUE_LEN {
            return Err(PassError::InvalidInput(tr!("settings.too_long")));
        }
        inner.set_setting(&key, Some(json));
        Ok(())
    }

    /// Seals the handover of this shared vault to the Team owner `owner`, for the day this user
    /// leaves the Team or is removed. Send both parts to the account service. Nothing changes in the
    /// vault, and nothing needs saving. Sync the vault first: the handover follows the list this copy
    /// has, and is stale ([`Vault::handover_current`]) after the next change of access or key. While
    /// such a change is due since the vault was opened, it is `share.handover_sync_first`.
    ///
    /// Refused, with nothing made, unless all of this holds:
    /// * this is a Team's shared vault, and this account is its only manager;
    /// * `home` is this user's own home vault, open for changes;
    /// * `owner` is someone else, with keys this user compared (pinned in `home`);
    /// * `home` holds the choice "allow" for exactly this owner and these keys
    ///   ([`Vault::set_handover_choice`]; else `share.handover_not_allowed`);
    /// * for a quantum-resistant vault, the owner has published an X-Wing key
    ///   (else `share.needs_update`).
    pub fn handover_create(
        &self,
        owner: PublicKeys,
        home: &Vault,
    ) -> Result<Arc<VaultHandoverCreated>> {
        let (org, me, keyset) = {
            let inner = self.lock();
            inner.refuse_old_copy()?;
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

        self.seal_handover(&owner).map(Arc::new)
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

    /// What the Team owner is asked before their app uses a released handover: who prepared it, and
    /// everyone who will have the vault. This is the owner's home vault, `file` the shared vault as
    /// downloaded, `account` the owner's, and `copy` this device's own copy of the vault, if the owner
    /// was a member. Nothing is saved, changed or opened. Errors as in [`Vault::open_handover`].
    ///
    /// The question matters: whoever keeps both the file and the handover can offer an old pair of
    /// them, from before somebody was removed, and nothing in the two shows it unless one of the
    /// owner's devices saw a later list. The owner would then give those people the new key.
    pub fn handover_preview(
        &self,
        file: Vec<u8>,
        h: VaultHandover,
        release_secret: String,
        account: &str,
        copy: Option<Arc<Vault>>,
    ) -> Result<HandoverPreview> {
        let secret = Zeroizing::new(release_secret);
        let c = check_handover(&file, &h, &secret, self, account)?;
        let members = c.parsed.members.as_ref().ok_or_else(not_shared)?;
        let shown = shown_members(self, members, &h.vault_id, &c.trust.genesis, account, copy);
        let from_fingerprint = match &c.sender {
            Some(e) => Some(fingerprint(
                &key_bytes(&e.enc_pub)?,
                &key_bytes(&e.sig_pub)?,
            )),
            None => None,
        };
        let from_status = c
            .sender
            .as_ref()
            .map(|e| self.status_of(&e.account, PERSONAL_SCOPE, &e.enc_pub, &e.sig_pub));
        Ok(HandoverPreview {
            from: h.from,
            from_fingerprint,
            from_status,
            members: shown.members,
            not_seen: shown.not_seen,
            pins: shown.pins,
            anchored: c.anchored,
            finished: c.finished,
            confirm: c.confirm,
        })
    }

    /// The Team owner opens the vault `file` with a released handover: checks it, puts the list it
    /// holds after the file's, and makes a new vault key at once, since the member who left knows the
    /// old one. `home` is the owner's home vault (keyset and trust record), `account` their account.
    /// `confirmed` is [`HandoverPreview::confirm`] of what the owner said yes to
    /// ([`Vault::handover_preview`]); with any other list than that one, nothing happens.
    ///
    /// Then: save the vault, upload it with `If-Match` on the version `file` was, call
    /// [`Vault::remember_trust_of`] on `home` and save it. Before the upload that remembers the list
    /// `file` came with and nothing newer, so the owner's other devices, and this one, can still use the
    /// handover if the upload fails. If the upload meets a
    /// newer version, drop this vault, download again and start over with the preview: merging
    /// instead would lose what a member saved in between. Ask again only if `confirm` changed. On a
    /// device that comes second it opens the vault the first one finished.
    ///
    /// Only two errors are about the handover itself and final, so only these go to the account
    /// service as a result: `share.handover_stale` (`Conflict`; the file's list provably came after
    /// the one the handover follows) and `share.handover_invalid` (`Crypto`; altered, damaged,
    /// someone else's or a wrong secret). A forged file causes neither. Any other error is about the
    /// download or this device, or can't be told from a forged file: sync and try again. Among them:
    /// * `share.handover_other_list` (`Conflict`): the file's list is an earlier one than the handover
    ///   follows (or `confirmed` is for another list). Waiting for the right file can help;
    /// * `share.handover_overtaken` (`Conflict`): the file's list ranks after the one the handover
    ///   follows, but doesn't prove that it came from it: another branch, an invented list, or 64 or
    ///   more changes since (the check keeps the last 64 lists, the current one included). Syncing
    ///   won't bring the right one back, so the app may offer the owner to give up. It is the owner's
    ///   decision, never the app's: a forged file looks the same;
    /// * `share.handover_not_confirmed` (`Conflict`): this handover was used already, and since then the
    ///   vault was handed over again. Another handover goes with the file, or none:
    ///   [`Vault::takeover_preview`];
    /// * `share.members_rollback` (`Conflict`): older than what the owner's devices saw;
    /// * `share.members_unverified` (`Crypto`): more than 64 changes since the owner's devices
    ///   last saw this vault. As for every member, the owner confirms the list with the
    ///   person who signed it, then [`Vault::forget_share_trust`] and again.
    ///
    /// `home` never changes here.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn open_handover(
        file: Vec<u8>,
        h: VaultHandover,
        release_secret: String,
        home: &Vault,
        account: &str,
        device_id: &str,
        confirmed: &str,
    ) -> Result<Arc<Vault>> {
        let secret = Zeroizing::new(release_secret);
        let c = check_handover(&file, &h, &secret, home, account)?;
        if confirmed != c.confirm {
            return Err(handover::other_list());
        }
        // The handover itself is checked by now: what still fails here is the file's fault.
        // Nobody asks about a finished one, so it opens as any shared vault does.
        let asked = !c.finished;
        let vault =
            Self::open_shared_parsed(c.parsed, &c.keyset, Some(&c.trust), device_id, asked)?;
        // Not more than the file itself showed: the trust above came from its own first check.
        if let Some(shared) = vault.lock().shared.as_mut() {
            shared.anchored = c.anchored;
            if !c.installed {
                shared.only_published(&h.vault_id, c.trust.path);
            }
        }
        with_new_key(vault, home)
    }

    /// What the user is asked when a shared vault doesn't open with `share.handover_not_confirmed` and
    /// the account service has no handover that goes with it. This is their home vault; `file`,
    /// `account` and `copy` are as in [`Vault::handover_preview`], which comes first where there is a
    /// handover. Nothing is saved, changed or opened.
    ///
    /// It happens for real when somebody made this user a manager and left while offline, and an app up
    /// to 0.1.4 wrote both as one list. A host that kept an old file and a handover can also show such
    /// a list on purpose. The app says that [`TakeoverPreview::signed_by`] signed this list and is no
    /// longer in it, never that they left the Team or handed the vault over.
    ///
    /// Errors, besides those of [`Vault::open_shared`]:
    /// * `share.takeover_not_needed` (`Conflict`): nothing to confirm here. Sync and open the vault as
    ///   usual;
    /// * `share.members_invalid` (`Crypto`): the file doesn't have the list before this one, so nothing
    ///   shows with which key the former manager signed.
    pub fn takeover_preview(
        &self,
        file: Vec<u8>,
        account: &str,
        copy: Option<Arc<Vault>>,
    ) -> Result<TakeoverPreview> {
        let c = check_takeover(&file, self, account)?;
        let members = c.parsed.members.as_ref().ok_or_else(not_shared)?;
        let shown = shown_members(self, members, &c.parsed.vault_id, &c.genesis, account, copy);
        Ok(TakeoverPreview {
            signer_status: self.signer_status(&c.signer.account, &c.signer.sig_pub),
            signed_by: c.signer.account,
            members: shown.members,
            not_seen: shown.not_seen,
            pins: shown.pins,
            anchored: c.anchored,
            confirm: c.confirm,
        })
    }

    /// Opens the shared vault `file` after the user said yes to [`Vault::takeover_preview`], and makes
    /// a new vault key at once, since the one who signed the list knows the old one. `confirmed` is
    /// [`TakeoverPreview::confirm`]; with any other list in the file nothing happens
    /// (`share.takeover_changed`, `Conflict`: ask again). `home` never changes here. What follows is
    /// as for [`Vault::open_handover`]: save, upload with `If-Match`, then
    /// [`Vault::remember_trust_of`]; there is no result to send. The other errors are those of the
    /// preview.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn open_takeover(
        file: Vec<u8>,
        home: &Vault,
        account: &str,
        device_id: &str,
        confirmed: &str,
    ) -> Result<Arc<Vault>> {
        let c = check_takeover(&file, home, account)?;
        if confirmed != c.confirm {
            return Err(PassError::Conflict(tr!("share.takeover_changed")));
        }
        let vault =
            Self::open_shared_parsed(c.parsed, &c.keyset, c.trust.as_ref(), device_id, true)?;
        with_new_key(vault, home)
    }
}

/// Makes the new key at once when the signer left. Never hands out a vault still on the old one.
fn with_new_key(vault: Arc<Vault>, home: &Vault) -> Result<Arc<Vault>> {
    let record = home.stored_share_trust(&vault.vault_id());
    vault.lock().note_remembered(record);
    vault.lock().settle_members();
    let still_old = |inner: &Inner| {
        let shared = inner.shared.as_ref();
        shared.is_some_and(|s| s.needs_new_key(&inner.vault_id))
    };
    if still_old(&vault.lock()) {
        return Err(internal());
    }
    Ok(vault)
}

/// The members of a list as the user is asked about them.
struct ShownMembers {
    members: Vec<MemberInfo>,
    /// See [`HandoverPreview::not_seen`] and [`HandoverPreview::pins`].
    not_seen: Vec<String>,
    pins: Vec<MemberPin>,
}

/// `list`, of the vault `vault_id` with the genesis `genesis`, for the user `account` with the home
/// vault `home` and perhaps their own `copy` of it.
fn shown_members(
    home: &Vault,
    list: &MembersFile,
    vault_id: &str,
    genesis: &str,
    account: &str,
    copy: Option<Arc<Vault>>,
) -> ShownMembers {
    // Who the user's own copy has, with which keys.
    let seen: Vec<MemberFile> = copy
        .map(|copy| {
            let inner = copy.lock();
            inner
                .shared
                .iter()
                .filter(|s| {
                    inner.vault_id == vault_id && s.genesis_digest == genesis && s.old.is_none()
                })
                .flat_map(|s| &s.members.entries)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    // The first X-Wing key of somebody who had none is no other key, as long as they signed it: that
    // is what every upgrade to a quantum-resistant vault looks like.
    let same_kem = |old: &MemberFile, new: &MemberFile| {
        new.kem_pub.is_none()
            || new.kem_pub == old.kem_pub
            || (old.kem_pub.is_none() && new.kem_sig.is_some())
    };
    let was_seen = |e: &MemberFile| {
        seen.iter().any(|old| {
            old.account == e.account
                && old.enc_pub == e.enc_pub
                && old.sig_pub == e.sig_pub
                && same_kem(old, e)
        })
    };
    let pin = |e: &MemberFile| MemberPin {
        account: e.account.clone(),
        status: home.status_of(&e.account, PERSONAL_SCOPE, &e.enc_pub, &e.sig_pub),
    };
    ShownMembers {
        members: member_infos(list, account),
        not_seen: list
            .entries
            .iter()
            .filter(|e| e.account != account && !was_seen(e))
            .map(|e| e.account.clone())
            .collect(),
        pins: list.entries.iter().map(pin).collect(),
    }
}

/// A shared vault whose list made this account a manager, signed by somebody who left with it
/// ([`check_takeover`]).
struct CheckedTakeover {
    parsed: VaultFile,
    keyset: Arc<UserKeyset>,
    /// What the user's devices remember about the vault.
    trust: Option<ShareTrust>,
    /// Digest of the vault's genesis.
    genesis: String,
    /// Who signed the list, as the list before it has them.
    signer: ManagerFile,
    /// See [`TakeoverPreview::anchored`].
    anchored: bool,
    /// See [`TakeoverPreview::confirm`].
    confirm: String,
}

/// Checks `file` for [`Vault::takeover_preview`] and [`Vault::open_takeover`], and changes nothing.
fn check_takeover(file: &[u8], home: &Vault, account: &str) -> Result<CheckedTakeover> {
    let keyset = home
        .user_keyset(account)?
        .ok_or_else(|| PassError::NotFound(tr!("share.no_keyset")))?;
    let parsed = parse_file(file)?;
    let (Some(genesis), Some(members)) = (&parsed.genesis, &parsed.members) else {
        return Err(not_shared());
    };
    let vault_id = &parsed.vault_id;
    let trust = home.stored_share_trust(vault_id);
    let (genesis, verified) = verify_file_list(vault_id, genesis, members, trust.as_ref())?;
    if !takes_over(vault_id, &genesis, members, account) {
        return Err(PassError::Conflict(tr!("share.takeover_not_needed")));
    }
    // Only a list that was accepted vouches for the key the current one is signed with.
    let accepted = |digest: &str| verified.path.iter().any(|r| r.digest == digest);
    let signer = list_before(vault_id, &genesis, members)
        .filter(|_| members.cert.prev.as_deref().is_some_and(accepted))
        .and_then(|c| {
            c.managers
                .iter()
                .find(|m| m.account == members.cert.signed_by)
        })
        .cloned()
        .ok_or_else(invalid)?;
    // Nothing to ask about a file that doesn't open.
    open_own_key(vault_id, members, &keyset)?;
    Ok(CheckedTakeover {
        anchored: verified.anchored,
        confirm: verified.current.digest,
        parsed,
        keyset,
        trust,
        genesis,
        signer,
    })
}

impl Vault {
    /// The rest of [`Vault::handover_create`], once the choice and the keys of `owner` are checked.
    /// It looks at the managers itself: the list may have changed since.
    fn seal_handover(&self, owner: &PublicKeys) -> Result<VaultHandoverCreated> {
        let inner = self.lock();
        let (shared, org) = only_manager(&inner)?;
        shared.check_may_change_members()?;
        // The list and the key are about to change: the handover would be stale from the start.
        if inner.change_waits() {
            return Err(PassError::InvalidInput(tr!("share.handover_sync_first")));
        }
        let me = shared.account.clone();
        let (vault_id, base) = (&inner.vault_id, &shared.members);
        let key_epoch = base.cert.key_epoch;
        // The owner's entry is always made from the keys just checked, with a fresh wrap, whatever
        // the list has for them. It belongs to no group, or a department's sync could demote the only
        // manager later.
        let now = now_ms();
        let (added_by, added_at) = base
            .entry(&owner.account)
            .map_or_else(|| (me.clone(), now), |e| (e.added_by.clone(), e.added_at));
        let mut entry = MemberFile {
            account: owner.account.clone(),
            role: MemberRole::Manage.as_str().into(),
            enc_pub: owner.enc_pub.clone(),
            sig_pub: owner.sig_pub.clone(),
            kem_pub: None,
            kem_sig: None,
            group: None,
            wrapped_key: None,
            added_by,
            added_at,
        };
        let mut entries: Vec<MemberFile> = base
            .entries
            .iter()
            .filter(|e| e.account != me && e.account != owner.account)
            .cloned()
            .collect();
        entry.wrapped_key = Some(if base.is_pq() {
            let kem = SignedKem::of(owner).ok_or_else(|| {
                PassError::InvalidInput(tr!("share.needs_update", account = owner.account.clone()))
            })?;
            entry.set_kem(Some(kem));
            // Those a 0.2 test build listed without their signature wait until the owner's app has
            // seen their published keys; the preview says so.
            drop_unsigned(&mut entries);
            wrap_member_key_pq(&entry, vault_id, key_epoch, &inner.vk)?
        } else {
            let enc_pub = key_bytes(&owner.enc_pub)?;
            wrap_member_key_classic(&enc_pub, vault_id, &owner.account, key_epoch, &inner.vk)?
        });
        entries.push(entry.clone());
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
                org: org.to_string(),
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
}

/// A released handover that fits the file it came with ([`check_handover`]).
struct CheckedHandover {
    /// The file, with the list to open it with.
    parsed: VaultFile,
    keyset: Arc<UserKeyset>,
    /// The lists the first check of the file accepted, and whether they are tied to the vault's
    /// creation or to what the owner's devices remember.
    trust: ShareTrust,
    anchored: bool,
    /// The file came with the handover's list, or with a later one.
    installed: bool,
    /// See [`HandoverPreview::finished`].
    finished: bool,
    /// The sender's entry in the file's own list.
    sender: Option<MemberFile>,
    /// See [`HandoverPreview::confirm`].
    confirm: String,
}

/// Checks a released handover against `file`, for the owner `account` with the home vault `home`, and
/// changes nothing. The errors are those of [`Vault::open_handover`].
fn check_handover(
    file: &[u8],
    h: &VaultHandover,
    release_secret: &str,
    home: &Vault,
    account: &str,
) -> Result<CheckedHandover> {
    let keyset = home
        .user_keyset(account)?
        .ok_or_else(|| PassError::NotFound(tr!("share.no_keyset")))?;
    let contents = handover::open(h, release_secret)?;
    if h.to != account {
        return Err(handover::invalid());
    }
    // Who sent it is shown before the list itself says so, or when it is in the file already.
    if contents.cert.signed_by != h.from {
        return Err(handover::invalid());
    }
    if h.to_fingerprint != keyset.fingerprint() {
        return Err(PassError::Crypto(tr!("share.keys_mismatch")));
    }
    let mut parsed = parse_file(file)?;
    if parsed.vault_id != h.vault_id {
        return Err(PassError::InvalidInput(tr!("emergency.wrong_vault")));
    }
    let (Some(genesis), Some(base)) = (parsed.genesis.clone(), parsed.members.clone()) else {
        return Err(not_shared());
    };
    let remembered = home.stored_share_trust(&h.vault_id);
    let (genesis_digest, verified) =
        verify_file_list(&h.vault_id, &genesis, &base, remembered.as_ref())?;
    let made = cert_digest(&h.vault_id, &genesis_digest, &contents.cert)
        .map_err(|_| handover::invalid())?;
    let followed = (
        contents.cert.is_pq(),
        h.key_epoch,
        h.base_epoch,
        h.base_digest.as_str(),
    );
    let behind = verified.current.order() < followed;
    let current = verified.current.digest;
    // Every list from here to the current one is signed by a manager of the one before, so a list
    // that is in the path really was followed by the current one. What else the file's chain holds
    // proves nothing: whoever writes the file can put anything there.
    let trust = ShareTrust {
        vault_id: h.vault_id.clone(),
        genesis: genesis_digest,
        path: verified.path,
        managers: None,
    };
    let came_after = |digest: &str| trust.path.iter().any(|r| r.digest == digest);
    let sender = base.entry(&h.from).cloned();
    // Another device of the owner was first (or the list was put into the file without one).
    let installed = came_after(&made);
    if !installed {
        if current != h.base_digest {
            return Err(if came_after(&h.base_digest) {
                handover::stale()
            } else if behind {
                handover::other_list()
            } else {
                handover::overtaken()
            });
        }
        let next = next_list(h, &contents, &base, genesis.org.as_deref())?;
        // After the path just checked, not after what the owner remembers: that list may be the last
        // one the file's chain reaches, and the next list's chain is one shorter at that end.
        verify_file_list(&h.vault_id, &genesis, &next, Some(&trust))
            .map_err(|_| handover::invalid())?;
        // The vault key in it is the one the list the handover follows vouches for. If the file still
        // doesn't open with it, the file is damaged, not the handover.
        open_own_key(&h.vault_id, &next, &keyset).map_err(|_| {
            // It is wrapped for an X-Wing key this device may not have synced yet.
            let wrapped_for = contents.entry.kem_pub.as_deref().map(b64_decode);
            let mine = keyset.kem_pub().map(|k| k.to_vec());
            if wrapped_for.is_some_and(|k| k.ok() != mine) {
                PassError::InvalidInput(tr!("share.pq_keys_missing"))
            } else {
                handover::invalid()
            }
        })?;
        parsed.members = Some(next);
    }
    let finished = installed && current != made;
    // It took the vault over once. That is no answer to a later takeover, which the file may have by
    // now: somebody the owner made the only manager handed it over again.
    let list = parsed.members.as_ref().ok_or_else(not_shared)?;
    if finished && takes_over(&h.vault_id, &trust.genesis, list, account) {
        return Err(not_confirmed());
    }
    Ok(CheckedHandover {
        parsed,
        keyset,
        trust,
        anchored: verified.anchored,
        installed,
        finished,
        sender,
        confirm: if finished { current } else { made },
    })
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod tests;
