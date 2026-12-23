//! What happens to the shared vaults only one member manages when that member leaves a Team or is removed: the Team
//! owner gets them, but only if the member allowed it (docs/ARCHITECTURE.md §15.18; the crypto is pass-core's
//! `vault/handover.rs`).
//!
//! * **The member's side** ([`Keeper::member_side`], after every refresh): the choice from the home vault and the
//!   service, and a prepared handover for every vault only they manage while both say "allow". A refusal on either side
//!   wins: nothing is prepared, what was prepared is deleted, and those vaults get a new key.
//! * **The receiving side** ([`Keeper::receiving_side`]): a released handover, or a list that made this account a manager
//!   without one, becomes a [`Question`]. Nothing is opened, saved or uploaded before the person answered it
//!   ([`Keeper::accept`]), and an answer counts only for the list that was shown.
//!
//! The release secret of a handover is fetched when it is needed and kept nowhere. A service without the feature
//! (`features.vault_handover`) is asked nothing and nothing of this is shown for its Teams.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use pass_agent::{core_error_is, Agent, LinkedVaultConfig};
use pass_core::{
    HandoverChoice, HandoverDecision, MemberInfo, MemberPin, MemberRole, PassError, PinStatus, PublicKeys, SharedInfo,
    Vault, VaultHandover, PERSONAL_SCOPE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::AppHandle;

use crate::commands::{app_state, blocking, pass_err};
use crate::contact_pins::{self, ToCompare};
use crate::i18n::tr;
use crate::shared_file::{self, Put};
use crate::teams;
use crate::teams_api::{AccountApi, ApiError, MyHandover, MyHandoverVault, ReleasedHandover};
use crate::teams_new_key::NewKey;
use crate::teams_pq::{ListChange, NoAccess};
use crate::teams_vaults::{agent_of, key_of_path};

type Res<T> = Result<T, String>;

/// How often a take-over starts again because somebody saved the vault meanwhile.
const TRIES: usize = 5;

/// What `settings.json` keeps for this (no secret, no name of a vault).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// The account all of it belongs to.
    pub account: String,
    /// By vault id: a handover of it was prepared.
    pub prepared: BTreeMap<String, PreparedFor>,
    /// By vault id: gets a new key, because its handover was withdrawn.
    pub new_keys: BTreeMap<String, NewKeyDue>,
    /// By Team: when the refusal in the home vault was made that the service was seen to have. Any other refusal is one
    /// the service never heard of.
    pub heard_refusals: BTreeMap<String, i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PreparedFor {
    pub org: String,
    pub owner: String,
    pub key_epoch: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NewKeyDue {
    pub org: String,
    /// The key the withdrawn handover holds. A later one made by anybody is enough.
    pub after: u64,
    /// The key made here for it (teams_new_key.rs).
    pub made: Option<u64>,
}

impl Kept {
    pub fn is_empty(&self) -> bool {
        self.prepared.is_empty() && self.new_keys.is_empty() && self.heard_refusals.is_empty()
    }

    fn forget(&mut self, org: &str) {
        self.prepared.retain(|_, p| p.org != org);
        self.new_keys.retain(|_, d| d.org != org);
        self.heard_refusals.remove(org);
    }
}

/// What this module needs from the app, so that it runs against a made-up service in the tests.
pub trait Host {
    fn api<T>(&self, f: impl Fn(&AccountApi<'_>) -> Result<T, ApiError>) -> Result<T, ApiError>;
    fn kept(&self) -> Kept;
    fn change(&self, f: impl Fn(&mut Kept)) -> Res<()>;
    /// The name this device knew for a person whose keys the user compared.
    fn known_name(&self, account: &str) -> Option<String>;
    fn learn_name(&self, account: &str, name: &str);
    fn strongest(&self, keys: PublicKeys) -> PublicKeys;
    /// The published keys of the members of `vault` who wait for access.
    fn published(&self, config: &LinkedVaultConfig, vault: &Vault) -> Vec<PublicKeys>;
    /// Tells the person that members can't open a vault since a change nobody asked for here.
    fn no_access(&self, left: NoAccess);
    /// A vault got a new key here after somebody lost access; the service hasn't been told ([`crate::teams_key_due`]).
    fn key_made(&self, vault_id: &str, key_epoch: u64);
}

/// A Team as the refresh knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Team {
    pub id: String,
    pub owner: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotChosen,
    Allow,
    Refuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ready {
    Ready,
    /// Not yet; tried again at every refresh.
    Retry,
    /// The owner's fingerprint has to be compared first.
    Compare,
    /// The owner has no keys, or none this vault can use.
    OwnerUpdate,
    /// Nobody gets it.
    Stays,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VaultRow {
    pub vault_id: String,
    pub label: String,
    pub status: Ready,
    #[serde(skip)]
    pub handover: Option<String>,
}

/// The choice and what is prepared in one Team, for the window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OrgView {
    pub state: State,
    /// Named in an "allow", so that it replaces exactly the choice the person saw.
    pub revision: Option<String>,
    pub owner_id: String,
    pub owner: String,
    /// The Team has another owner than the one the person chose about.
    pub new_owner: bool,
    pub account_recovery: bool,
    /// The refusal counts here, but the service didn't hear of it yet.
    pub unsent: bool,
    pub vaults: Vec<VaultRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AskMember {
    pub account: String,
    pub name: String,
    pub role: MemberRole,
    pub you: bool,
    /// Not in this account's own copy of the vault, or with other keys there.
    pub new: bool,
    /// `pinned`, `not_verified` or `changed`.
    pub pin: &'static str,
    /// Can't open the vault until their Passyble is up to date.
    pub waiting: bool,
    /// May still be able to open it, with a key they didn't sign ([`MemberInfo::unsigned_key`]).
    pub unsigned_key: bool,
}

/// What the person is asked before a vault becomes theirs. No secret in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Question {
    /// `handover`: `person` prepared it. `takeover`: they only signed the list and are no longer in it.
    pub kind: &'static str,
    pub key: String,
    pub vault_id: String,
    pub org: Option<String>,
    /// The handover's id.
    pub id: Option<String>,
    pub label: String,
    pub person: String,
    pub person_pin: &'static str,
    pub had_copy: bool,
    /// False: the list's history can't be checked fully, and `person` is then only what the file says.
    pub anchored: bool,
    /// Names the list the answer is for.
    pub confirm: String,
    pub members: Vec<AskMember>,
}

/// A handover that can't be used now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stuck {
    pub org: String,
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub person: String,
    /// Only giving up is left, or it may be: the person decides, never the app.
    pub give_up: bool,
    pub unreadable: bool,
}

/// `installed`: this account manages the vault now. `ended`: what was prepared is out of date.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub kind: &'static str,
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub person: String,
}

/// A vault the owner took although this account is still in the Team.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Early {
    pub vault_id: String,
    pub label: String,
    pub owner: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Receiving {
    pub questions: Vec<Question>,
    pub stuck: Vec<Stuck>,
    pub events: Vec<Event>,
}

/// What each vault's managers were last reported as in this session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reported {
    Done(u64),
    /// The service had another report, seen when this device's list was at `ours`. It is put right only when the next
    /// refresh, after another sync, still finds the same.
    Differs { ours: u64, stored: u64 },
}

pub type Reports = BTreeMap<String, Reported>;

/// The answer to an open question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    Done(Event),
    /// The list isn't the one that was shown: ask again.
    Ask(Box<Question>),
}

/// What the person saw when they said "Leave".
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Shown {
    pub state: String,
    pub owner_id: String,
    pub to_owner: Vec<String>,
    pub stays: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Left {
    Gone {
        owner: String,
        to_owner: Vec<String>,
        unmanaged: Vec<String>,
    },
    /// Something else would happen than what was shown. Nothing was done.
    Changed(OrgView),
    /// These couldn't be prepared. Nothing was done.
    NotReady(OrgView, Vec<String>),
}

/// The service's own decision (a refusal), not a failure to answer.
fn refused(e: &ApiError) -> bool {
    matches!(e, ApiError::Refused { status, .. } if *status < 500 && *status != 429 && *status != 401)
}

fn other_managers<'a>(info: &'a SharedInfo, account: &str) -> Vec<&'a MemberInfo> {
    info.members.iter().filter(|m| m.role == MemberRole::Manage && m.account != account).collect()
}

fn managers(info: &SharedInfo) -> Vec<String> {
    let mut all: Vec<String> =
        info.members.iter().filter(|m| m.role == MemberRole::Manage).map(|m| m.account.clone()).collect();
    all.sort();
    all
}

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What counts of the two places a choice is kept in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decided {
    /// `new_owner`: they chose, but about another owner.
    Ask { new_owner: bool },
    Allow,
    /// Allowed on another device, and this one's home vault doesn't have it yet: shown, never acted on.
    AllowElsewhere,
    /// The service has it.
    Refuse,
    /// Only the home vault has it: the service has to hear of it.
    RefuseHere,
}

/// `heard`: the service had the home vault's refusal before.
fn decide(my: &MyHandover, home: Option<&HandoverChoice>, heard: bool) -> Decided {
    let owner = &my.owner;
    let refused_here = home.is_some_and(|h| h.choice == HandoverDecision::Refuse);
    let same_owner = home.is_some_and(|h| h.owner == owner.account_id);
    let ask = Decided::Ask { new_owner: home.is_some() && !same_owner };
    match my.state.as_str() {
        "refuse" => Decided::Refuse,
        // The service takes an "allow" only in the place of the refusal it names. So one it had before was replaced by the
        // person on another device, and one it never had was made without knowing of the "allow", and wins.
        "allow" if refused_here && !heard => Decided::RefuseHere,
        "allow" => {
            let fits = home.is_some_and(|h| {
                h.choice == HandoverDecision::Allow
                    && same_owner
                    && owner.fingerprint.as_deref().is_some_and(|f| f == h.owner_fingerprint)
            });
            if fits {
                Decided::Allow
            } else if my.vaults.iter().any(|v| v.handover.is_some()) {
                Decided::AllowElsewhere
            } else {
                ask
            }
        }
        // Never heard of, or forgotten for the same owner. Saying it again only denies.
        _ if refused_here && (!heard || same_owner) => Decided::RefuseHere,
        _ => ask,
    }
}

pub struct Keeper<'a, H: Host> {
    pub host: &'a H,
    pub agent: &'a Agent,
    /// This account.
    pub account: &'a str,
    /// Written into the vaults this device changes.
    pub device: &'a str,
}

/// An open shared vault this account manages.
struct Managed {
    vault: Arc<Vault>,
    info: SharedInfo,
    key: String,
    /// Its last sync went through.
    synced: bool,
}

type Directory = BTreeMap<String, String>;

impl<H: Host> Keeper<'_, H> {
    fn home(&self) -> Res<Arc<Vault>> {
        self.agent.peek_vault().ok_or_else(|| tr!("errors.teams_unlock_first"))
    }

    fn managed(&self, vault_id: &str) -> Option<Managed> {
        let vault = self.agent.shared_vault(vault_id)?;
        let info = vault.shared_info().filter(|i| i.role == MemberRole::Manage)?;
        let status = self
            .agent
            .linked_status()
            .into_iter()
            .find(|s| s.vault.as_ref().is_some_and(|r| r.id == vault_id))?;
        Some(Managed { vault, info, key: status.key, synced: status.error.is_none() && status.last_sync_ms.is_some() })
    }

    /// Everybody in the Team by account id, with their e-mail address. `None`: the service didn't say.
    fn directory(&self, org: &str) -> Option<Directory> {
        let answer = self.host.api(|api| api.members(org)).ok()?;
        let people = answer.get("members")?.as_array()?;
        Some(
            people
                .iter()
                .filter_map(|m| {
                    let text = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
                    let account = text("account_id");
                    (!account.is_empty()).then(|| (account, text("email")))
                })
                .collect(),
        )
    }

    /// The name this device knew for someone whose keys the user compared, else what the service says.
    fn name_of(&self, account: &str, pinned: bool, service: Option<&str>) -> String {
        let known = pinned.then(|| self.host.known_name(account)).flatten();
        known
            .or_else(|| service.filter(|s| !s.trim().is_empty()).map(str::to_string))
            .unwrap_or_else(|| account.to_string())
    }

    fn owner_name(&self, my: &MyHandover) -> String {
        let owner = &my.owner;
        let pinned = self.agent.peek_vault().is_some_and(|home| {
            owner
                .fingerprint
                .as_deref()
                .is_some_and(|f| contact_pins::member_pin(&home, &owner.account_id, f).0 == contact_pins::PINNED)
        });
        self.name_of(&owner.account_id, pinned, Some(&owner.email))
    }

    /// The owner's keys as the service gives them, checked but not trusted. `Ok(None)`: they have none.
    fn owner_keys(&self, org: &str, owner: &str) -> Result<Option<PublicKeys>, ApiError> {
        let keys = match self.host.api(|api| api.keys_of(org, owner)) {
            Ok(k) => k.keys,
            Err(e) if matches!(e.code(), "keys_missing" | "no_keys") || e.status() == 404 => return Ok(None),
            Err(e) => return Err(e),
        };
        if keys.verify().is_err() || keys.account != owner {
            return Err(ApiError::Unexpected(tr!("errors.teams_bad_keys")));
        }
        Ok(Some(self.host.strongest(keys)))
    }

    // ---- The member's side ------------------------------------------------------------------------------------------

    /// Tells the service who manages each vault of `org` this account manages, from the signed list, once per list.
    pub fn report_managers(&self, org: &str, overview: &Value, reports: &mut Reports) {
        let entries = overview.get("vaults").and_then(Value::as_array).into_iter().flatten();
        for entry in entries {
            let text = |k: &str| entry.get(k).and_then(Value::as_str).unwrap_or_default();
            let (id, vault_id) = (text("id"), text("vault_id"));
            let Some(m) = self.managed(vault_id).filter(|m| m.synced && m.info.org.as_deref() == Some(org)) else {
                continue;
            };
            let (epoch, list) = (m.info.epoch, managers(&m.info));
            let replaces = match reports.get(vault_id) {
                Some(Reported::Done(e)) if *e == epoch => continue,
                Some(Reported::Differs { ours, stored }) if *ours == epoch => Some(*stored),
                _ => None,
            };
            let report = |replaces| self.host.api(|api| api.put_managers(org, id, epoch, &list, replaces));
            match report(replaces) {
                Ok(stored) => {
                    let mut there = stored.managers.clone();
                    there.sort();
                    let same = stored.epoch == epoch && there == list;
                    let now = if same || replaces.is_some() {
                        Reported::Done(epoch)
                    } else {
                        Reported::Differs { ours: epoch, stored: stored.epoch }
                    };
                    reports.insert(vault_id.to_string(), now);
                }
                Err(e) if refused(&e) => {
                    crate::applog::plog!("teams: a vault's managers weren't taken: {}", e.code());
                    reports.insert(vault_id.to_string(), Reported::Done(epoch));
                }
                Err(_) => {}
            }
        }
    }

    /// The choice in `org`, after doing what follows from it: every vault only this account manages has a current
    /// handover while the choice is "allow", and none after a refusal. `Ok(None)`: there is nothing to choose (the
    /// owner).
    pub fn member_side(&self, org: &str) -> Result<Option<OrgView>, ApiError> {
        let mut my = self.host.api(|api| api.my_handover(org))?;
        if !matches!(my.state.as_str(), "allow" | "refuse" | "not_chosen") {
            return Ok(None);
        }
        let home = self.home().map_err(ApiError::Network)?;
        let choice = home.handover_choice(org);
        let heard = choice.as_ref().is_some_and(|c| self.kept().heard_refusals.get(org) == Some(&c.at));
        let decided = decide(&my, choice.as_ref(), heard);
        let mut view = OrgView {
            state: State::NotChosen,
            revision: my.revision.clone(),
            owner_id: my.owner.account_id.clone(),
            owner: self.owner_name(&my),
            new_owner: false,
            account_recovery: my.account_recovery,
            unsent: false,
            vaults: Vec::new(),
        };
        match decided {
            Decided::Ask { new_owner } => view.new_owner = new_owner,
            Decided::Allow | Decided::AllowElsewhere => {
                view.state = State::Allow;
                view.vaults = self.prepare(org, &mut my, &home, decided == Decided::Allow)?;
                view.revision = my.revision.clone();
                self.forget_prepared(org, &my);
                return Ok(Some(view));
            }
            Decided::Refuse => {
                view.state = State::Refuse;
                // Refused on the web, or by another device: this home vault has to know, so that it still holds when
                // the service forgets it. Once: every refusal adds a record.
                if !choice.is_some_and(|c| c.choice == HandoverDecision::Refuse) {
                    self.refuse_here(&home, org, &my.owner.account_id).map_err(ApiError::Network)?;
                }
                self.heard(&home, org);
                self.withdraw(org, &my);
            }
            Decided::RefuseHere => {
                view.state = State::Refuse;
                match self.host.api(|api| api.handover_refuse(org)) {
                    Ok(now) => {
                        view.revision = now.revision;
                        self.heard(&home, org);
                    }
                    Err(_) => view.unsent = true,
                }
                self.withdraw(org, &my);
            }
        }
        view.vaults = my.vaults.iter().map(|v| row(v, Ready::Stays)).collect();
        Ok(Some(view))
    }

    fn kept(&self) -> Kept {
        let kept = self.host.kept();
        if kept.account == self.account {
            kept
        } else {
            Kept::default()
        }
    }

    fn change(&self, f: impl Fn(&mut Kept)) {
        let result = self.host.change(|k| {
            if k.account != self.account {
                *k = Kept { account: self.account.to_string(), ..Default::default() };
            }
            f(k);
        });
        if let Err(e) = result {
            crate::applog::plog!("teams: handover notes not saved: {e}");
        }
    }

    /// The service has the refusal the home vault has now.
    fn heard(&self, home: &Vault, org: &str) {
        let Some(at) = home.handover_choice(org).map(|c| c.at) else { return };
        if self.kept().heard_refusals.get(org) != Some(&at) {
            self.change(|k| {
                k.heard_refusals.insert(org.to_string(), at);
            });
        }
    }

    fn refuse_here(&self, home: &Vault, org: &str, owner: &str) -> Res<()> {
        let choice = HandoverChoice {
            choice: HandoverDecision::Refuse,
            owner: owner.to_string(),
            owner_fingerprint: String::new(),
            at: now_ms(),
        };
        home.set_handover_choice(org, choice).map_err(pass_err)?;
        self.agent.save().map_err(pass_err)
    }

    /// A vault that has another manager by now was not handed over early when it goes: no note about it is needed.
    fn forget_prepared(&self, org: &str, my: &MyHandover) {
        let shared_again: Vec<String> = self
            .kept()
            .prepared
            .iter()
            .filter(|(id, p)| p.org == org && !my.vaults.iter().any(|v| v.vault_id == **id))
            .filter(|(id, _)| self.managed(id).is_some_and(|m| !other_managers(&m.info, self.account).is_empty()))
            .map(|(id, _)| id.clone())
            .collect();
        if !shared_again.is_empty() {
            self.change(|k| k.prepared.retain(|id, _| !shared_again.contains(id)));
        }
    }

    /// Whether the service's handover of this vault is one that follows the list this device has.
    fn is_current(&self, m: &Managed, v: &MyHandoverVault, my: &MyHandover) -> bool {
        v.handover.as_ref().is_some_and(|h| {
            m.vault.handover_current(VaultHandover {
                v: 1,
                handover_id: h.id.clone(),
                vault_id: v.vault_id.clone(),
                org: m.info.org.clone().unwrap_or_default(),
                from: self.account.to_string(),
                to: my.owner.account_id.clone(),
                to_fingerprint: my.owner.fingerprint.clone().unwrap_or_default(),
                base_digest: h.base_digest.clone(),
                base_epoch: m.info.epoch,
                key_epoch: m.info.key_epoch,
                created_at: 0,
                blob: String::new(),
            })
        })
    }

    /// Makes the handovers that are missing or out of date, and reads back what the service has. `make`: false only
    /// looks.
    fn prepare(&self, org: &str, my: &mut MyHandover, home: &Vault, make: bool) -> Result<Vec<VaultRow>, ApiError> {
        let mut status: BTreeMap<String, Ready> = BTreeMap::new();
        let mut missing: Vec<(MyHandoverVault, String)> = Vec::new();
        for v in &my.vaults {
            let current = self.managed(&v.vault_id).map(|m| (self.is_current(&m, v, my), m.key));
            let ready = match current {
                Some((true, _)) => Ready::Ready,
                Some((false, key)) if make => {
                    missing.push((v.clone(), key));
                    Ready::Retry
                }
                // Not open here: another device may have prepared it, which can't be told from here.
                _ => Ready::Retry,
            };
            status.insert(v.vault_id.clone(), ready);
        }
        if !missing.is_empty() {
            match self.owner_keys(org, &my.owner.account_id)? {
                None => missing.iter().for_each(|(v, _)| {
                    status.insert(v.vault_id.clone(), Ready::OwnerUpdate);
                }),
                Some(keys) if contact_pins::status_of(home, &keys) != PinStatus::Pinned => {
                    missing.iter().for_each(|(v, _)| {
                        status.insert(v.vault_id.clone(), Ready::Compare);
                    })
                }
                Some(keys) => {
                    let mut sent = BTreeMap::new();
                    let mut people = None;
                    for (v, key) in &missing {
                        match self.hand_in(org, v, key, home, &keys, &mut people) {
                            Ok(made) => {
                                sent.insert(v.vault_id.clone(), made);
                            }
                            Err(Some(why)) => {
                                status.insert(v.vault_id.clone(), why);
                            }
                            Err(None) => {}
                        }
                    }
                    if !sent.is_empty() {
                        *my = self.host.api(|api| api.my_handover(org))?;
                        for (vault_id, (id, digest, hash)) in &sent {
                            let there = my.vaults.iter().find(|v| v.vault_id == *vault_id).and_then(|v| v.handover.as_ref());
                            let same = my.state == "allow"
                                && there.is_some_and(|h| h.id == *id && h.base_digest == *digest && h.sha256 == *hash);
                            let ready = if same { Ready::Ready } else { Ready::Retry };
                            status.insert(vault_id.clone(), ready);
                        }
                    }
                }
            }
        }
        // Also what another device prepared: after a refusal its key has to go too.
        let owner = my.owner.account_id.clone();
        let there: Vec<(String, u64)> = my
            .vaults
            .iter()
            .filter(|v| v.handover.is_some())
            .filter_map(|v| Some((v.vault_id.clone(), self.managed(&v.vault_id)?.info.key_epoch)))
            .collect();
        let kept = self.kept();
        let news = |(id, key_epoch): &(String, u64)| {
            kept.prepared.get(id).is_none_or(|p| p.key_epoch != *key_epoch || p.owner != owner)
        };
        if there.iter().any(news) {
            self.change(|k| {
                for (id, key_epoch) in &there {
                    let p = PreparedFor { org: org.to_string(), owner: owner.clone(), key_epoch: *key_epoch };
                    k.prepared.insert(id.clone(), p);
                }
            });
        }
        Ok(my
            .vaults
            .iter()
            .map(|v| row(v, status.get(&v.vault_id).copied().unwrap_or(Ready::Retry)))
            .collect())
    }

    /// Makes one vault's handover and gives it to the service: `(id, base_digest, sha256)` of what was sent. `Err`: why
    /// not, `None` for "try again later".
    fn hand_in(
        &self,
        org: &str,
        v: &MyHandoverVault,
        key: &str,
        home: &Vault,
        owner: &PublicKeys,
        people: &mut Option<Directory>,
    ) -> Result<(String, String, String), Option<Ready>> {
        let later = |what: &str, e: String| {
            crate::applog::plog!("teams: a handover wasn't prepared ({what}): {e}");
            None
        };
        self.agent.sync_shared(key).map_err(|e| later("sync", pass_err(e)))?;
        let m = self.managed(&v.vault_id).ok_or(None)?;
        let others: Vec<String> = other_managers(&m.info, self.account).iter().map(|o| o.account.clone()).collect();
        if !others.is_empty() {
            // The service says nobody else in the Team manages this vault. Take the ones who left out of the list, and
            // nobody the member list still has.
            if people.is_none() {
                *people = self.directory(org);
            }
            let team = people.as_ref().filter(|p| p.contains_key(self.account)).ok_or(None)?;
            if others.iter().any(|o| team.contains_key(o)) {
                return Err(None);
            }
            self.changing(&m.vault, key, || {
                for gone in &others {
                    m.vault.remove_member(gone).map_err(pass_err)?;
                }
                self.new_key(&v.vault_id, key, true)
            })
            .map_err(|e| later("list", e))?;
            if let Some(info) = m.vault.shared_info() {
                self.host.key_made(&v.vault_id, info.key_epoch);
            }
        }
        if m.vault.sync_pending() {
            return Err(None);
        }
        let made = m.vault.handover_create(owner.clone(), home).map_err(|e| {
            let why = why_not_made(&e);
            why.unwrap_or_else(|| later("make", pass_err(e)))
        })?;
        let handover = made.handover();
        self.host
            .api(|api| api.put_handover(org, &v.id, &made))
            .map_err(|e| later("send", e.code().to_string()))?;
        Ok((handover.handover_id, handover.base_digest, sha256(&handover.blob)))
    }

    /// After a refusal: the service forgets every handover, and each vault that had one gets a new key, so that a copy
    /// somebody kept opens nothing that is written from now on.
    fn withdraw(&self, org: &str, my: &MyHandover) {
        for v in my.vaults.iter().filter(|v| v.handover.is_some()) {
            if let Err(e) = self.host.api(|api| api.delete_handover(org, &v.id)) {
                crate::applog::plog!("teams: a handover wasn't deleted: {}", e.code());
            }
        }
        self.note_new_keys(org, my);
        self.finish_new_keys(org);
    }

    /// Notes that every vault with a handover, here or at the service, needs a new key.
    fn note_new_keys(&self, org: &str, my: &MyHandover) {
        let kept = self.kept();
        let mut due: Vec<(String, u64)> = kept
            .prepared
            .iter()
            .filter(|(_, p)| p.org == org)
            .map(|(id, p)| (id.clone(), p.key_epoch))
            .collect();
        for v in my.vaults.iter().filter(|v| v.handover.is_some()) {
            if !due.iter().any(|(id, _)| *id == v.vault_id) {
                if let Some(m) = self.managed(&v.vault_id) {
                    due.push((v.vault_id.clone(), m.info.key_epoch));
                }
            }
        }
        if !due.is_empty() {
            self.change(|k| {
                for (id, after) in &due {
                    k.prepared.remove(id);
                    let made = k.new_keys.get(id).and_then(|d| d.made);
                    k.new_keys.insert(id.clone(), NewKeyDue { org: org.to_string(), after: *after, made });
                }
            });
        }
    }

    /// The new keys a refusal asked for that aren't on the server yet.
    pub fn finish_new_keys(&self, org: &str) {
        for (vault_id, due) in self.kept().new_keys.iter().filter(|(_, d)| d.org == org) {
            let done = match self.managed(vault_id) {
                // Not open here now: later. Somebody else's to change by now: they have to.
                None if self.agent.shared_vault(vault_id).is_none() => false,
                None => true,
                Some(m) if due.made.is_none() && m.info.key_epoch > due.after => true,
                Some(m) => match self.changing(&m.vault, &m.key, || self.new_key(vault_id, &m.key, false)) {
                    Ok(()) => true,
                    Err(e) => {
                        crate::applog::plog!("teams: a new key after a refusal isn't finished: {e}");
                        false
                    }
                },
            };
            if done {
                self.change(|k| {
                    k.new_keys.remove(vault_id);
                });
            }
        }
    }

    /// Runs a change to a vault's list, and says who can't open the vault because of it.
    fn changing(&self, vault: &Vault, key: &str, change: impl FnOnce() -> Res<()>) -> Res<()> {
        let listed = ListChange::before(self.agent, vault, || self.published(vault, key));
        let done = change();
        self.tell_no_access(vault, key, listed);
        done
    }

    fn published(&self, vault: &Vault, key: &str) -> Vec<PublicKeys> {
        self.config(key).map(|c| self.host.published(&c, vault)).unwrap_or_default()
    }

    fn tell_no_access(&self, vault: &Vault, key: &str, change: ListChange) {
        let accounts = change.after(self.agent, vault, key);
        if !accounts.is_empty() {
            let name = self.config(key).map(|c| c.name).unwrap_or_default();
            self.host.no_access(NoAccess { vault_id: vault.vault_id(), vault: name, accounts });
        }
    }

    fn new_key(&self, vault_id: &str, key: &str, just_made: bool) -> Res<()> {
        let listed = || self.agent.shared_vault(vault_id).and_then(|v| v.shared_info());
        NewKey {
            agent: self.agent,
            vault_id,
            key,
            // Nobody lost access: everyone in the list stays.
            allowed: &|account| listed().is_some_and(|i| i.members.iter().any(|m| m.account == account)),
            made: &|| self.kept().new_keys.get(vault_id).and_then(|d| d.made),
            remember: &|made| {
                self.change(|k| {
                    if let Some(due) = k.new_keys.get_mut(vault_id) {
                        due.made = made;
                    }
                });
                Ok(())
            },
            report: &|| Ok(()),
        }
        .finish(just_made)
    }

    /// The vaults this device prepared a handover of whose list no longer has this account, while the service says it is
    /// still in the Team and manages them.
    pub fn early(&self, org: &str, overview: &Value) -> Vec<Early> {
        let kept = self.kept();
        let entries = overview.get("vaults").and_then(Value::as_array).into_iter().flatten();
        let status = self.agent.linked_status();
        entries
            .filter_map(|e| {
                let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
                let vault_id = text("vault_id");
                let p = kept.prepared.get(vault_id).filter(|p| p.org == org)?;
                let key = key_of_path(text("vault_path"));
                let out = status.iter().any(|s| s.key == key && s.error.as_ref().is_some_and(|e| e.code == "not_a_member"));
                (out && text("role") == "manage").then(|| Early {
                    vault_id: vault_id.to_string(),
                    label: text("label").to_string(),
                    owner: p.owner.clone(),
                })
            })
            .collect()
    }

    // ---- The choice --------------------------------------------------------------------------------------------------

    /// "Give them to the owner", as the person saw it: this owner, this revision. `Ok((view, false))`: something had
    /// changed, nothing was chosen, and `view` is what holds now.
    pub fn allow(&self, org: &str, owner: &str, revision: Option<&str>) -> Res<(Option<OrgView>, bool)> {
        let home = self.home()?;
        let now = |k: &Self| k.member_side(org).map_err(|e| e.message());
        let keys = self
            .owner_keys(org, owner)
            .map_err(|e| e.message())?
            .ok_or_else(|| tr!("errors.handover_owner_no_keys"))?;
        match self.host.api(|api| api.handover_allow(org, owner, revision)) {
            Ok(_) => {}
            Err(e) if matches!(e.code(), "owner_changed" | "choice_changed") => return Ok((now(self)?, false)),
            Err(e) => return Err(e.message()),
        }
        let choice = HandoverChoice {
            choice: HandoverDecision::Allow,
            owner: owner.to_string(),
            owner_fingerprint: keys.fingerprint(),
            at: now_ms(),
        };
        home.set_handover_choice(org, choice).map_err(pass_err)?;
        self.agent.save().map_err(pass_err)?;
        Ok((now(self)?, true))
    }

    /// "Don't give them to anyone": holds from the moment it is saved here, also without the service. `seen`: the view
    /// the person had, for when the service can't be asked now.
    pub fn refuse(&self, org: &str, owner: &str, seen: Option<OrgView>) -> Res<OrgView> {
        let home = self.home()?;
        self.refuse_here(&home, org, owner)?;
        // Before the service forgets them: the vaults whose key another device's handover holds.
        if let Ok(my) = self.host.api(|api| api.my_handover(org)) {
            self.note_new_keys(org, &my);
        }
        let told = self.host.api(|api| api.handover_refuse(org)).is_ok();
        if told {
            self.heard(&home, org);
        }
        match self.member_side(org) {
            Ok(Some(view)) => Ok(view),
            Ok(None) | Err(_) => {
                let mut view = seen.unwrap_or(OrgView {
                    state: State::Refuse,
                    revision: None,
                    owner_id: owner.to_string(),
                    owner: self.name_of(owner, true, None),
                    new_owner: false,
                    account_recovery: false,
                    unsent: true,
                    vaults: Vec::new(),
                });
                view.state = State::Refuse;
                view.new_owner = false;
                view.unsent = !told;
                view.vaults.iter_mut().for_each(|v| v.status = Ready::Stays);
                Ok(view)
            }
        }
    }

    /// The owner's fingerprint for the compare dialog; `None` when it is compared already.
    pub fn compare_owner(&self, org: &str) -> Res<Option<ToCompare>> {
        let home = self.home()?;
        let my = self.host.api(|api| api.my_handover(org)).map_err(|e| e.message())?;
        let keys = self
            .owner_keys(org, &my.owner.account_id)
            .map_err(|e| e.message())?
            .ok_or_else(|| tr!("errors.handover_owner_no_keys"))?;
        Ok(contact_pins::to_compare(&keys, &contact_pins::status_of(&home, &keys)).map(|mut c| {
            c.person = Some(my.owner.email.clone()).filter(|p| !p.is_empty());
            c
        }))
    }

    /// The person compared the owner's fingerprint with them.
    pub fn pin_owner(&self, org: &str, fingerprint: &str) -> Res<Option<OrgView>> {
        let home = self.home()?;
        let my = self.host.api(|api| api.my_handover(org)).map_err(|e| e.message())?;
        let keys = self
            .owner_keys(org, &my.owner.account_id)
            .map_err(|e| e.message())?
            .ok_or_else(|| tr!("errors.handover_owner_no_keys"))?;
        home.pin_contact(keys, PERSONAL_SCOPE, fingerprint).map_err(pass_err)?;
        self.agent.save().map_err(pass_err)?;
        if !my.owner.email.is_empty() {
            self.host.learn_name(&my.owner.account_id, &my.owner.email);
        }
        self.member_side(org).map_err(|e| e.message())
    }

    // ---- Leaving -----------------------------------------------------------------------------------------------------

    /// Leaves `org` if exactly what `shown` says will happen to the vaults only this account manages. The local copies
    /// go with it.
    pub fn leave(&self, org: &str, shown: &Shown) -> Res<Left> {
        let gone = |view: &OrgView, to_owner: Vec<String>, unmanaged: Vec<String>| {
            for s in self.agent.linked_status() {
                let info = s.vault.as_ref().and_then(|r| self.agent.shared_vault(&r.id)).and_then(|v| v.shared_info());
                let listed = self.config(&s.key).and_then(|c| c.org);
                if listed.or(info.and_then(|i| i.org)).as_deref() == Some(org) {
                    crate::vault_files::remove_shared(self.agent, &s.key);
                }
            }
            self.change(|k| k.forget(org));
            Left::Gone { owner: view.owner.clone(), to_owner, unmanaged }
        };
        let view = self
            .member_side(org)
            .map_err(|e| e.message())?
            .ok_or_else(|| tr!("errors.teams_owner_cannot_leave"))?;
        // The service still has another choice than the one that counts: it would act on that one.
        if view.unsent {
            return Err(tr!("errors.handover_leave_nothing_changed"));
        }
        let state = json!(view.state);
        let unseen = |v: &VaultRow| {
            !shown.to_owner.contains(&v.vault_id) && (v.status == Ready::Ready || !shown.stays.contains(&v.vault_id))
        };
        if state != json!(shown.state) || view.owner_id != shown.owner_id || view.vaults.iter().any(unseen) {
            return Ok(Left::Changed(view));
        }
        let (ready, stays): (Vec<&VaultRow>, Vec<&VaultRow>) = view.vaults.iter().partition(|v| v.status == Ready::Ready);
        let failed: Vec<String> =
            stays.iter().filter(|v| !shown.stays.contains(&v.vault_id)).map(|v| v.label.clone()).collect();
        if !failed.is_empty() {
            return Ok(Left::NotReady(view, failed));
        }
        let ids: Vec<String> = ready.iter().filter_map(|v| v.handover.clone()).collect();
        let labels = |rows: &[&VaultRow]| rows.iter().map(|v| v.label.clone()).collect::<Vec<_>>();
        let (to_owner, unmanaged) = (labels(&ready), labels(&stays));
        match self.host.api(|api| api.leave_org_with(org, &ids, !stays.is_empty())) {
            Ok(_) => Ok(gone(&view, to_owner, unmanaged)),
            Err(e) if matches!(e.code(), "handover_changed" | "vaults_unmanaged") => {
                let now = self.member_side(org).map_err(|e| e.message())?;
                Ok(Left::Changed(now.unwrap_or(view)))
            }
            Err(e) if refused(&e) => Err(e.message()),
            // No answer: it may have gone through. The list of Teams tells.
            Err(_) => match self.host.api(|api| api.orgs()) {
                Ok(orgs) if !orgs.organisations.iter().any(|o| o.id == org) => Ok(gone(&view, to_owner, unmanaged)),
                Ok(_) => Err(tr!("errors.handover_leave_nothing_changed")),
                Err(_) => Err(tr!("errors.handover_leave_unknown")),
            },
        }
    }

    // ---- The receiving side ------------------------------------------------------------------------------------------

    fn config(&self, key: &str) -> Option<LinkedVaultConfig> {
        self.agent.linked_configs().into_iter().find(|c| c.key == key && c.webdav.is_some())
    }

    /// The members of a preview as the window shows them, those this account hasn't seen in the vault first.
    fn ask_members(&self, members: &[MemberInfo], not_seen: &[String], pins: &[MemberPin], people: &Directory, me: &str) -> Vec<AskMember> {
        let mut out: Vec<AskMember> = members
            .iter()
            .map(|m| {
                let you = m.account == me;
                // Someone the core says nothing about counts as not compared.
                let pin = pins.iter().find(|p| p.account == m.account).map_or(contact_pins::NOT_VERIFIED, |p| {
                    contact_pins::status_words(&p.status).0
                });
                let pin = if you { contact_pins::PINNED } else { pin };
                AskMember {
                    name: self.name_of(&m.account, pin == contact_pins::PINNED, people.get(&m.account).map(String::as_str)),
                    account: m.account.clone(),
                    role: m.role,
                    you,
                    new: not_seen.contains(&m.account),
                    pin,
                    waiting: m.waiting && !m.unsigned_key,
                    unsigned_key: m.unsigned_key,
                }
            })
            .collect();
        out.sort_by_key(|m| (m.you, !m.new, m.name.to_lowercase()));
        out
    }

    /// Looks at one released handover without using it.
    fn look(&self, org: &str, r: &ReleasedHandover, people: &Directory) -> Look {
        let key = key_of_path(&r.vault_path);
        // Not listed yet, or no answer from the file server: nothing is known about the handover.
        let Some(config) = self.config(&key) else { return Look::Later };
        let Some(webdav) = &config.webdav else { return Look::Later };
        let Ok(home) = self.home() else { return Look::Later };
        let file = match shared_file::read(webdav) {
            Ok(file) => file,
            Err(e) => {
                crate::applog::plog!("teams: a handed over vault couldn't be read: {e}");
                return Look::Later;
            }
        };
        self.look_at(org, r, &config, &home, file, people)
    }

    fn look_at(
        &self,
        org: &str,
        r: &ReleasedHandover,
        config: &LinkedVaultConfig,
        home: &Vault,
        file: shared_file::File,
        people: &Directory,
    ) -> Look {
        let copy = self.agent.shared_vault(&r.vault_id);
        let had_copy = copy.is_some();
        let secret = r.release_secret.to_string();
        let p = match home.handover_preview(file.bytes.clone(), r.handover.clone(), secret, &config.account, copy) {
            Ok(p) => p,
            Err(e) if core_error_is(&e, "share.handover_stale") => return Look::Ended("stale"),
            Err(e) if core_error_is(&e, "share.handover_invalid") => return Look::Ended("invalid"),
            Err(e) if core_error_is(&e, "share.handover_not_confirmed") => return Look::NotConfirmed,
            Err(e) if core_error_is(&e, "share.handover_other_list") || core_error_is(&e, "share.handover_overtaken") => {
                return Look::Stuck
            }
            Err(e) => {
                crate::applog::plog!("teams: a handover can't be used now: {}", pass_err(e));
                return Look::Later;
            }
        };
        if p.finished {
            return Look::Finished;
        }
        let pin = p.from_status.as_ref().map_or(contact_pins::NOT_VERIFIED, |s| contact_pins::status_words(s).0);
        let question = Question {
            kind: "handover",
            key: config.key.clone(),
            vault_id: r.vault_id.clone(),
            org: Some(org.to_string()),
            id: Some(r.id.clone()),
            label: r.label.clone(),
            person: self.name_of(&p.from, pin == contact_pins::PINNED, Some(&r.from_email)),
            person_pin: pin,
            had_copy,
            anchored: p.anchored,
            members: self.ask_members(&p.members, &p.not_seen, &p.pins, people, &config.account),
            confirm: p.confirm,
        };
        Look::Ask(Box::new(question), file)
    }

    /// The question for a list that made this account a manager without a handover.
    fn look_without(&self, config: &LinkedVaultConfig, file: &shared_file::File, people: &Directory) -> Result<Question, PassError> {
        let home = self.agent.peek_vault().ok_or(PassError::InvalidPassword)?;
        let status = self.agent.linked_status().into_iter().find(|s| s.key == config.key);
        let vault_id = status.and_then(|s| s.vault).map(|r| r.id);
        let copy = vault_id.as_deref().and_then(|id| self.agent.shared_vault(id));
        let had_copy = copy.is_some();
        let p = home.takeover_preview(file.bytes.clone(), &config.account, copy)?;
        let (pin, _) = contact_pins::status_words(&p.signer_status);
        Ok(Question {
            kind: "takeover",
            key: config.key.clone(),
            vault_id: vault_id.unwrap_or_default(),
            org: config.org.clone(),
            id: None,
            label: config.name.clone(),
            person: self.name_of(&p.signed_by, pin == contact_pins::PINNED, people.get(&p.signed_by).map(String::as_str)),
            person_pin: pin,
            had_copy,
            anchored: p.anchored,
            members: self.ask_members(&p.members, &p.not_seen, &p.pins, people, &config.account),
            confirm: p.confirm,
        })
    }

    /// What was left to this account, and every vault that waits for its answer. `teams`: the ones to ask for
    /// handovers; `unknown`: those whose service didn't answer, about whose vaults nothing is asked now.
    pub fn receiving_side(&self, teams: &[Team], unknown: &[String]) -> Receiving {
        let mut out = Receiving::default();
        let mut unknown = unknown.to_vec();
        for team in teams {
            let released = match self.host.api(|api| api.handovers(&team.id)) {
                Ok(released) => released,
                Err(_) => {
                    unknown.push(team.id.clone());
                    continue;
                }
            };
            if released.handovers.is_empty() && released.unreadable.is_empty() {
                continue;
            }
            let people = self.directory(&team.id).unwrap_or_default();
            for r in &released.handovers {
                let person = || {
                    let pinned = self.agent.peek_vault().is_some_and(|h| h.contact_pin(&r.handover.from, PERSONAL_SCOPE).is_some());
                    self.name_of(&r.handover.from, pinned, Some(&r.from_email))
                };
                let event = |kind| Event {
                    kind,
                    id: r.id.clone(),
                    vault_id: r.vault_id.clone(),
                    label: r.label.clone(),
                    person: person(),
                };
                let stuck = |give_up| Stuck {
                    org: team.id.clone(),
                    id: r.id.clone(),
                    vault_id: r.vault_id.clone(),
                    label: r.label.clone(),
                    person: person(),
                    give_up,
                    unreadable: false,
                };
                match self.look(&team.id, r, &people) {
                    Look::Ask(q, _) => {
                        if !out.questions.iter().any(|o| o.key == q.key) {
                            out.questions.push(*q);
                        }
                    }
                    // One of this account's devices took it over: open it as any vault, and tell the service.
                    Look::Finished => {
                        if self.agent.sync_shared(&key_of_path(&r.vault_path)).is_ok() && self.complete(&team.id, r) {
                            out.events.push(event("installed"));
                        } else {
                            out.stuck.push(stuck(false));
                        }
                    }
                    Look::Ended(result) => match self.host.api(|api| api.handover_result(&team.id, &r.id, result)) {
                        Ok(_) => out.events.push(event("ended")),
                        Err(e) if refused(&e) => {}
                        Err(_) => out.stuck.push(stuck(false)),
                    },
                    // The vault itself is asked about below.
                    Look::NotConfirmed => {}
                    Look::Stuck => out.stuck.push(stuck(true)),
                    Look::Later => out.stuck.push(stuck(false)),
                }
            }
            for u in &released.unreadable {
                out.stuck.push(Stuck {
                    org: team.id.clone(),
                    id: u.id.clone(),
                    vault_id: u.vault_id.clone(),
                    label: u.label.clone(),
                    person: u.from_email.clone(),
                    give_up: true,
                    unreadable: true,
                });
            }
        }
        // A handover that fits comes first; what is still unconfirmed has none.
        let waiting = self.agent.linked_status().into_iter().filter(|s| s.error.as_ref().is_some_and(|e| e.code == "not_confirmed"));
        for status in waiting {
            if out.questions.iter().any(|q| q.key == status.key) {
                continue;
            }
            let Some(config) = self.config(&status.key) else { continue };
            // The cloud's vaults without a known Team too: one of the silent ones may be theirs.
            let silent = match &config.org {
                Some(org) => unknown.contains(org),
                None => !unknown.is_empty() && config.account == self.account,
            };
            if silent {
                continue;
            }
            let Some(webdav) = &config.webdav else { continue };
            let Ok(file) = shared_file::read(webdav) else { continue };
            let people = config.org.as_deref().and_then(|org| self.directory(org)).unwrap_or_default();
            match self.look_without(&config, &file, &people) {
                Ok(q) => out.questions.push(q),
                // Changed meanwhile.
                Err(e) if core_error_is(&e, "share.takeover_not_needed") => {
                    let _ = self.agent.sync_shared(&config.key);
                }
                Err(e) => crate::applog::plog!("teams: {} can't be asked about: {}", config.key, pass_err(e)),
            }
        }
        out
    }

    /// The last steps after a vault was taken over, each of which may be repeated: the service hears of the new key, of
    /// the managers, and that the handover is done.
    fn complete(&self, org: &str, r: &ReleasedHandover) -> bool {
        self.tell_taken(org, &r.vault, &r.vault_id)
            && match self.host.api(|api| api.handover_result(org, &r.id, "ok")) {
                Ok(_) => true,
                Err(e) => refused(&e),
            }
    }

    fn tell_taken(&self, org: &str, id: &str, vault_id: &str) -> bool {
        let Some(m) = self.managed(vault_id) else { return false };
        let list = managers(&m.info);
        let heard = |r: Result<(), ApiError>| match r {
            Ok(()) => true,
            Err(e) => refused(&e),
        };
        heard(self.host.api(|api| api.rotated(org, id)).map(|_| ()))
            && heard(self.host.api(|api| api.put_managers(org, id, m.info.epoch, &list, None)).map(|_| ()))
    }

    /// The person said yes to the question with this `confirm`. Order: open in memory, upload in the place of exactly
    /// the version that was read, then keep it here and remember its list. When somebody saved the vault meanwhile it
    /// starts again from the new file, and asks again only when the list isn't the one that was shown.
    pub fn accept(&self, key: &str, org: Option<&str>, id: Option<&str>, confirm: &str) -> Res<Taken> {
        let home = self.home()?;
        let config = self.config(key).ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let webdav = config.webdav.clone().ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let released = match (org, id) {
            (Some(org), Some(id)) => {
                let all = self.host.api(|api| api.handovers(org)).map_err(|e| e.message())?;
                let found = all.handovers.into_iter().find(|r| r.id == id && key_of_path(&r.vault_path) == key);
                Some((org, found.ok_or_else(|| tr!("errors.handover_gone"))?))
            }
            _ => None,
        };
        let people = org.or(config.org.as_deref()).and_then(|o| self.directory(o)).unwrap_or_default();
        // Edits made here while the vault had its old list go up first, where that still works.
        if self.open_copy(key).is_some_and(|v| v.sync_pending()) {
            let _ = self.agent.sync_shared(key);
        }
        for _ in 0..TRIES {
            let file = shared_file::read(&webdav)?;
            let (question, etag, vault) = match &released {
                Some((org, r)) => match self.look_at(org, r, &config, &home, file, &people) {
                    Look::Ask(q, file) => {
                        if q.confirm != confirm {
                            return Ok(Taken::Ask(q));
                        }
                        let secret = r.release_secret.to_string();
                        let vault = Vault::open_handover(
                            file.bytes,
                            r.handover.clone(),
                            secret,
                            &home,
                            &config.account,
                            self.device,
                            confirm,
                        )
                        .map_err(pass_err)?;
                        (*q, file.etag, vault)
                    }
                    Look::Finished => {
                        self.agent.sync_shared(key).map_err(pass_err)?;
                        self.complete(org, r);
                        let pinned = home.contact_pin(&r.handover.from, PERSONAL_SCOPE).is_some();
                        return Ok(Taken::Done(Event {
                            kind: "installed",
                            id: r.id.clone(),
                            vault_id: r.vault_id.clone(),
                            label: r.label.clone(),
                            person: self.name_of(&r.handover.from, pinned, Some(&r.from_email)),
                        }));
                    }
                    // The next refresh deals with it; nothing is ended because of an answer.
                    Look::Ended(_) | Look::NotConfirmed | Look::Stuck | Look::Later => {
                        return Err(tr!("errors.handover_not_now"))
                    }
                },
                None => {
                    let q = self.look_without(&config, &file, &people).map_err(pass_err)?;
                    if q.confirm != confirm {
                        return Ok(Taken::Ask(Box::new(q)));
                    }
                    let vault = Vault::open_takeover(file.bytes, &home, &config.account, self.device, confirm)
                        .map_err(pass_err)?;
                    (q, file.etag, vault)
                }
            };
            // Not this device's own file: that has parts only this device needs.
            let (bytes, mark) = vault.upload_copy().map_err(pass_err)?;
            if shared_file::replace(&webdav, &bytes, &etag)? == Put::Changed {
                continue;
            }
            vault.mark_uploaded(&mark);
            let vault_id = vault.vault_id();
            self.adopt(&config, &home, vault)?;
            // Members the preview showed as waiting get access now if their app published its keys.
            if let Some(m) = self.managed(&vault_id) {
                let made = ListChange::made(&m.vault, || self.published(&m.vault, key));
                self.tell_no_access(&m.vault, key, made);
            }
            match &released {
                Some((org, r)) => {
                    self.complete(org, r);
                }
                None => self.tell_takeover(config.org.as_deref(), &vault_id),
            }
            return Ok(Taken::Done(Event {
                kind: if question.kind == "handover" { "installed" } else { "opened" },
                id: question.id.unwrap_or_default(),
                vault_id,
                label: question.label,
                person: question.person,
            }));
        }
        Err(tr!("errors.handover_busy"))
    }

    fn open_copy(&self, key: &str) -> Option<Arc<Vault>> {
        let status = self.agent.linked_status().into_iter().find(|s| s.key == key)?;
        self.agent.shared_vault(&status.vault?.id)
    }

    /// Keeps the uploaded vault as this device's copy. Edits that only the open copy has survive: it takes the new list
    /// from the server like any member's app, instead of being replaced.
    fn adopt(&self, config: &LinkedVaultConfig, home: &Vault, vault: Arc<Vault>) -> Res<()> {
        if let Some(old) = self.open_copy(&config.key).filter(|v| v.sync_pending()) {
            home.remember_trust_of(&vault).map_err(pass_err)?;
            self.agent.save().map_err(pass_err)?;
            let synced = self.agent.sync_shared(&config.key);
            if synced.is_ok() {
                return Ok(());
            }
            if old.sync_pending() {
                return synced.map(|_| ()).map_err(pass_err);
            }
        }
        self.agent.add_shared(config.clone(), vault).map_err(pass_err)?;
        // Notes the server's version, so that the next sync finds nothing to do.
        let _ = self.agent.sync_shared(&config.key);
        Ok(())
    }

    /// Without a handover nothing at the service waits for it. A new key it asks for is reported where there is one.
    fn tell_takeover(&self, org: Option<&str>, vault_id: &str) {
        let Some(org) = org else { return };
        let Ok(overview) = self.host.api(|api| api.overview(org)) else { return };
        let entry = overview
            .get("vaults")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|e| e.get("vault_id").and_then(Value::as_str) == Some(vault_id));
        if let Some(id) = entry.and_then(|e| e.get("id")).and_then(Value::as_str) {
            self.tell_taken(org, id, vault_id);
        }
    }
}

/// What a refused `handover_create` means for the vault, the inner `None` for "try again later"; `None`: a failure.
fn why_not_made(e: &PassError) -> Option<Option<Ready>> {
    if core_error_is(e, "share.needs_update") {
        return Some(Some(Ready::OwnerUpdate));
    }
    // The vault gets a new list or key at its next sync, and the handover follows that one.
    core_error_is(e, "share.handover_sync_first").then_some(None)
}

fn row(v: &MyHandoverVault, status: Ready) -> VaultRow {
    let handover = v.handover.as_ref().map(|h| h.id.clone()).filter(|_| status == Ready::Ready);
    VaultRow { vault_id: v.vault_id.clone(), label: v.label.clone(), status, handover }
}

enum Look {
    Ask(Box<Question>, shared_file::File),
    /// Taken over already, by this device or another one.
    Finished,
    /// Final, and the service hears of it: `stale` or `invalid`.
    Ended(&'static str),
    NotConfirmed,
    /// Can't be told from a made-up file: tried again, and the person may give up.
    Stuck,
    Later,
}

fn now_ms() -> i64 {
    crate::vaults::now_ms()
}

// ---- The app ------------------------------------------------------------------------------------------------------------

struct AppHost<'a>(&'a AppHandle);

impl Host for AppHost<'_> {
    fn api<T>(&self, f: impl Fn(&AccountApi<'_>) -> Result<T, ApiError>) -> Result<T, ApiError> {
        crate::account::call_api(self.0, |api, _| f(api)).unwrap_or_else(|m| Err(ApiError::Network(m)))
    }

    fn kept(&self) -> Kept {
        app_state(self.0).settings().teams.map(|t| t.handover).unwrap_or_default()
    }

    fn change(&self, f: impl Fn(&mut Kept)) -> Res<()> {
        app_state(self.0).update_settings(|s| {
            f(&mut s.teams.get_or_insert_with(Default::default).handover);
            Ok(())
        })
    }

    fn known_name(&self, account: &str) -> Option<String> {
        app_state(self.0).settings().teams?.known_people.get(account).cloned()
    }

    fn learn_name(&self, account: &str, name: &str) {
        let _ = app_state(self.0).update_settings(|s| {
            let known = &mut s.teams.get_or_insert_with(Default::default).known_people;
            known.insert(account.to_string(), name.to_string());
            Ok(())
        });
    }

    fn strongest(&self, keys: PublicKeys) -> PublicKeys {
        crate::known_keys::strongest(keys)
    }

    fn published(&self, config: &LinkedVaultConfig, vault: &Vault) -> Vec<PublicKeys> {
        crate::teams_pq::directory(self.0, config, vault)
    }

    fn no_access(&self, left: NoAccess) {
        teams::note_no_access(&left);
    }

    fn key_made(&self, vault_id: &str, key_epoch: u64) {
        let _ = crate::teams_admin::remember_new_key(self.0, vault_id, Some(key_epoch));
    }
}

/// The name of someone whose keys were compared on this PC, also after they left their Team.
pub fn known_name(app: &AppHandle, account: &str) -> Option<String> {
    AppHost(app).known_name(account)
}

/// Keeps the names in an `org_members` answer for the people compared here who don't have one yet. A name the service
/// changes later doesn't replace it.
pub fn learn_names(app: &AppHandle, members: &Value) {
    let host = AppHost(app);
    for m in members.get("members").and_then(Value::as_array).into_iter().flatten() {
        let text = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or_default();
        let (account, email) = (text("account_id"), text("email"));
        if text("pin") == contact_pins::PINNED && !account.is_empty() && !email.is_empty() && host.known_name(account).is_none() {
            host.learn_name(account, email);
        }
    }
}

/// What this session knows, for the window.
#[derive(Default)]
struct Live {
    account: String,
    orgs: BTreeMap<String, OrgView>,
    /// Teams whose service has the feature.
    teams: BTreeSet<String>,
    receiving: Receiving,
    early: BTreeMap<String, Vec<Early>>,
    unmanaged: BTreeMap<String, Vec<String>>,
    reports: Reports,
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);
/// One change at a time: a refresh and a command never prepare, withdraw or take over side by side.
static ONE: Mutex<()> = Mutex::new(());

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Keeps handovers still while a command changes a members list.
pub(crate) fn hold() -> MutexGuard<'static, ()> {
    guard(&ONE)
}

/// This account's own part of [`LIVE`]; another account starts empty.
fn live<T>(account: &str, f: impl FnOnce(&mut Live) -> T) -> T {
    let mut slot = guard(&LIVE);
    let live = slot.get_or_insert_with(Live::default);
    if live.account != account {
        *live = Live { account: account.to_string(), ..Default::default() };
    }
    f(live)
}

fn feature(overview: &Value) -> bool {
    overview.pointer("/features/vault_handover").and_then(Value::as_bool) == Some(true)
}

/// After a refresh synced the shared vaults ([`crate::teams_vaults::refresh`]).
pub fn run(app: &AppHandle, agent: &Agent) {
    if crate::app_versions::blocked() || agent.is_locked() {
        return;
    }
    let _one = guard(&ONE);
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    let settings = app_state(app).settings();
    let orgs = settings.teams.map(|t| t.orgs).unwrap_or_default();
    let device = settings.device_id;
    let host = AppHost(app);
    let keeper = Keeper { host: &host, agent, account: &account, device: &device };
    let mut asked = Vec::new();
    let mut unknown = Vec::new();
    live(&account, |l| {
        let here = |id: &String| orgs.iter().any(|o| o.id == *id);
        l.orgs.retain(|id, _| here(id));
        l.teams.retain(here);
        l.early.retain(|id, _| here(id));
        l.unmanaged.retain(|id, _| here(id));
    });
    for org in orgs.iter().filter(|o| o.kind == "team") {
        let overview = match host.api(|api| api.overview(&org.id)) {
            Ok(o) => o,
            Err(_) => {
                unknown.push(org.id.clone());
                continue;
            }
        };
        if !feature(&overview) {
            live(&account, |l| {
                l.orgs.remove(&org.id);
                l.teams.remove(&org.id);
                l.early.remove(&org.id);
                l.unmanaged.remove(&org.id);
            });
            continue;
        }
        let mut reports = live(&account, |l| std::mem::take(&mut l.reports));
        keeper.report_managers(&org.id, &overview, &mut reports);
        let owner = org.role == "owner";
        let view = if owner { Ok(None) } else { keeper.member_side(&org.id) };
        keeper.finish_new_keys(&org.id);
        let early = keeper.early(&org.id, &overview);
        let unmanaged = unmanaged(&overview);
        live(&account, |l| {
            l.reports = reports;
            l.teams.insert(org.id.clone());
            match view {
                Ok(Some(view)) => {
                    l.orgs.insert(org.id.clone(), view);
                }
                Ok(None) => {
                    l.orgs.remove(&org.id);
                }
                Err(_) => {}
            }
            l.early.insert(org.id.clone(), early);
            l.unmanaged.insert(org.id.clone(), unmanaged);
        });
        asked.push(Team { id: org.id.clone(), owner });
    }
    let mut now = keeper.receiving_side(&asked, &unknown);
    live(&account, |l| {
        // A Team that didn't answer keeps what was known about it.
        let silent = |org: Option<&String>| org.is_some_and(|o| unknown.contains(o));
        for q in l.receiving.questions.drain(..).filter(|q| silent(q.org.as_ref())) {
            if !now.questions.iter().any(|n| n.key == q.key) {
                now.questions.push(q);
            }
        }
        now.stuck.extend(l.receiving.stuck.drain(..).filter(|s| silent(Some(&s.org))));
        for e in l.receiving.events.drain(..) {
            if !now.events.iter().any(|n| n.id == e.id && n.vault_id == e.vault_id) {
                now.events.push(e);
            }
        }
        l.receiving = now;
    });
}

fn unmanaged(overview: &Value) -> Vec<String> {
    let vaults = overview.get("vaults").and_then(Value::as_array);
    vaults
        .into_iter()
        .flatten()
        .filter(|v| v.get("unmanaged").and_then(Value::as_bool) == Some(true))
        .filter_map(|v| v.get("vault_id").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

/// A shared vault's list changed here, so what is prepared for it is out of date: again soon, in the background.
pub fn keep_soon(app: &AppHandle) {
    static WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering;
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    if live(&account, |l| l.teams.is_empty()) || WAITING.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    let _ = std::thread::Builder::new().name("pass-handover".into()).spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(2));
        WAITING.store(false, Ordering::SeqCst);
        if let Some(agent) = app_state(&app).agent() {
            run(&app, &agent);
            teams::emit_changed(&app);
        }
    });
}

/// `handover` of the Teams overview.
pub fn overview_json(app: &AppHandle) -> Value {
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    let host = AppHost(app);
    live(&account, |l| {
        let early: Vec<Value> = l
            .early
            .iter()
            .flat_map(|(org, list)| list.iter().map(move |e| (org, e)))
            .map(|(org, e)| {
                let owner = host.known_name(&e.owner).or_else(|| l.orgs.get(org).map(|v| v.owner.clone()));
                json!({ "org": org, "vault_id": e.vault_id, "label": e.label, "owner": owner.unwrap_or_else(|| e.owner.clone()) })
            })
            .collect();
        json!({
            "teams": l.teams,
            "orgs": l.orgs,
            "questions": l.receiving.questions,
            "stuck": l.receiving.stuck,
            "events": l.receiving.events,
            "early": early,
            "unmanaged": l.unmanaged.values().flatten().collect::<Vec<_>>(),
        })
    })
}

/// "Dismiss" on the notices.
pub fn clear_events() {
    if let Some(l) = guard(&LIVE).as_mut() {
        l.receiving.events.clear();
    }
}

/// Runs `f` for the signed-in account, alone.
fn with_keeper<T>(app: &AppHandle, f: impl FnOnce(&Keeper<'_, AppHost<'_>>) -> Res<T>) -> Res<T> {
    let agent = agent_of(app)?;
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    let device = app_state(app).settings().device_id;
    let host = AppHost(app);
    let _one = guard(&ONE);
    f(&Keeper { host: &host, agent: &agent, account: &account, device: &device })
}

/// Whether this Team's service hands vaults over. Asked now when no refresh said so yet: "it didn't answer" must not
/// look like an older service, whose Teams are left the old way.
fn hands_over(app: &AppHandle, org: &str) -> Res<bool> {
    let cached = teams::cached_org(app, org).ok_or_else(|| tr!("errors.teams_not_in_org"))?;
    if cached.kind != "team" {
        return Ok(false);
    }
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    if live(&account, |l| l.teams.contains(org)) {
        return Ok(true);
    }
    let there = feature(&crate::account::with_api(app, |api, _| api.overview(org))?);
    if there {
        live(&account, |l| l.teams.insert(org.to_string()));
    }
    Ok(there)
}

fn has_choice(app: &AppHandle, org: &str) -> Res<()> {
    let owner = teams::cached_org(app, org).is_some_and(|o| o.role == "owner");
    if !owner && hands_over(app, org)? {
        Ok(())
    } else {
        Err(tr!("errors.teams_not_allowed"))
    }
}

fn keep_view(app: &AppHandle, org: &str, view: Option<&OrgView>) {
    let account = crate::account::signed_in(app).map(|a| a.id).unwrap_or_default();
    live(&account, |l| match view {
        Some(view) => {
            l.orgs.insert(org.to_string(), view.clone());
        }
        None => {
            l.orgs.remove(org);
        }
    });
    teams::emit_changed(app);
}

/// The choice in a Team as it is now, for its page. Null: an older service, a Family, or the owner.
#[tauri::command]
pub async fn handover_state(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        if !hands_over(&app, &org)? {
            return Ok(Value::Null);
        }
        let view = with_keeper(&app, |k| k.member_side(&org).map_err(|e| e.message()))?;
        keep_view(&app, &org, view.as_ref());
        Ok(json!(view))
    })
    .await
}

/// What the person chose: `allow` for `owner_id` in the place of `revision`, or `refuse`. `{ view, saved }`; `saved` is
/// false when the owner or the choice had changed meanwhile, and the window asks again with `view`.
#[tauri::command]
pub async fn handover_choose(app: AppHandle, org: String, choice: String, owner_id: String, revision: Option<String>) -> Res<Value> {
    blocking(move || {
        has_choice(&app, &org)?;
        let account = crate::account::signed_in(&app).map(|a| a.id).unwrap_or_default();
        let seen = live(&account, |l| l.orgs.get(&org).cloned());
        let (view, saved) = with_keeper(&app, |k| match choice.as_str() {
            "allow" => k.allow(&org, &owner_id, revision.as_deref()),
            "refuse" => k.refuse(&org, &owner_id, seen).map(|v| (Some(v), true)),
            _ => Err(tr!("errors.teams_unexpected_answer")),
        })?;
        keep_view(&app, &org, view.as_ref());
        Ok(json!({ "view": view, "saved": saved }))
    })
    .await
}

/// The Team owner's fingerprint to compare: `{ account, fingerprint, status, ... }`, null when it is compared.
#[tauri::command]
pub async fn handover_owner_keys(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        has_choice(&app, &org)?;
        with_keeper(&app, |k| k.compare_owner(&org)).map(|c| json!(c))
    })
    .await
}

#[tauri::command]
pub async fn handover_owner_pin(app: AppHandle, org: String, fingerprint: String) -> Res<Value> {
    blocking(move || {
        has_choice(&app, &org)?;
        let view = with_keeper(&app, |k| k.pin_owner(&org, &fingerprint))?;
        keep_view(&app, &org, view.as_ref());
        Ok(json!(view))
    })
    .await
}

/// Leaves a Team after the person saw what happens to the vaults only they manage: `{ left: true, owner, to_owner,
/// unmanaged }`, or `{ left: false, view, failed }` with nothing done.
#[tauri::command]
pub async fn handover_leave(app: AppHandle, org: String, shown: Shown) -> Res<Value> {
    blocking(move || {
        has_choice(&app, &org)?;
        let left = with_keeper(&app, |k| k.leave(&org, &shown))?;
        Ok(match left {
            Left::Gone { owner, to_owner, unmanaged } => {
                crate::teams_vaults::refresh_soon(&app);
                json!({ "left": true, "owner": owner, "to_owner": to_owner, "unmanaged": unmanaged })
            }
            Left::Changed(view) => {
                keep_view(&app, &org, Some(&view));
                json!({ "left": false, "view": view, "failed": [] })
            }
            Left::NotReady(view, failed) => {
                keep_view(&app, &org, Some(&view));
                json!({ "left": false, "view": view, "failed": failed })
            }
        })
    })
    .await
}

/// What a removal would do to the vaults only `member` manages, by name. Null: an older service, or a Family.
#[tauri::command]
pub async fn org_departure(app: AppHandle, org: String, member: String) -> Res<Value> {
    blocking(move || {
        if !hands_over(&app, &org)? {
            return Ok(Value::Null);
        }
        crate::account::with_api(&app, |api, _| api.departure(&org, &member)).map(|d| json!(d))
    })
    .await
}

/// The person said yes to a question: `{ done: event }`, or `{ question }` when the list isn't the one they saw.
#[tauri::command]
pub async fn handover_accept(app: AppHandle, key: String, org: Option<String>, id: Option<String>, confirm: String) -> Res<Value> {
    blocking(move || {
        let account = crate::account::signed_in(&app).map(|a| a.id).unwrap_or_default();
        let taken = with_keeper(&app, |k| k.accept(&key, org.as_deref(), id.as_deref(), &confirm));
        crate::teams_vaults::refresh_soon(&app);
        let answer = live(&account, |l| {
            let questions = &mut l.receiving.questions;
            questions.retain(|q| q.key != key || taken.is_err());
            Ok(match taken? {
                Taken::Done(event) => {
                    if event.kind == "installed" {
                        l.receiving.events.push(event.clone());
                    }
                    json!({ "done": event })
                }
                Taken::Ask(q) => {
                    questions.push((*q).clone());
                    json!({ "question": q })
                }
            })
        });
        teams::emit_changed(&app);
        answer
    })
    .await
}

/// The person gives a handover up for good. The service wants a recent sign-in for it.
#[tauri::command]
pub async fn handover_dismiss(app: AppHandle, org: String, id: String) -> Res<Value> {
    blocking(move || {
        crate::account::with_api(&app, |api, _| api.handover_result(&org, &id, "dismissed"))?;
        let account = crate::account::signed_in(&app).map(|a| a.id).unwrap_or_default();
        live(&account, |l| {
            l.receiving.stuck.retain(|s| s.id != id);
            l.receiving.questions.retain(|q| q.id.as_deref() != Some(id.as_str()));
        });
        crate::teams_vaults::refresh_soon(&app);
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
#[path = "teams_handover_tests.rs"]
mod tests;
