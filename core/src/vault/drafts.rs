//! The home vault's side of [`crate::drafts`]: unsaved edits and recently generated passwords live
//! in memory with the open vault and in a file of their own, never in the vault file. Nothing here
//! marks the vault dirty, moves an item's version or starts a sync.

use std::collections::HashMap;
use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

use super::{Inner, Vault};
use crate::clock::now_ms;
use crate::crypto::Key;
use crate::drafts::{
    gone, Draft, DraftInput, DraftSummary, DraftsFile, Generated, GeneratedSaved, GeneratedSource,
    StoredDraft,
};
use crate::i18n::tr;
use crate::{MemberRole, PassError, Result};

/// What a draft's vault says about its item.
enum Target {
    /// In the vault: its title and version.
    Item { title: String, updated_at: i64 },
    /// In the trash, or not in this copy of the vault (an older one): the draft waits.
    Away,
    /// Deleted for good.
    Gone,
}

impl Inner {
    /// Drafts and generated passwords belong to a home vault: a shared vault's key is known to
    /// others, and a vault opened for viewing is somebody else's.
    fn check_home(&self) -> Result<()> {
        if self.shared.is_some() || self.read_only {
            return Err(PassError::InvalidInput(tr!("drafts.not_home")));
        }
        Ok(())
    }

    /// Whether edits of this vault's items may be kept: they may be made here, and the secrets
    /// among them may be seen.
    fn check_draftable(&self) -> Result<()> {
        self.check_writable()?;
        if !self.can_reveal() {
            return Err(PassError::InvalidInput(tr!("share.fill_only")));
        }
        Ok(())
    }

    /// The account's role here no longer allows drafts. `false` for a copy that says nothing about
    /// it (opened for viewing, an older copy, no role known).
    fn draft_right_lost(&self) -> bool {
        !self.read_only
            && !self.is_old_copy()
            && self
                .shared
                .as_ref()
                .and_then(|s| s.role())
                .is_some_and(|r: MemberRole| !r.can_edit() || !r.can_reveal())
    }

    /// The vault id, its key and its earlier keys, for the drafts file.
    fn drafts_keys(&self) -> (String, Key, Vec<Key>) {
        let earlier = self.previous_keys.iter().map(|(k, _)| k.clone());
        (self.vault_id.clone(), self.vk.clone(), earlier.collect())
    }

    fn draft_target(&self, item_id: &str) -> Target {
        let Some(record) = self.records.get(item_id) else {
            return Target::Away;
        };
        match &record.item {
            Some(i) if i.is_trashed() => Target::Away,
            Some(i) => Target::Item {
                title: i.title.clone(),
                updated_at: i.updated_at,
            },
            None => Target::Gone,
        }
    }
}

fn summary(d: &StoredDraft, item: Option<(&str, i64)>) -> DraftSummary {
    DraftSummary {
        id: d.id.clone(),
        vault_id: d.vault_id.clone(),
        item_id: d.item_id.clone(),
        kind: d.kind.clone(),
        title: d.title.clone(),
        item_title: item.map_or_else(String::new, |(title, _)| title.to_string()),
        changed_at: d.changed_at,
        base_changed: item.is_some_and(|(_, updated_at)| updated_at != d.base_updated_at),
    }
}

/// `vault` below is always the vault the draft's item is in: the home vault itself or an open
/// shared vault. The two vaults' locks are never held together.
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// Hands in the stored file right after the unlock (`None`: there is none). `false`: it can't
    /// be read (damaged, another vault's, a key this vault never had, a newer format): set it aside
    /// and go on. Then ask [`Vault::drafts_file`]: a file sealed with an earlier vault key is sealed
    /// again at once.
    pub fn drafts_load(&self, file: Option<Vec<u8>>) -> bool {
        self.drafts_load_at(file, now_ms())
    }

    /// A file that was set aside, tried once after [`Vault::drafts_load`] of each unlock: a key that
    /// was missing may be here now. `true`: what it had and this vault didn't is taken over. Store
    /// [`Vault::drafts_file`], then delete it.
    pub fn drafts_recover(&self, file: Vec<u8>) -> bool {
        self.drafts_recover_at(&file, now_ms())
    }

    /// `vault_file` was just stored as this vault's file. After a new master password the drafts stay
    /// sealed with the earlier key until this is called with a file that has the new one, so a vault
    /// file that couldn't be stored never leaves drafts nobody can open. Then ask
    /// [`Vault::drafts_file`]. Without the call the next unlock seals them again.
    pub fn drafts_vault_saved(&self, vault_file: Vec<u8>) {
        if !self.drafts_await_vault() {
            return;
        }
        let Ok(parsed) = super::parse_file(&vault_file) else {
            return;
        };
        let mut inner = self.lock();
        if parsed.vault_id == inner.vault_id && super::check_key(&parsed, &inner.vk).is_ok() {
            inner.drafts.vault_stored();
        }
    }

    /// The file to store, `None` if the stored one is current or [`Vault::drafts_load`] was not
    /// called yet. Ask after every call that changes something, after a vault file with a new master
    /// password was stored ([`Vault::drafts_vault_saved`]) and before a lock. Without
    /// [`Vault::drafts_stored`] the next call gives it again.
    pub fn drafts_file(&self) -> Result<Option<DraftsFile>> {
        self.drafts_file_at(now_ms())
    }

    /// The bytes of `mark` ([`DraftsFile::mark`]) are stored (or the file is deleted).
    pub fn drafts_stored(&self, mark: u64) {
        self.lock().drafts.stored(mark);
    }

    /// Forgets every draft and generated password in memory. The host deletes the file.
    pub fn drafts_reset(&self) {
        self.lock().drafts.reset();
    }

    /// Keeps what an editor changed, in place of the item's earlier draft (of a new item: the draft with
    /// its id, also when it is to be saved in another vault now). The draft's id, or `None` if nothing
    /// differs from the loaded form (an earlier draft is then gone). Refused for a vault this account
    /// may not edit or whose secrets it may not see. One more than [`crate::MAX_DRAFTS`] drops the
    /// oldest without a word.
    pub fn draft_put(&self, vault: Arc<Vault>, draft: DraftInput) -> Result<Option<String>> {
        self.draft_put_at(&vault, draft, now_ms())
    }

    /// The drafts of `vault`'s items, newest first. Deletes those whose item is deleted for good
    /// or whose vault the account may no longer edit; one of an item in the trash is left out.
    pub fn drafts_of(&self, vault: Arc<Vault>) -> Vec<DraftSummary> {
        self.drafts_of_at(&vault, now_ms())
    }

    /// Deletes the drafts of every shared vault not in `vault_ids`. Only with a list the account
    /// service really answered: never when offline, signed out or after a failed request.
    pub fn drafts_keep_vaults(&self, vault_ids: Vec<String>) {
        let mut inner = self.lock();
        let home = inner.vault_id.clone();
        inner
            .drafts
            .retain_drafts(|d| d.vault_id == home || vault_ids.contains(&d.vault_id));
    }

    /// Deletes the drafts of a shared vault the account left or that was deleted.
    pub fn drafts_drop_vault(&self, vault_id: String) {
        self.lock()
            .drafts
            .retain_drafts(|d| d.vault_id != vault_id);
    }

    /// A draft with its values. `NotFound` if it is gone or its item can't be edited now. The values
    /// are secrets: ask the user first where the app would before it opens the item's editor.
    pub fn draft_open(&self, vault: Arc<Vault>, id: String) -> Result<Draft> {
        self.draft_open_at(&vault, &id, now_ms())
    }

    /// Deletes a draft: discarded, or its edit was saved. An unknown id is fine.
    pub fn draft_discard(&self, id: String) {
        self.lock().drafts.discard(&id);
    }

    /// Records a generated password that was copied or filled (not one that was only shown).
    /// `site`: the page's host name or empty, only from the address the browser gives for the tab, never
    /// from the page. Apps show it as reported by the browser. `false`: not recorded (a PIN, empty, too long, or
    /// not a home vault). Never for a master password or a recovery code.
    pub fn generated_record(
        &self,
        password: String,
        source: GeneratedSource,
        site: String,
    ) -> bool {
        self.generated_record_at(&Zeroizing::new(password), source, &site, now_ms())
    }

    /// The recently generated passwords, newest first, without the passwords.
    pub fn generated_list(&self) -> Vec<Generated> {
        self.generated_list_at(now_ms())
    }

    /// Which of them an item of `vault` has (its password, an earlier one, or another secret
    /// field). Nothing for a vault whose secrets the account may not see.
    pub fn generated_saved(&self, vault: Arc<Vault>) -> Vec<GeneratedSaved> {
        let mut ids: HashMap<String, String> = {
            let inner = self.lock();
            let known = inner.drafts.generated.iter();
            known
                .map(|g| (g.password.clone(), g.id.clone()))
                .collect()
        };
        let inner = vault.lock();
        let mut out = Vec::new();
        if ids.is_empty() || !inner.can_reveal() {
            return out;
        }
        let live = || {
            let items = inner.records.values().filter_map(|r| r.item.as_ref());
            items.filter(|i| !i.is_trashed())
        };
        let mut found = |item: &crate::Item, value: &str| {
            if let Some((mut password, id)) = ids.remove_entry(value) {
                password.zeroize();
                out.push(GeneratedSaved {
                    id,
                    vault_id: inner.vault_id.clone(),
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                });
            }
        };
        // Current values first: an item that has it now is a better answer than one that had it.
        for item in live() {
            found(item, &item.password);
            for f in &item.fields {
                found(item, &f.value);
            }
            for f in crate::fields::item_named_fields(item) {
                if f.secret {
                    found(item, &f.value);
                }
            }
        }
        for item in live() {
            for old in &item.password_history {
                found(item, &old.password);
            }
        }
        for (mut password, _) in ids {
            password.zeroize();
        }
        out
    }

    /// One recently generated password: a reveal like that of an item's password, under the same
    /// rules in the app.
    pub fn generated_password(&self, id: String) -> Result<String> {
        let mut inner = self.lock();
        inner.drafts.prune(now_ms());
        let entry = inner.drafts.generated.iter().find(|g| g.id == id);
        entry.map(|g| g.password.clone()).ok_or_else(gone)
    }

    pub fn generated_delete(&self, id: String) {
        self.lock().drafts.delete_generated(&id);
    }

    pub fn generated_clear(&self) {
        self.lock().drafts.clear_generated();
    }
}

impl Vault {
    pub(crate) fn drafts_load_at(&self, file: Option<Vec<u8>>, now: i64) -> bool {
        let mut inner = self.lock();
        if inner.check_home().is_err() {
            return file.is_none();
        }
        let (vault_id, key, earlier) = inner.drafts_keys();
        inner
            .drafts
            .load(file.as_deref(), &vault_id, &key, &earlier, now)
    }

    pub(crate) fn drafts_recover_at(&self, file: &[u8], now: i64) -> bool {
        let mut inner = self.lock();
        if inner.check_home().is_err() {
            return false;
        }
        let (vault_id, key, earlier) = inner.drafts_keys();
        inner.drafts.recover(file, &vault_id, &key, &earlier, now)
    }

    /// Whether [`Vault::drafts_vault_saved`] has something to do.
    pub fn drafts_await_vault(&self) -> bool {
        self.lock().drafts.awaits_vault()
    }

    pub(crate) fn drafts_file_at(&self, now: i64) -> Result<Option<DraftsFile>> {
        let mut inner = self.lock();
        inner.check_home()?;
        let (vault_id, key) = (inner.vault_id.clone(), inner.vk.clone());
        inner.drafts.file(&vault_id, &key, now)
    }

    pub(crate) fn draft_put_at(
        &self,
        vault: &Vault,
        mut draft: DraftInput,
        now: i64,
    ) -> Result<Option<String>> {
        let home = {
            let inner = self.lock();
            inner.check_home()?;
            inner.vault_id.clone()
        };
        if draft.vault_id.is_empty() {
            draft.vault_id = home;
        }
        {
            let target = vault.lock();
            if target.vault_id != draft.vault_id {
                return Err(PassError::InvalidInput(tr!("drafts.invalid")));
            }
            target.check_draftable()?;
            if !draft.item_id.is_empty()
                && !matches!(target.draft_target(&draft.item_id), Target::Item { .. })
            {
                return Err(PassError::NotFound(tr!("vault.no_item")));
            }
        }
        let mut inner = self.lock();
        inner.drafts.prune(now);
        inner.drafts.put(draft, now)
    }

    pub(crate) fn drafts_of_at(&self, vault: &Vault, now: i64) -> Vec<DraftSummary> {
        let vault_id = vault.vault_id();
        let drafts: Vec<(String, String)> = {
            let mut inner = self.lock();
            inner.drafts.prune(now);
            let of = inner.drafts.drafts.iter().filter(|d| d.vault_id == vault_id);
            of.map(|d| (d.id.clone(), d.item_id.clone())).collect()
        };
        if drafts.is_empty() {
            return Vec::new();
        }
        let (allowed, lost, targets) = {
            let target = vault.lock();
            let items: HashMap<String, Target> = drafts
                .iter()
                .filter(|(_, item_id)| !item_id.is_empty())
                .map(|(_, item_id)| (item_id.clone(), target.draft_target(item_id)))
                .collect();
            (
                target.check_draftable().is_ok(),
                target.draft_right_lost(),
                items,
            )
        };
        let mut inner = self.lock();
        if lost {
            inner.drafts.retain_drafts(|d| d.vault_id != vault_id);
        }
        if !allowed {
            return Vec::new();
        }
        inner.drafts.retain_drafts(|d| {
            d.vault_id != vault_id || !matches!(targets.get(&d.item_id), Some(Target::Gone))
        });
        let of = inner.drafts.drafts.iter().filter(|d| d.vault_id == vault_id);
        of.filter_map(|d| match targets.get(&d.item_id) {
            Some(Target::Item { title, updated_at }) => Some(summary(d, Some((title, *updated_at)))),
            None if d.item_id.is_empty() => Some(summary(d, None)),
            _ => None,
        })
        .collect()
    }

    pub(crate) fn draft_open_at(&self, vault: &Vault, id: &str, now: i64) -> Result<Draft> {
        let summary = self
            .drafts_of_at(vault, now)
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(gone)?;
        let inner = self.lock();
        let d = inner
            .drafts
            .drafts
            .iter()
            .find(|d| d.id == id)
            .ok_or_else(gone)?;
        Ok(Draft {
            summary,
            base_updated_at: d.base_updated_at,
            base_json: d.base.clone(),
            mine_json: d.mine.clone(),
        })
    }

    /// [`Vault::generated_record`] for a use at `now` (Unix ms), a while ago: the password was copied
    /// while the vault was locked.
    pub fn generated_record_at(
        &self,
        password: &str,
        source: GeneratedSource,
        site: &str,
        now: i64,
    ) -> bool {
        let mut inner = self.lock();
        if inner.check_home().is_err() {
            return false;
        }
        inner.drafts.prune(now);
        inner.drafts.record(password, source, site, now)
    }

    pub(crate) fn generated_list_at(&self, now: i64) -> Vec<Generated> {
        let mut inner = self.lock();
        inner.drafts.prune(now);
        let all = inner.drafts.generated.iter();
        all.map(|g| Generated {
            id: g.id.clone(),
            at: g.at,
            length: g.password.chars().count() as u32,
            source: g.source,
            site: g.site.clone(),
        })
        .collect()
    }
}

#[cfg(test)]
#[path = "drafts_tests.rs"]
mod tests;
