//! Unsaved edits and recently generated passwords on this device ([`AgentConfig::drafts`]): the
//! file, when it is written, and passwords generated while the vault is locked. What is kept, for
//! how long and under which key is pass-core's (`core/src/drafts.rs`).
//!
//! The file is named after the id in the vault file, not after the app's list entry or the vault's path:
//! those can point at another vault tomorrow.
//!
//! Every change is written before the call answers, so a lock has nothing to wait for. A write that
//! failed is tried again with the next change and before a lock, and never stops a lock.

use pass_core::{Draft, DraftInput, DraftSummary, Generated, GeneratedSaved, GeneratedSource};
use zeroize::Zeroizing;

use super::*;

/// Passwords generated while locked that wait for the next unlock, at most (the oldest go first): this
/// many of the app's and as many of the extension's.
const MAX_WAITING: usize = 5;
/// How long they wait.
const WAITING_KEEP: Duration = Duration::from_secs(12 * 60 * 60);

/// A generated password copied or filled while the vault was locked. In memory only.
struct Waiting {
    password: Zeroizing<String>,
    source: GeneratedSource,
    site: String,
    at: Instant,
    unix_ms: i64,
    /// The vault it was generated for, `None` if its file couldn't be read then.
    vault_id: Option<String>,
}

#[derive(Default)]
pub(super) struct DraftsRuntime {
    /// The vault whose file was read (or that has none), and the file. The path stays with the
    /// vault: a change that ends after a lock still goes to the right place.
    open: Option<(Weak<Vault>, PathBuf)>,
    waiting: Vec<Waiting>,
    /// The set aside file was taken over: it goes once what it had is written.
    recovered: bool,
    /// Shared vaults that went, and the only ones the account still has, as far as the drafts file
    /// doesn't know it yet (it is read at the unlock).
    left: Vec<String>,
    keep: Option<Vec<String>>,
}

impl DraftsRuntime {
    fn path_of(&self, vault: &Arc<Vault>) -> Option<&Path> {
        self.open
            .as_ref()
            .filter(|(v, _)| std::ptr::eq(v.as_ptr(), Arc::as_ptr(vault)))
            .map(|(_, path)| path.as_path())
    }

    /// Deletes the drafts of the shared vaults that went, again at the unlock if `vault`'s file isn't
    /// read yet.
    fn drop_gone(&mut self, vault: &Arc<Vault>) {
        for id in &self.left {
            vault.drafts_drop_vault(id.clone());
        }
        if let Some(keep) = &self.keep {
            vault.drafts_keep_vaults(keep.clone());
        }
        if self.path_of(vault).is_some() {
            self.left.clear();
            self.keep = None;
        }
    }
}

/// Vault `vault_id`'s file in the folder of [`AgentConfig::drafts`].
pub fn drafts_file(dir: &Path, vault_id: &str) -> PathBuf {
    let safe = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    let name: String = vault_id.chars().filter(safe).collect();
    dir.join(format!("{name}.bin"))
}

/// Everything there may be of vault `vault_id` in that folder: the file, the one set aside
/// (`.damaged`) and the temporary files of both.
pub fn drafts_files(dir: &Path, vault_id: &str) -> [PathBuf; 4] {
    let file = drafts_file(dir, vault_id);
    let aside = aside(&file);
    let temp = crate::store::temp_path;
    [temp(&file), temp(&aside), file, aside]
}

/// Where a file that can't be read is put.
fn aside(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".damaged");
    path.with_file_name(name)
}

/// The host of a web page's address, empty for anything else.
pub(crate) fn site_of(url: Option<&str>) -> String {
    url.and_then(|u| url::Url::parse(u).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

impl Agent {
    /// Lock order: taken before `state` and the vaults' own locks, after `file_lock`.
    fn drafts_rt(&self) -> MutexGuard<'_, DraftsRuntime> {
        self.drafts.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn is_open(&self, vault: &Arc<Vault>) -> bool {
        self.state().is_home(vault)
    }

    /// Reads the file of the vault just unlocked, records what was generated while locked, and
    /// seals the file again if an earlier vault key had sealed it.
    pub(super) fn open_drafts(&self) {
        let Some(vault) = self.peek_vault() else {
            return;
        };
        let waiting = {
            let mut rt = self.drafts_rt();
            self.read_drafts(&mut rt, &vault);
            std::mem::take(&mut rt.waiting)
        };
        let id = vault.vault_id();
        for w in waiting {
            let here = w.vault_id.as_ref().is_none_or(|of| *of == id);
            if here && self.since(w.at) < WAITING_KEEP {
                vault.generated_record_at(&w.password, w.source, &w.site, w.unix_ms);
            }
        }
        self.write_drafts(&vault);
    }

    /// Hands the stored file to `vault`, once. A file that can't be read at all (the drive, not its
    /// contents) is tried again later and not replaced until then.
    fn read_drafts(&self, rt: &mut DraftsRuntime, vault: &Arc<Vault>) {
        if rt.path_of(vault).is_some() || !self.is_open(vault) {
            return;
        }
        let Some(dir) = self.cfg().drafts.clone() else {
            return;
        };
        let path = drafts_file(&dir, &vault.vault_id());
        let mut unread = None;
        match self.store.read(&path) {
            Ok(bytes) => {
                if !vault.drafts_load(Some(bytes.clone())) {
                    unread = Some(bytes);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                vault.drafts_load(None);
            }
            Err(e) => {
                eprintln!("pass-agent: the drafts file could not be read: {e}");
                return;
            }
        }
        // One set aside earlier may be readable now (a vault file with its key came back).
        rt.recovered = match self.store.read(&aside(&path)) {
            Ok(bytes) => vault.drafts_recover(bytes),
            Err(_) => false,
        };
        if let Some(bytes) = unread {
            self.set_aside(&dir, &path, &bytes);
            // The place is taken by the newer one.
            rt.recovered = false;
        }
        rt.open = Some((Arc::downgrade(vault), path));
        rt.drop_gone(vault);
    }

    /// Puts a file that can't be read beside `path`. Another vault's (somebody renamed it) isn't
    /// damaged: it goes where that vault looks for it.
    fn set_aside(&self, dir: &Path, path: &Path, bytes: &[u8]) {
        eprintln!("pass-agent: the drafts file could not be read and was set aside");
        let its_own = pass_core::drafts_file_vault(bytes)
            .map(|id| aside(&drafts_file(dir, &id)))
            .filter(|to| !self.store.exists(to));
        let to = its_own.unwrap_or_else(|| aside(path));
        if self.store.write(&to, bytes).is_ok() {
            let _ = self.store.remove(path);
        }
    }

    /// Writes the drafts file if something changed. `false`: the change is only in memory.
    fn write_drafts(&self, vault: &Arc<Vault>) -> bool {
        // Nothing else is written meanwhile, so an older state never lands on a newer one.
        let mut rt = self.drafts_rt();
        self.read_drafts(&mut rt, vault);
        let Some(path) = rt.path_of(vault).map(Path::to_path_buf) else {
            return false;
        };
        let written = match vault.drafts_file() {
            Ok(None) => Ok(()),
            Ok(Some(file)) => {
                let result = if file.bytes.is_empty() {
                    match self.store.remove(&path) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                        _ => Ok(()),
                    }
                } else {
                    self.store.write(&path, &file.bytes)
                };
                result.map(|()| vault.drafts_stored(file.mark))
            }
            Err(e) => Err(io::Error::other(e.to_string())),
        };
        match &written {
            Ok(()) if std::mem::take(&mut rt.recovered) => {
                let _ = self.store.remove(&aside(&path));
            }
            Ok(()) => {}
            Err(e) => eprintln!("pass-agent: the drafts file could not be written: {e}"),
        }
        written.is_ok()
    }

    /// Writes what is not on disk yet: before a lock, and for a host that changed the open vault's
    /// drafts itself.
    pub fn flush_drafts(&self) {
        if let Some(vault) = self.peek_vault() {
            self.write_drafts(&vault);
        }
    }

    /// Deletes vault `vault_id`'s drafts file and everything it had, with the vault's local data. It
    /// need not be the vault that is chosen now.
    pub fn forget_drafts(&self, vault_id: &str) {
        let vault = self.peek_vault().filter(|v| v.vault_id() == vault_id);
        let mut rt = self.drafts_rt();
        rt.waiting
            .retain(|w| w.vault_id.as_deref().is_some_and(|of| of != vault_id));
        if let Some(vault) = &vault {
            vault.drafts_reset();
            rt.recovered = false;
        }
        let Some(dir) = self.cfg().drafts.clone() else {
            return;
        };
        let file = drafts_file(&dir, vault_id);
        // A change that ends after the lock must not bring the file back.
        if vault.is_none() && rt.open.as_ref().is_some_and(|(_, path)| *path == file) {
            rt.open = None;
        }
        for path in drafts_files(&dir, vault_id) {
            let _ = self.store.remove(&path);
        }
    }

    /// What waits for the unlock of a vault that isn't chosen any more.
    pub(super) fn drop_waiting_drafts(&self) {
        let mut rt = self.drafts_rt();
        rt.waiting.clear();
        rt.left.clear();
        rt.keep = None;
    }

    /// The drafts of a shared vault the account left. While locked, or with the file not read yet, they
    /// go at the unlock.
    pub(super) fn drop_drafts_of(&self, vault_ids: Vec<String>) {
        self.shared_gone(|rt| rt.left.extend(vault_ids));
    }

    /// Deletes the drafts of every shared vault that is not among the linked ones
    /// ([`Agent::set_linked_vaults`]), at the next unlock while locked. Only right after the account
    /// service answered completely: never when offline, signed out or after a failed request. Does
    /// nothing while the id of a linked vault isn't known (its file was never here).
    pub fn drafts_keep_linked(&self) {
        if let Some(ids) = self.linked_ids() {
            self.shared_gone(|rt| {
                // One that is back isn't gone.
                rt.left.retain(|id| !ids.contains(id));
                rt.keep = Some(ids);
            });
        }
    }

    fn shared_gone(&self, note: impl FnOnce(&mut DraftsRuntime)) {
        let home = self.peek_vault();
        {
            let mut rt = self.drafts_rt();
            if let Some(home) = &home {
                self.read_drafts(&mut rt, home);
            }
            note(&mut rt);
            if let Some(home) = &home {
                rt.drop_gone(home);
            }
        }
        if let Some(home) = &home {
            self.write_drafts(home);
        }
    }

    /// The unlocked vault, with its file read (again, if that failed before).
    fn drafts_home(&self) -> Result<Arc<Vault>, PassError> {
        let home = self.peek_vault().ok_or(PassError::InvalidPassword)?;
        self.read_drafts(&mut self.drafts_rt(), &home);
        Ok(home)
    }

    /// The open vaults whose items may have drafts, the home vault first, and whether the server
    /// takes changes there now.
    fn draft_vaults(&self) -> Result<Vec<(VaultRef, Arc<Vault>)>, PassError> {
        self.drafts_home()?;
        let opened = self.opened().ok_or(PassError::InvalidPassword)?;
        let mine = opened.0.into_iter();
        Ok(mine
            .filter(|(r, _)| r.kind != VaultKind::Emergency)
            .collect())
    }

    /// Keeps an unsaved edit ([`pass_core::Vault::draft_put`]) and writes it. The draft's id, `None`
    /// if nothing differs. `InvalidPassword` while locked. Counts as activity: somebody is typing.
    pub fn draft_put(&self, draft: DraftInput) -> Result<Option<String>, PassError> {
        let vaults = self.draft_vaults()?;
        let home = vaults[0].1.clone();
        let (vault_ref, vault) = vaults
            .iter()
            .find(|(r, _)| r.id == draft.vault_id || (draft.vault_id.is_empty() && r.home))
            .ok_or_else(|| PassError::NotFound("that vault isn't open".into()))?;
        if !vault_ref.can_edit {
            return Err(PassError::InvalidInput(
                "You can use this vault's logins but not change them".into(),
            ));
        }
        let id = home.draft_put(vault.clone(), draft)?;
        if !self.write_drafts(&home) && !self.is_open(&home) {
            return Err(PassError::InvalidPassword);
        }
        self.note_activity();
        Ok(id)
    }

    /// The drafts of the open vaults, newest first ([`pass_core::Vault::drafts_of`]). Those of a
    /// vault that takes no changes at the moment are left out, not deleted.
    pub fn drafts(&self) -> Result<Vec<DraftSummary>, PassError> {
        let vaults = self.draft_vaults()?;
        let home = &vaults[0].1;
        let mut out = Vec::new();
        for (vault_ref, vault) in &vaults {
            let of = home.drafts_of(vault.clone());
            if vault_ref.can_edit {
                out.extend(of);
            }
        }
        out.sort_by_key(|d| std::cmp::Reverse(d.changed_at));
        self.write_drafts(home);
        Ok(out)
    }

    /// A draft with its values. `NotFound` if it is gone or its vault takes no changes now.
    pub fn draft_open(&self, id: &str) -> Result<Draft, PassError> {
        let listed = self.drafts()?;
        let vaults = self.draft_vaults()?;
        let vault = listed
            .iter()
            .find(|d| d.id == id)
            .and_then(|d| vaults.iter().find(|(r, _)| r.id == d.vault_id))
            .map(|(_, v)| v.clone());
        let home = &vaults[0].1;
        // For an unknown id the core's own error.
        home.draft_open(vault.unwrap_or_else(|| home.clone()), id.to_string())
    }

    /// Deletes a draft: discarded, or its edit was saved.
    pub fn draft_discard(&self, id: &str) -> Result<(), PassError> {
        let home = self.drafts_home()?;
        home.draft_discard(id.to_string());
        self.write_drafts(&home);
        Ok(())
    }

    /// Records a generated password that was just copied or filled. While locked it waits in
    /// memory for the next unlock. `false`: not one to record (a PIN). Never for a master password
    /// or a recovery code.
    pub fn generated_used(
        &self,
        password: &str,
        source: GeneratedSource,
        site: Option<&str>,
    ) -> bool {
        let site = site.unwrap_or_default();
        if let Some(home) = self.peek_vault() {
            let recorded = home.generated_record(password.to_string(), source, site.to_string());
            if !recorded || self.write_drafts(&home) || self.is_open(&home) {
                return recorded;
            }
            // Locked meanwhile, and not on disk.
        }
        if !pass_core::generated_recordable(password) {
            return false;
        }
        let vault_id = self.vault_file_id();
        let mut rt = self.drafts_rt();
        let now = self.now();
        rt.waiting
            .retain(|w| now.saturating_duration_since(w.at) < WAITING_KEEP);
        // The same one again, as in the vault's own list (`insert_generated` in pass-core).
        let same = rt.waiting.iter().position(|w| w.password.as_str() == password);
        let old = same.map(|i| rt.waiting.remove(i));
        let app_used = old.as_ref().filter(|w| !w.source.is_extension());
        let source = match app_used {
            Some(old) if source.is_extension() => old.source,
            _ => source,
        };
        let site = match &old {
            Some(old) if site.is_empty() => old.site.clone(),
            _ => site.to_string(),
        };
        rt.waiting.push(Waiting {
            password: Zeroizing::new(password.to_string()),
            source,
            site,
            at: now,
            unix_ms: self.unix_ms(),
            vault_id,
        });
        // Neither the app's nor the extension's push out the other's.
        let share = |w: &Waiting| w.source.is_extension() == source.is_extension();
        if rt.waiting.iter().filter(|w| share(w)).count() > MAX_WAITING {
            if let Some(oldest) = rt.waiting.iter().position(share) {
                rt.waiting.remove(oldest);
            }
        }
        true
    }

    /// The recently generated passwords, newest first, each with the item that has it. Never the
    /// passwords. `InvalidPassword` while locked, as for the others below.
    pub fn generated_list(&self) -> Result<Vec<(Generated, Option<GeneratedSaved>)>, PassError> {
        let vaults = self.draft_vaults()?;
        let home = &vaults[0].1;
        let list = home.generated_list();
        let mut saved: HashMap<String, GeneratedSaved> = HashMap::new();
        for (vault_ref, vault) in &vaults {
            if vault_ref.can_reveal && saved.len() < list.len() {
                for s in home.generated_saved(vault.clone()) {
                    saved.entry(s.id.clone()).or_insert(s);
                }
            }
        }
        self.write_drafts(home);
        Ok(list
            .into_iter()
            .map(|g| {
                let saved = saved.remove(&g.id);
                (g, saved)
            })
            .collect())
    }

    /// One of them, for "Show" and "Copy": the caller asks the user first where it would for an
    /// item's password.
    pub fn generated_password(&self, id: &str) -> Result<Zeroizing<String>, PassError> {
        let home = self.drafts_home()?;
        self.note_activity();
        home.generated_password(id.to_string()).map(Zeroizing::new)
    }

    pub fn generated_delete(&self, id: &str) -> Result<(), PassError> {
        let home = self.drafts_home()?;
        home.generated_delete(id.to_string());
        self.write_drafts(&home);
        Ok(())
    }

    /// Deletes all of them, and with them a file that was set aside: nobody can say what it has.
    pub fn generated_clear(&self) -> Result<(), PassError> {
        let home = self.drafts_home()?;
        home.generated_clear();
        self.write_drafts(&home);
        let rt = self.drafts_rt();
        if let Some(path) = rt.path_of(&home) {
            let _ = self.store.remove(&aside(path));
        }
        Ok(())
    }
}
