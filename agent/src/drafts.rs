//! Unsaved edits and recently generated passwords on this device ([`AgentConfig::drafts`]): the
//! file, when it is written, and passwords generated while the vault is locked. What is kept, for
//! how long and under which key is pass-core's (`core/src/drafts.rs`).
//!
//! Every change is written before the call answers, so a lock has nothing to wait for. A write that
//! failed is tried again with the next change and before a lock, and never stops a lock.

use pass_core::{Draft, DraftInput, DraftSummary, Generated, GeneratedSaved, GeneratedSource};
use zeroize::Zeroizing;

use super::*;

/// Passwords generated while locked that wait for the next unlock, at most (the oldest go first).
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
}

#[derive(Default)]
pub(super) struct DraftsRuntime {
    /// The vault whose file was read (or that has none), and the file. The path stays with the
    /// vault: a change that ends after a lock still goes to the right place.
    open: Option<(Weak<Vault>, PathBuf)>,
    waiting: Vec<Waiting>,
}

impl DraftsRuntime {
    fn path_of(&self, vault: &Arc<Vault>) -> Option<&Path> {
        self.open
            .as_ref()
            .filter(|(v, _)| std::ptr::eq(v.as_ptr(), Arc::as_ptr(vault)))
            .map(|(_, path)| path.as_path())
    }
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
        for w in waiting {
            if self.since(w.at) < WAITING_KEEP {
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
        let Some(path) = self.cfg().drafts.clone() else {
            return;
        };
        match self.store.read(&path) {
            Ok(bytes) => {
                if !vault.drafts_load(Some(bytes.clone())) {
                    eprintln!("pass-agent: the drafts file could not be read and was set aside");
                    if self.store.write(&aside(&path), &bytes).is_ok() {
                        let _ = self.store.remove(&path);
                    }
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
        rt.open = Some((Arc::downgrade(vault), path));
    }

    /// Writes the drafts file if something changed. `false`: the change is only in memory.
    fn write_drafts(&self, vault: &Arc<Vault>) -> bool {
        // Nothing else is written meanwhile, so an older state never lands on a newer one.
        let mut rt = self.drafts_rt();
        self.read_drafts(&mut rt, vault);
        let Some(path) = rt.path_of(vault) else {
            return false;
        };
        let written = match vault.drafts_file() {
            Ok(None) => return true,
            Ok(Some(file)) => {
                let result = if file.bytes.is_empty() {
                    match self.store.remove(path) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                        _ => Ok(()),
                    }
                } else {
                    self.store.write(path, &file.bytes)
                };
                result.map(|()| vault.drafts_stored(file.mark))
            }
            Err(e) => Err(io::Error::other(e.to_string())),
        };
        if let Err(e) = &written {
            eprintln!("pass-agent: the drafts file could not be written: {e}");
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

    /// Deletes the drafts file and everything it had, with the vault's local data.
    pub fn forget_drafts(&self) {
        let vault = self.peek_vault();
        let mut rt = self.drafts_rt();
        rt.waiting.clear();
        let path = self.cfg().drafts.clone();
        match &vault {
            Some(vault) => vault.drafts_reset(),
            // A change that ends after the lock must not bring the file back.
            None => rt.open = None,
        }
        if let Some(path) = path {
            let _ = self.store.remove(&path);
            let _ = self.store.remove(&aside(&path));
        }
    }

    /// Passwords waiting for the unlock of a vault that isn't this app's any more.
    pub(super) fn drop_waiting_generated(&self) {
        self.drafts_rt().waiting.clear();
    }

    /// The drafts of a shared vault the account left.
    pub(super) fn drop_drafts_of(&self, vault_ids: Vec<String>) {
        if let Some(home) = self.peek_vault() {
            for id in vault_ids {
                home.drafts_drop_vault(id);
            }
            self.write_drafts(&home);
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
        let mut rt = self.drafts_rt();
        let now = self.now();
        rt.waiting
            .retain(|w| now.saturating_duration_since(w.at) < WAITING_KEEP);
        rt.waiting.retain(|w| w.password.as_str() != password);
        rt.waiting.push(Waiting {
            password: Zeroizing::new(password.to_string()),
            source,
            site: site.to_string(),
            at: now,
            unix_ms: self.unix_ms(),
        });
        let excess = rt.waiting.len().saturating_sub(MAX_WAITING);
        rt.waiting.drain(..excess);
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

    pub fn generated_clear(&self) -> Result<(), PassError> {
        let home = self.drafts_home()?;
        home.generated_clear();
        self.write_drafts(&home);
        Ok(())
    }
}
