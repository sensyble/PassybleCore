//! Edits that land on a vault after it was locked.
//!
//! A request holds its vault while the user is asked to confirm it. If the vault locks meanwhile
//! (Lock, Win+L, another unlock), the confirmed edit changes a vault the agent no longer saves. The
//! agent remembers the vaults a saving lock closed, weakly, and writes such an edit with the
//! request's own [`Agent::save`]. Nothing is kept alive for it: once no request holds a vault it is
//! gone.

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use pass_core::{PassError, Vault};

use super::{Agent, HomeFile, State};

/// A vault a lock closed, and its file.
pub(super) struct Retired {
    vault: Weak<Vault>,
    path: PathBuf,
    /// A shared vault's local copy (`linked.rs`), not the home vault.
    shared: bool,
}

impl Retired {
    pub(super) fn shared(vault: &Arc<Vault>, path: PathBuf) -> Retired {
        Retired {
            vault: Arc::downgrade(vault),
            path,
            shared: true,
        }
    }
}

impl Agent {
    /// Remembers the home vault about to be closed or replaced.
    pub(super) fn retire_home(&self, state: &mut State) {
        state.retired.retain(|r| r.vault.strong_count() > 0);
        if let Some(vault) = &state.vault {
            let vault = Arc::downgrade(vault);
            let path = self.cfg().vault_path.clone();
            state.retired.push(Retired {
                vault,
                path,
                shared: false,
            });
        }
    }

    /// Remembers every open vault, about to be closed. Call after they were saved.
    pub(super) fn retire_open(&self, state: &mut State) {
        self.retire_home(state);
        let shared: Vec<Retired> = state.linked.open_files().collect();
        state.retired.extend(shared);
    }

    /// Saves the edits that landed on closed vaults. Call without any lock.
    pub(super) fn save_retired(&self) -> Result<(), PassError> {
        let late: Vec<(Arc<Vault>, PathBuf, bool)> = {
            let mut state = self.state();
            state.retired.retain(|r| r.vault.strong_count() > 0);
            state
                .retired
                .iter()
                .filter_map(|r| Some((r.vault.upgrade()?, r.path.clone(), r.shared)))
                .collect()
        };
        let mut result = Ok(());
        for (vault, path, shared) in late {
            if !vault.is_dirty() {
                continue;
            }
            let saved = if shared {
                self.save_retired_shared(&vault, path)
            } else {
                self.save_retired_home(&vault, path)
            };
            result = result.and(saved);
        }
        result
    }

    fn save_retired_home(&self, vault: &Vault, path: PathBuf) -> Result<(), PassError> {
        let _file = self.file_lock();
        // Unlocked again: the open vault takes the edit, so the lists show it.
        if let Some(open) = self.peek_vault() {
            if open.vault_id() == vault.vault_id() {
                let late = vault.save_snapshot()?;
                open.merge_remote(late.bytes)?;
                vault.mark_saved(late.generation);
                return self.save_home(&open);
            }
        }
        if self.store.stamp(&path).is_none() {
            return forgotten();
        }
        // Read again whatever the file holds now, then written over it.
        let mut file = HomeFile {
            path,
            seen: None,
            unsaved: false,
        };
        self.write_home(vault, &mut file)
    }

    fn save_retired_shared(&self, vault: &Vault, path: PathBuf) -> Result<(), PassError> {
        let _one = self.shared_lock();
        if let Some(open) = self.shared_vault(&vault.vault_id()) {
            let late = vault.save_snapshot()?;
            // The open one may have another members list and key by now: then the merge takes no items.
            let merged = open.merge_remote(late.bytes.clone());
            if merged.is_err() || !open.is_on_current_key(late.bytes.clone()) {
                self.take_or_keep(&open, &path, late.bytes)?;
            }
            vault.mark_saved(late.generation);
            return self.write_shared(&path, &open);
        }
        if self.store.stamp(&path).is_none() {
            return forgotten();
        }
        let bytes = self.store.read(&path).map_err(super::io_err)?;
        if let Err(e) = vault.merge_remote(bytes) {
            // Not this one's file any more (removed from the vault meanwhile, say).
            let late = vault.save_snapshot()?;
            self.keep_file(&path, &late.bytes, &vault.vault_id())?;
            vault.mark_saved(late.generation);
            return Err(e);
        }
        self.write_shared(&path, vault)
    }
}

/// The vault was removed from this device after it locked: its file must not come back.
fn forgotten() -> Result<(), PassError> {
    crate::say!("pass-agent: a late change was dropped: its vault file is gone");
    Ok(())
}
