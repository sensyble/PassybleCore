//! Unsaved edits and recently generated passwords (`pass_agent` drafts.rs): the windows' commands,
//! where each vault's sealed file is and when it goes. The window hands over an open editor while it
//! is typed in, so any lock finds it stored.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pass_core::{DraftInput, DraftSummary, GeneratedSource, PassError};
use serde_json::{json, Value};
use tauri::State;

use crate::settings::VaultEntry;
use crate::state::{AppState, VAULT_LOCKED};
use crate::{clipboard, settings};

type Res<T> = Result<T, String>;
type AppState_<'a> = State<'a, Arc<AppState>>;

fn failed(e: PassError) -> String {
    match e {
        PassError::InvalidPassword => VAULT_LOCKED.to_string(),
        e => crate::errors::friendly(e),
    }
}

/// Keeps an unsaved edit; the draft's id, `null` if nothing differs from the loaded form.
#[tauri::command]
pub fn draft_put(state: AppState_<'_>, draft: Value) -> Res<Option<String>> {
    let draft = DraftInput::from_json(draft).map_err(failed)?;
    state.require_agent()?.draft_put(draft).map_err(failed)
}

/// The drafts without their values, newest first.
#[tauri::command]
pub fn drafts_list(state: AppState_<'_>) -> Res<Vec<DraftSummary>> {
    state.require_agent()?.drafts().map_err(failed)
}

/// With its values, for the editor: under the rules of `get_item_for_edit` (only a vault the user may
/// edit and whose secrets they may see), which asks for no confirmation of its own.
#[tauri::command]
pub fn draft_open(state: AppState_<'_>, id: String) -> Res<Value> {
    let agent = state.require_agent()?;
    let draft = agent.draft_open(&id).map_err(failed)?;
    agent.note_activity();
    Ok(draft.to_json())
}

/// Discarded, or its edit was saved.
#[tauri::command]
pub fn draft_discard(state: AppState_<'_>, id: String) -> Res<()> {
    state.require_agent()?.draft_discard(&id).map_err(failed)
}

/// The recently generated passwords without the passwords, newest first, each with the item that
/// has it.
#[tauri::command]
pub fn generated_list(state: AppState_<'_>) -> Res<Vec<Value>> {
    let list = state.require_agent()?.generated_list().map_err(failed)?;
    Ok(list
        .iter()
        .map(|(entry, saved)| entry.to_json(saved.as_ref()))
        .collect())
}

/// One of them, for "Show", as `item_secret` shows an item's.
#[tauri::command]
pub fn generated_password(state: AppState_<'_>, id: String) -> Res<String> {
    let password = state.require_agent()?.generated_password(&id);
    password.map(|p| p.to_string()).map_err(failed)
}

/// Copies one without it passing through the webview.
#[tauri::command]
pub fn generated_copy(state: AppState_<'_>, id: String) -> Res<()> {
    let password = state.require_agent()?.generated_password(&id);
    clipboard::copy_secret(&password.map_err(failed)?)
}

#[tauri::command]
pub fn generated_delete(state: AppState_<'_>, id: String) -> Res<()> {
    state.require_agent()?.generated_delete(&id).map_err(failed)
}

#[tauri::command]
pub fn generated_clear(state: AppState_<'_>) -> Res<()> {
    state.require_agent()?.generated_clear().map_err(failed)
}

/// The generator page's Copy: as `copy_secret`, and kept among the recently generated.
#[tauri::command]
pub fn copy_generated(state: AppState_<'_>, text: String) -> Res<()> {
    clipboard::copy_secret(&text)?;
    record(&state, &text, GeneratedSource::Generator);
    Ok(())
}

/// Records a generated password that was just copied (while locked: at the next unlock).
pub fn record(state: &AppState, password: &str, source: GeneratedSource) {
    if let Some(agent) = state.agent() {
        agent.generated_used(password, source, None);
    }
}

// The files: `%LOCALAPPDATA%\Pass\drafts\<vault id>.bin` (`pass_agent::drafts_files`). The vault id is
// the one in the vault file, not the id of the settings entry: an entry can point at another file later.

/// How long a file that couldn't be read is kept, and what a write that was cut off left behind.
const LEFTOVER_KEEP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub fn dir() -> PathBuf {
    settings::local_dir().join("drafts")
}

/// The ids of the vaults `entry` has or had: the one seen at its last unlock and the one in its file.
fn ids_of(entry: &VaultEntry) -> Vec<String> {
    let in_file = std::fs::read(&entry.path)
        .ok()
        .and_then(|file| pass_agent::vault_id_of(&file));
    let mut ids: Vec<String> = entry.vault_id.clone().into_iter().chain(in_file).collect();
    ids.dedup();
    ids
}

/// Those that no entry in `others` has: the same vault may be listed twice.
fn only_of(entry: &VaultEntry, others: &[VaultEntry]) -> Vec<String> {
    let taken: Vec<String> = others
        .iter()
        .filter(|o| o.id != entry.id)
        .flat_map(ids_of)
        .collect();
    let mut ids = ids_of(entry);
    ids.retain(|id| !taken.contains(id));
    ids
}

fn mark(dir: &Path, vault_id: &str) -> PathBuf {
    pass_agent::drafts_file(dir, vault_id).with_extension("removed")
}

fn remove_in(dir: &Path, vault_id: &str) {
    for path in pass_agent::drafts_files(dir, vault_id) {
        let _ = std::fs::remove_file(path);
    }
    let _ = std::fs::remove_file(mark(dir, vault_id));
}

/// The files of a vault taken off this PC, with its other data here, and what the agent still has of it
/// in memory. Before its vault file is deleted, which names it.
pub fn remove(state: &AppState, entry: &VaultEntry) {
    for id in only_of(entry, &state.settings().vaults) {
        if let Some(agent) = state.agent() {
            agent.forget_drafts(&id);
        }
        remove_in(&dir(), &id);
    }
}

/// A vault taken off the list: its files go after the undo window, or at the next start if Pass
/// exits first ([`sweep`]).
pub fn mark_removed(state: &AppState, entry: &VaultEntry) {
    mark_in(&dir(), &only_of(entry, &state.settings().vaults));
}

fn mark_in(dir: &Path, ids: &[String]) {
    for id in ids {
        if pass_agent::drafts_files(dir, id).iter().any(|p| p.exists()) {
            let _ = std::fs::write(mark(dir, id), b"");
        }
    }
}

pub fn unmark_removed(entry: &VaultEntry) {
    for id in ids_of(entry) {
        let _ = std::fs::remove_file(mark(&dir(), &id));
    }
}

/// Removes the marked files and old leftovers. Never one whose vault is only missing from the list: the
/// settings file may have been reset.
pub fn sweep(listed: &[VaultEntry]) {
    let ids: Vec<String> = listed.iter().flat_map(ids_of).collect();
    sweep_in(&dir(), &ids);
    remove_leftovers();
}

fn sweep_in(dir: &Path, listed: &[String]) {
    for id in crate::undo::removed_marks(dir) {
        let marked = mark(dir, &id);
        if listed.iter().any(|l| mark(dir, l) == marked) {
            let _ = std::fs::remove_file(marked);
        } else {
            remove_in(dir, &id);
        }
    }
}

/// After each unlock and at the start: files set aside as unreadable, and temporary ones, that are old.
pub fn remove_leftovers() {
    delete_in(&dir(), &["damaged", "tmp"], LEFTOVER_KEEP);
}

/// Signed out of the account, here or from another device: nobody will be able to say what an
/// unreadable file has. The readable ones stay with their vault files.
pub fn remove_damaged() {
    delete_in(&dir(), &["damaged"], Duration::ZERO);
}

fn delete_in(dir: &Path, extensions: &[&str], older_than: Duration) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let extension = path.extension().and_then(|e| e.to_str());
        let modified = entry.metadata().and_then(|m| m.modified()).ok();
        let old = modified
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age >= older_than);
        if extension.is_some_and(|e| extensions.contains(&e)) && (old || older_than.is_zero()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty folder that goes with the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("pass-drafts-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Folder(dir)
        }

        fn put(&self, names: &[&str]) {
            for name in names {
                std::fs::write(self.0.join(name), b"x").unwrap();
            }
        }

        fn names(&self) -> Vec<String> {
            let entries = std::fs::read_dir(&self.0).unwrap();
            let mut names: Vec<String> = entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        fn age(&self, name: &str, days: u64) {
            let file = std::fs::File::options().write(true).open(self.0.join(name)).unwrap();
            let at = std::time::SystemTime::now() - Duration::from_secs(days * 24 * 60 * 60);
            file.set_modified(at).unwrap();
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_a_removed_vaults_files_are_swept() {
        let f = Folder::new("sweep");
        // The names the file store and the agent really use.
        f.put(&["kept.bin", "kept.vault.tmp", "back.bin", "back.removed"]);
        f.put(&["gone.bin", "gone.bin.damaged", "gone.vault.tmp", "gone.bin.vault.tmp", "gone.removed"]);
        sweep_in(&f.0, &["back".to_string()]);
        assert_eq!(f.names(), ["back.bin", "kept.bin", "kept.vault.tmp"]);
        // Also when only the damaged one exists.
        f.put(&["gone.bin.damaged"]);
        mark_in(&f.0, &["gone".to_string(), "never".to_string()]);
        assert!(f.names().contains(&"gone.removed".to_string()));
        assert!(!f.names().contains(&"never.removed".to_string()));
        sweep_in(&f.0, &[]);
        assert_eq!(f.names(), ["back.bin", "kept.bin", "kept.vault.tmp"]);
    }

    #[test]
    fn an_unreadable_file_goes_with_the_sign_out_or_after_30_days() {
        let f = Folder::new("damaged");
        let all = ["a.bin", "a.bin.damaged", "a.vault.tmp", "b.bin.damaged", "b.bin.vault.tmp"];
        f.put(&all);
        for name in ["a.bin", "a.vault.tmp", "b.bin.damaged"] {
            f.age(name, 31);
        }
        f.age("a.bin.damaged", 29);
        delete_in(&f.0, &["damaged", "tmp"], LEFTOVER_KEEP);
        assert_eq!(f.names(), ["a.bin", "a.bin.damaged", "b.bin.vault.tmp"]);
        delete_in(&f.0, &["damaged"], Duration::ZERO);
        assert_eq!(f.names(), ["a.bin", "b.bin.vault.tmp"]);
    }

    #[test]
    fn the_files_are_the_vaults_not_the_list_entrys() {
        let f = Folder::new("ids");
        let entry = |id: &str, seen: Option<&str>, in_file: &str| {
            let path = f.0.join(format!("{id}.vault"));
            std::fs::write(&path, json!({ "vault_id": in_file }).to_string()).unwrap();
            VaultEntry {
                id: id.into(),
                path,
                vault_id: seen.map(str::to_string),
                ..Default::default()
            }
        };
        let moved = entry("moved", Some("vault-a"), "vault-b");
        let fresh = entry("fresh", None, "vault-c");
        let twin = entry("twin", Some("vault-b"), "vault-b");
        assert_eq!(ids_of(&fresh), ["vault-c"]);
        assert_eq!(ids_of(&twin), ["vault-b"]);
        assert_eq!(only_of(&moved, &[fresh.clone()]), ["vault-a", "vault-b"]);
        // Listed twice: the other entry still needs it. Its own entry doesn't count.
        assert_eq!(only_of(&moved, &[moved.clone(), twin]), ["vault-a"]);
    }

    #[test]
    fn a_vault_id_never_leaves_the_folder() {
        let dir = Path::new("drafts");
        assert_eq!(mark(dir, "a-1_B"), dir.join("a-1_B.removed"));
        for path in pass_agent::drafts_files(dir, "../..\\x") {
            assert_eq!(path.parent(), Some(dir));
        }
        assert_eq!(pass_agent::drafts_file(dir, "../..\\x"), dir.join("x.bin"));
    }

    #[test]
    fn a_locked_vault_answers_as_everywhere_else() {
        assert_eq!(failed(PassError::InvalidPassword), VAULT_LOCKED);
        let bad = json!({ "kind": "login", "mine": "text" });
        assert_ne!(failed(DraftInput::from_json(bad).unwrap_err()), VAULT_LOCKED);
    }
}
