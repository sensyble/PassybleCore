//! Unsaved edits and recently generated passwords (`pass_agent` drafts.rs): the windows' commands,
//! where each vault's sealed file is and when it goes. The window hands over an open editor while it
//! is typed in, so any lock finds it stored.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pass_agent::Agent;
use pass_core::{DraftInput, DraftSummary, GeneratedSource, PassError};
use serde_json::{json, Value};
use tauri::State;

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

// The files: `%LOCALAPPDATA%\Pass\drafts\<vault id>.bin`.

fn dir() -> PathBuf {
    settings::local_dir().join("drafts")
}

fn file_in(dir: &Path, vault_id: &str, extension: &str) -> PathBuf {
    let safe: String = vault_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    dir.join(format!("{safe}.{extension}"))
}

pub fn path(vault_id: &str) -> PathBuf {
    file_in(&dir(), vault_id, "bin")
}

fn remove_in(dir: &Path, vault_id: &str) {
    // The file, the one set aside, the agent's temporary files, and the mark last.
    for extension in ["bin", "bin.damaged", "vault.tmp", "bin.vault.tmp", "removed"] {
        let _ = std::fs::remove_file(file_in(dir, vault_id, extension));
    }
}

/// A vault's file, with its other data on this PC. When the vault is the agent's, also what the agent
/// still has of it in memory.
pub fn remove(agent: Option<&Agent>, vault_id: &str) {
    let path = path(vault_id);
    if let Some(agent) = agent.filter(|a| a.config().drafts.as_ref() == Some(&path)) {
        agent.forget_drafts();
    }
    remove_in(&dir(), vault_id);
}

/// A vault taken off the list: its file goes after the undo window, or at the next start if Pass
/// exits first ([`sweep`]).
pub fn mark_removed(vault_id: &str) {
    if path(vault_id).exists() {
        let _ = std::fs::write(file_in(&dir(), vault_id, "removed"), b"");
    }
}

pub fn unmark_removed(vault_id: &str) {
    let _ = std::fs::remove_file(file_in(&dir(), vault_id, "removed"));
}

/// Removes the marked files. Never one whose vault is only missing from the list: the settings file
/// may have been reset.
pub fn sweep(listed: &[String]) {
    sweep_in(&dir(), listed);
}

fn sweep_in(dir: &Path, listed: &[String]) {
    for id in crate::undo::removed_marks(dir) {
        if listed.contains(&id) {
            let _ = std::fs::remove_file(file_in(dir, &id, "removed"));
        } else {
            remove_in(dir, &id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_removed_vaults_file_is_swept() {
        let dir = std::env::temp_dir().join(format!("pass-drafts-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "kept.bin",
            "gone.bin",
            "gone.bin.damaged",
            "gone.removed",
            "back.bin",
            "back.removed",
        ] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        sweep_in(&dir, &["back".to_string()]);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["back.bin", "kept.bin"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_id_never_leaves_the_folder() {
        let dir = Path::new("drafts");
        assert_eq!(file_in(dir, "a-1_B", "bin"), dir.join("a-1_B.bin"));
        assert_eq!(file_in(dir, "../..\\x", "bin"), dir.join("x.bin"));
    }

    #[test]
    fn a_locked_vault_answers_as_everywhere_else() {
        assert_eq!(failed(PassError::InvalidPassword), VAULT_LOCKED);
        let bad = json!({ "kind": "login", "mine": "text" });
        assert_ne!(failed(DraftInput::from_json(bad).unwrap_err()), VAULT_LOCKED);
    }
}
