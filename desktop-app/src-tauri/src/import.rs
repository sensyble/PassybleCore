//! Import from other password managers and authenticator apps (Settings → Vaults…).
//!
//! The export is parsed here; parsed items (with secrets) stay on the Rust side until `import_commit`. The webview
//! only gets the preview. The pending import targets the vault unlocked when it was previewed and is dropped when
//! the vault locks.
//!
//! Entries that clash with a vault item (or each other) come as groups; the window sends a decision per group
//! (merge / keep both / skip) with `import_commit`. `find_duplicates` / `merge_duplicates` do the same for
//! duplicates already in the vault.
//!
//! A password-protected export is recognised (`pass_core::import_encryption`): the preview answers
//! `{ needs_password: true, kind, key_file }`, the file stays here, and the window asks for the password
//! (`import_with_password`). A KeePass database can also use a key file (`import_key_file`; its bytes stay here
//! too). A wrong password can be retried. Neither the password nor the decrypted file is kept or logged.
//!
//! A Passyble export with files (`pass_core::attachments::import_archive`, a ZIP or an encrypted export holding
//! one) brings its files back: the preview says how many (`files`), and the commit keeps them for the next sync.
//! Credential Exchange (CXF) `.json` and `.zip` files are recognised by the import itself.

use std::sync::{Arc, Mutex, MutexGuard};

use pass_core::{
    ImportBatch, ImportDecision, ImportGroupDecision, ImportPreview, MAX_IMPORT_BYTES,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

use crate::i18n::tr;
use crate::state::AppState;

type Res<T> = Result<T, String>;

/// Most preview rows sent to the webview; the counts always cover everything.
const MAX_PREVIEW_ROWS: usize = 2000;

struct Pending {
    batch: Batch,
    vault_id: String,
}

/// What an import holds until it is committed: entries, or entries with files.
enum Batch {
    Plain(ImportBatch),
    Archive(Arc<pass_core::attachments::ArchiveImport>),
}

impl Batch {
    fn preview(&self, vault: Arc<pass_core::Vault>) -> ImportPreview {
        match self {
            Batch::Plain(b) => b.preview(vault),
            Batch::Archive(a) => a.preview(vault),
        }
    }

    fn commit_with(
        &self,
        vault: Arc<pass_core::Vault>,
        decisions: Vec<ImportGroupDecision>,
    ) -> pass_core::Result<pass_core::ImportResult> {
        match self {
            Batch::Plain(b) => b.commit_with(vault, decisions),
            Batch::Archive(a) => a.commit_with(vault, decisions),
        }
    }

    fn files(&self) -> u32 {
        match self {
            Batch::Plain(_) => 0,
            Batch::Archive(a) => a.file_count(),
        }
    }
}

/// A Passyble export with files: a ZIP holding `export.json`. `None` for any other file.
fn passyble_archive(data: &[u8]) -> Option<Arc<pass_core::attachments::ArchiveImport>> {
    if !data.starts_with(b"PK\x03\x04") {
        return None;
    }
    pass_core::attachments::import_archive(data.to_vec(), None).ok()
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

static ENCRYPTED: Mutex<Option<(Vec<u8>, String)>> = Mutex::new(None);

fn encrypted() -> MutexGuard<'static, Option<(Vec<u8>, String)>> {
    ENCRYPTED.lock().unwrap_or_else(|p| p.into_inner())
}

static KEY_FILE: Mutex<Option<zeroize::Zeroizing<Vec<u8>>>> = Mutex::new(None);

fn key_file() -> MutexGuard<'static, Option<zeroize::Zeroizing<Vec<u8>>>> {
    KEY_FILE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Largest key file read (KeePass key files are a few hundred bytes; any file can be one).
const MAX_KEY_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// The files last dropped on the main window, until `import_dropped` or `attachment_add_dropped` asks for them, so
/// the webview never names a path.
static DROPPED: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

/// Files dropped on the main window: the window hears their names and asks what to do with them. An empty list means
/// that only folders were dropped.
pub fn dropped(app: &AppHandle, paths: &[std::path::PathBuf]) {
    if paths.is_empty() {
        return;
    }
    let files: Vec<std::path::PathBuf> = paths.iter().filter(|p| p.is_file()).cloned().collect();
    let names = file_names(&files);
    *DROPPED.lock().unwrap_or_else(|p| p.into_inner()) = files;
    let _ = app.emit_to("main", "import-dropped", json!({ "files": names }));
}

fn file_names(files: &[std::path::PathBuf]) -> Vec<String> {
    files
        .iter()
        .filter_map(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .collect()
}

/// The dropped files, once: whoever takes them leaves none behind.
pub fn take_dropped() -> Vec<std::path::PathBuf> {
    std::mem::take(&mut *DROPPED.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Google Authenticator export links read from the screen (screen_qr.rs) until the main window asks for their
/// preview. They hold secrets: memory only, wiped when they go.
static SCANNED: Mutex<Option<zeroize::Zeroizing<String>>> = Mutex::new(None);

fn scanned_text() -> MutexGuard<'static, Option<zeroize::Zeroizing<String>>> {
    SCANNED.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn scanned(app: &AppHandle, links: zeroize::Zeroizing<String>) {
    *scanned_text() = Some(links);
    crate::webview_memory::wake(app, "main");
    let _ = app.emit_to("main", "import-dropped", ());
}

fn pending() -> MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(|p| p.into_inner())
}

/// What the last import couldn't take over (entry, reason), for "Save list". Titles and reasons, no secrets.
static LEFT_OUT: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn left_out() -> MutexGuard<'static, Vec<(String, String)>> {
    LEFT_OUT.lock().unwrap_or_else(|p| p.into_inner())
}

/// The list as text, one entry a line. Line breaks in a title would look like another entry.
fn left_out_text(list: &[(String, String)]) -> String {
    list.iter()
        .map(|(entry, reason)| {
            format!(
                "{}: {}\r\n",
                entry.replace(['\r', '\n'], " "),
                reason.replace(['\r', '\n'], " ")
            )
        })
        .collect()
}

/// "Save list" after an import: a text file with what wasn't imported and why. `null` if cancelled.
#[tauri::command]
pub async fn import_left_out_save(app: AppHandle) -> Res<Option<String>> {
    blocking(move || {
        app_state(&app).vault()?;
        let text = left_out_text(&left_out());
        if text.is_empty() {
            return Err(tr!("errors.nothing_to_import"));
        }
        let _open = crate::front::own_dialog();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(tr!("import.left_out_save"))
            .set_file_name("passyble-not-imported.txt")
            .add_filter(tr!("dialog.text_filter"), &["txt"]);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_save_file().and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        std::fs::write(&path, text).map_err(crate::errors::file_not_saved)?;
        Ok(Some(path.to_string_lossy().into_owned()))
    })
    .await
}

pub fn clear() {
    left_out().clear();
    *pending() = None;
    *encrypted() = None;
    *key_file() = None;
}

pub fn clear_all() {
    clear();
    *scanned_text() = None;
}

fn app_state(app: &AppHandle) -> Arc<AppState> {
    app.state::<Arc<AppState>>().inner().clone()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| crate::errors::internal("background task", e))?
}

fn preview_json(source: &str, mut preview: ImportPreview, files: u32) -> Value {
    let total = preview.entries.len();
    preview.entries.truncate(MAX_PREVIEW_ROWS);
    let groups = preview.groups.len();
    preview.groups.truncate(MAX_PREVIEW_ROWS);
    json!({
        "source": source,
        "preview": preview,
        // Files a Passyble export with files brings along.
        "files": files,
        "hidden_rows": total.saturating_sub(MAX_PREVIEW_ROWS),
        "hidden_groups": groups.saturating_sub(MAX_PREVIEW_ROWS),
    })
}

fn stage(app: &AppHandle, data: &[u8], source: &str) -> Res<Value> {
    app_state(app).vault()?;
    clear();
    if let Some(enc) = pass_core::import_encryption(data.to_vec(), source.to_string()) {
        *encrypted() = Some((data.to_vec(), source.to_string()));
        return Ok(json!({
            "needs_password": true,
            "source": source,
            // "Passyble (JSON)", "Bitwarden (JSON)", "KeePass (KDBX)", "Aegis", "ZIP", …
            "kind": enc.source,
            "passyble": enc.format == Some(pass_core::ImportFormat::PassybleJson),
            "key_file": enc.key_file,
        }));
    }
    if let Some(archive) = passyble_archive(data) {
        return stage_batch(app, Batch::Archive(archive), source);
    }
    let report = pass_core::parse_import(data, source, None).map_err(parse_error)?;
    stage_batch(app, Batch::Plain(ImportBatch::new(report)), source)
}

fn parse_error(e: pass_core::PassError) -> String {
    match e {
        pass_core::PassError::InvalidInput(m) => capitalize(&m),
        other => crate::errors::friendly(other),
    }
}

fn stage_batch(app: &AppHandle, batch: Batch, source: &str) -> Res<Value> {
    let vault = app_state(app).vault()?;
    let preview = batch.preview(vault.clone());
    let files = batch.files();
    *pending() = Some(Pending {
        batch,
        vault_id: vault.vault_id(),
    });
    Ok(preview_json(source, preview, files))
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[tauri::command]
pub async fn import_file(app: AppHandle) -> Res<Option<Value>> {
    blocking(move || {
        app_state(&app).vault()?;
        let _open = crate::front::own_dialog();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(tr!("dialog.import_title"))
            .add_filter(
                tr!("dialog.exports_filter"),
                &[
                    "csv", "json", "zip", "1pux", "2fas", "kdbx", "kdb", "pgp", "asc", "txt",
                    "png", "jpg", "jpeg",
                ],
            )
            .add_filter(tr!("dialog.all_files"), &["*"]);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_pick_file().and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        stage_file(&app, &path).map(Some)
    })
    .await
}

fn stage_file(app: &AppHandle, path: &std::path::Path) -> Res<Value> {
    let size = std::fs::metadata(path)
        .map_err(crate::errors::file_not_read)?
        .len();
    if size > MAX_IMPORT_BYTES as u64 {
        return Err(tr!(
            "errors.import_too_large",
            size = MAX_IMPORT_BYTES / (1024 * 1024)
        ));
    }
    let data = std::fs::read(path).map_err(crate::errors::file_not_read)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    stage(app, &data, &name)
}

/// Opens the password-protected export (with the picked key file, if any) and previews it. A wrong password keeps
/// the file for another try.
#[tauri::command]
pub async fn import_with_password(app: AppHandle, password: String) -> Res<Value> {
    blocking(move || {
        let password = zeroize::Zeroizing::new(password);
        app_state(&app).vault()?;
        let (data, source) = encrypted()
            .clone()
            .ok_or_else(|| tr!("errors.nothing_to_import"))?;
        let key = key_file().as_ref().map(|k| k.to_vec());
        if password.is_empty() && key.is_none() {
            return Err(tr!("errors.enter_export_password"));
        }
        let with_key = key.is_some();
        let wrong = |e: pass_core::PassError| match e {
            pass_core::PassError::InvalidPassword if with_key => {
                tr!("errors.wrong_export_password_or_key_file")
            }
            pass_core::PassError::InvalidPassword => tr!("errors.wrong_export_password"),
            other => parse_error(other),
        };
        // A Passyble export (with files or not) opens through the archive import, which restores files.
        let passyble = pass_core::import_encryption(data.clone(), source.clone())
            .is_some_and(|e| e.format == Some(pass_core::ImportFormat::PassybleJson));
        let batch = if passyble && !with_key {
            Batch::Archive(
                pass_core::attachments::import_archive(data, Some(password.to_string()))
                    .map_err(wrong)?,
            )
        } else {
            let batch = pass_core::import_parse_with_key_file(
                data,
                source.clone(),
                password.to_string(),
                key,
            )
            .map_err(wrong)?;
            Batch::Plain(ImportBatch::new(batch.report().clone()))
        };
        *encrypted() = None;
        *key_file() = None;
        stage_batch(&app, batch, &source)
    })
    .await
}

/// Picks a key file for the KeePass database waiting for its password. The file's bytes stay here.
#[tauri::command]
pub async fn import_key_file(app: AppHandle) -> Res<Option<String>> {
    blocking(move || {
        app_state(&app).vault()?;
        if encrypted().is_none() {
            return Err(tr!("errors.nothing_to_import"));
        }
        let _open = crate::front::own_dialog();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(tr!("dialog.key_file_title"))
            .add_filter(tr!("dialog.key_files_filter"), &["keyx", "key"])
            .add_filter(tr!("dialog.all_files"), &["*"]);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_pick_file().and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        let size = std::fs::metadata(&path)
            .map_err(crate::errors::file_not_read)?
            .len();
        if size > MAX_KEY_FILE_BYTES {
            return Err(tr!("errors.key_file_too_large"));
        }
        let data = std::fs::read(&path).map_err(crate::errors::file_not_read)?;
        *key_file() = Some(zeroize::Zeroizing::new(data));
        Ok(Some(
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ))
    })
    .await
}

#[tauri::command]
pub fn import_key_file_clear() {
    *key_file() = None;
}

#[tauri::command]
pub async fn import_dropped(app: AppHandle) -> Res<Option<Value>> {
    blocking(move || {
        // An export scanned from the screen first (it is what the user just chose to import).
        let scanned = scanned_text().take();
        if let Some(links) = scanned {
            app_state(&app).vault()?;
            return stage(&app, links.as_bytes(), "").map(Some);
        }
        // One export at a time: the window names the files after the first, which stay out.
        let Some(path) = take_dropped().into_iter().next() else {
            return Ok(None);
        };
        app_state(&app).vault()?;
        stage_file(&app, &path).map(Some)
    })
    .await
}

#[tauri::command]
pub async fn import_text(app: AppHandle, text: String) -> Res<Value> {
    blocking(move || {
        if text.trim().is_empty() {
            return Err(tr!("errors.paste_links_first"));
        }
        stage(&app, text.as_bytes(), "")
    })
    .await
}

/// Adds the previewed import to the vault, saves and syncs. `decisions`: per clash group (`{ group_id, decision: {
/// type: "merge" | "keep_both" | "skip", password_from?, … } }`); groups without one get their default, or Keep
/// both when `rest_keep_both`.
#[tauri::command]
pub async fn import_commit(
    app: AppHandle,
    decisions: Option<Vec<ImportGroupDecision>>,
    rest_keep_both: Option<bool>,
) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let vault = state.vault()?;
        let Some(p) = pending().take() else {
            return Err(tr!("errors.nothing_to_import"));
        };
        if p.vault_id != vault.vault_id() {
            return Err(tr!("errors.different_vault_open"));
        }
        let skipped = p.batch.preview(vault.clone()).skipped;
        let mut decisions = decisions.unwrap_or_default();
        if rest_keep_both == Some(true) {
            let listed: std::collections::HashSet<String> =
                decisions.iter().map(|d| d.group_id.clone()).collect();
            let rest: Vec<ImportGroupDecision> = p
                .batch
                .preview(vault.clone())
                .groups
                .into_iter()
                .filter(|g| !listed.contains(&g.id))
                .map(|g| ImportGroupDecision {
                    group_id: g.id,
                    decision: ImportDecision::KeepBoth,
                })
                .collect();
            decisions.extend(rest);
        }
        let result = p
            .batch
            .commit_with(vault, decisions)
            .map_err(crate::errors::friendly)?;
        state
            .require_agent()?
            .save()
            .map_err(crate::errors::friendly)?;
        *left_out() = skipped.into_iter().map(|s| (s.entry, s.reason)).collect();
        state.kick_sync();
        let _ = app.emit("vault-changed", ());
        Ok(json!(result))
    })
    .await
}

#[tauri::command]
pub fn import_cancel() {
    clear();
}

#[tauri::command]
pub async fn find_duplicates(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let vault = app_state(&app).vault()?;
        Ok(json!({ "groups": pass_core::find_duplicates(vault) }))
    })
    .await
}

#[derive(Deserialize)]
pub struct DuplicateMerge {
    /// The group's `item_ids`; the first one is kept.
    ids: Vec<String>,
    decision: ImportDecision,
}

/// What a batch of duplicate merges did: groups merged, copies removed, and the groups that
/// failed with the first failure's message.
#[derive(Debug, Default, PartialEq)]
struct MergeTally {
    merged: u32,
    removed: usize,
    failed: u32,
    error: Option<String>,
}

impl MergeTally {
    /// One group of `count` items: `Ok(true)` merged, `Ok(false)` nothing to merge.
    fn add(&mut self, count: usize, result: Result<bool, String>) {
        match result {
            Ok(true) => {
                self.merged += 1;
                self.removed += count.saturating_sub(1);
            }
            Ok(false) => {}
            Err(e) => {
                self.failed += 1;
                self.error.get_or_insert(e);
            }
        }
    }

    /// The window's answer: an error only when nothing merged; else the counts, and `failed`
    /// groups for "Couldn't merge N groups".
    fn answer(self) -> Res<Value> {
        match (self.merged, self.error) {
            (0, Some(e)) => Err(e),
            (merged, error) => Ok(json!({
                "merged": merged,
                "removed": self.removed,
                "failed": self.failed,
                "error": error,
            })),
        }
    }
}

/// Merges groups of duplicates (each into its first item; the others are deleted), saves and syncs.
#[tauri::command]
pub async fn merge_duplicates(app: AppHandle, merges: Vec<DuplicateMerge>) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let vault = state.vault()?;
        let mut tally = MergeTally::default();
        for m in merges {
            let count = m.ids.len();
            let result = pass_core::merge_items(vault.clone(), m.ids, m.decision)
                .map(|merged| merged.is_some())
                .map_err(crate::errors::friendly);
            tally.add(count, result);
        }
        if tally.merged > 0 {
            state
                .require_agent()?
                .save()
                .map_err(crate::errors::friendly)?;
            state.kick_sync();
            let _ = app.emit("vault-changed", ());
        }
        tally.answer()
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_files_are_named_and_taken_once() {
        let files = vec![
            std::path::PathBuf::from("a").join("logins.csv"),
            std::path::PathBuf::from("b").join("scan.pdf"),
        ];
        assert_eq!(file_names(&files), ["logins.csv", "scan.pdf"]);
        *DROPPED.lock().unwrap() = files.clone();
        assert_eq!(take_dropped(), files);
        assert!(take_dropped().is_empty());
    }

    #[test]
    fn the_list_of_what_was_left_out_has_one_line_an_entry() {
        let list = [
            ("Office\nprinter".to_string(), "No password".to_string()),
            ("Row 4".to_string(), "Empty".to_string()),
        ];
        assert_eq!(
            left_out_text(&list),
            "Office printer: No password\r\nRow 4: Empty\r\n"
        );
        assert!(left_out_text(&[]).is_empty());
    }

    #[test]
    fn a_group_that_failed_is_reported_beside_those_merged() {
        let mut tally = MergeTally::default();
        tally.add(3, Ok(true));
        tally.add(2, Err("disk full".into()));
        tally.add(2, Ok(false));
        tally.add(4, Err("later".into()));
        let answer = tally.answer().unwrap();
        assert_eq!(answer["merged"], 1);
        assert_eq!(answer["removed"], 2);
        assert_eq!(answer["failed"], 2);
        assert_eq!(answer["error"], "disk full");

        let mut none = MergeTally::default();
        none.add(2, Err("disk full".into()));
        assert_eq!(none.answer().unwrap_err(), "disk full");
        let clean = MergeTally::default().answer().unwrap();
        assert_eq!(clean["failed"], 0);
    }
}
