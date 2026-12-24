//! Files attached to items: the item page's and the editor's Files section (`ui/views/attachments.js`).
//!
//! The bytes never cross the bridge: Rust picks the files to add (the system's file dialog), reads
//! them, and writes a file out only to a place the user picked ("Save as") or to a private folder
//! to open it with its default app (`%LOCALAPPDATA%\Pass\open\<random>\<name>`, emptied when the
//! vault locks and when the app quits). Programs and scripts are never opened that way: they can
//! only be saved.
//!
//! Where the files live (`pass_core::attachments`, `pass_agent` `files.rs`): this PC keeps them in
//! `<vault file>.files/` beside the vault file, which is also their storage for a vault without a
//! sync account; WebDAV, Passyble Server, Passyble Cloud and Google Drive vaults upload them when
//! they sync. A file another device added downloads when it is first opened; until its device
//! uploads it the answer is `{ not_available: true }` ("File not available yet", Try again).
//!
//! At most 10 MiB per file and 50 files per item; past 1 GiB in one vault's files the section says
//! the storage may run short.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use pass_core::attachments::{attachment_limits, MAX_FILE_BYTES, MAX_ITEM_FILES};
use pass_core::{AttachmentRef, Item, PassError, SendContent, SendKind, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::commands::{app_state, blocking, pass_err};
use crate::i18n::tr;
use crate::state::{lock, VAULT_LOCKED};

type Res<T> = Result<T, String>;

/// A file as the windows see it: never its key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub created_at: i64,
    /// The vault's storage wouldn't take it at the last sync, so other devices can't open it yet
    /// (`status.files_waiting` says why). Absent when not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waiting: bool,
}

/// `list` as the files of an item in `vault`, with the ones that wait marked.
pub(crate) fn infos_in(vault: &Vault, list: &[AttachmentRef]) -> Vec<FileInfo> {
    let mut infos = infos(list);
    mark_waiting(vault, &mut infos);
    infos
}

pub(crate) fn mark_waiting(vault: &Vault, infos: &mut [FileInfo]) {
    // A file just added goes up within seconds: it waits once a sync couldn't send it.
    let refused = |v: &Vault| v.attachments_waiting().is_some_and(|w| w.reason.is_some());
    if infos.is_empty() || !refused(vault) {
        return;
    }
    let pending = vault.attachments_pending();
    for info in infos {
        info.waiting = pending.contains(&info.id);
    }
}

pub(crate) fn infos(list: &[AttachmentRef]) -> Vec<FileInfo> {
    list.iter()
        .map(|a| FileInfo {
            id: a.id.clone(),
            name: a.name.clone(),
            mime: a.mime.clone(),
            size: a.size,
            created_at: a.created_at,
            waiting: false,
        })
        .collect()
}

/// The open vault holding live or trashed item `id`, the item, and the vault's ref. Activity for the
/// auto-lock. Never a fill-only member's item.
fn item_in(app: &AppHandle, id: &str) -> Res<(pass_agent::VaultRef, Arc<Vault>, Item)> {
    let state = app_state(app);
    let agent = state.require_agent()?;
    agent.vault().ok_or_else(|| VAULT_LOCKED.to_string())?;
    let (vault_ref, vault) = agent
        .vault_of_item(id)
        .ok_or_else(|| tr!("errors.item_not_found"))?;
    if !vault_ref.can_reveal {
        return Err(tr!("errors.teams_fill_only"));
    }
    let item = vault
        .get(id.to_string())
        .ok_or_else(|| tr!("errors.item_not_found"))?;
    Ok((vault_ref, vault, item))
}

fn editable(vault_ref: &pass_agent::VaultRef) -> Res<()> {
    if vault_ref.can_edit {
        Ok(())
    } else {
        Err(tr!("errors.teams_read_only"))
    }
}

fn file_of(item: &Item, attachment: &str) -> Res<AttachmentRef> {
    item.attachments
        .iter()
        .find(|a| a.id == attachment)
        .cloned()
        .ok_or_else(|| tr!("errors.item_not_found"))
}

/// The core's "File not available yet": the vault's storage doesn't have the file (yet).
fn is_not_available(e: &PassError) -> bool {
    matches!(e, PassError::NotFound(_))
        && pass_core::core_message_is(e.to_string(), "attachments.not_available".into())
}

/// File `attachment` of item `id` decrypted, downloading it if this PC doesn't have it; `None`
/// while it isn't available yet. Blocking.
fn read(app: &AppHandle, id: &str, attachment: &str) -> Res<Option<(AttachmentRef, Zeroizing<Vec<u8>>)>> {
    let (vault_ref, vault, item) = item_in(app, id)?;
    let file = file_of(&item, attachment)?;
    let agent = app_state(app).require_agent()?;
    match agent.read_file(&vault_ref, &vault, &item.id, &file.id) {
        Ok(data) => {
            agent.record_use(&item.id);
            Ok(Some((file, Zeroizing::new(data))))
        }
        Err(e) if is_not_available(&e) => Ok(None),
        Err(e) => Err(pass_err(e)),
    }
}

/// Saves the vault after a change to the files, syncs, and tells the windows.
fn saved(app: &AppHandle) -> Res<()> {
    let state = app_state(app);
    state.require_agent()?.save().map_err(pass_err)?;
    state.kick_sync();
    let _ = app.emit("vault-changed", ());
    Ok(())
}

fn usage_json(vault: &Vault) -> Value {
    let usage = vault.attachments_usage();
    let limits = attachment_limits();
    json!({
        "files": usage.files, "bytes": usage.bytes, "over_warning": usage.over_warning,
        "warning_bytes": limits.warning_bytes, "max_file_bytes": limits.max_file_bytes,
        "max_item_files": limits.max_item_files,
    })
}

/// A media type from the file name's extension, for the apps that open it later.
pub(crate) fn mime_of(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "svg" => "image/svg+xml",
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "json" => "application/json",
        "xml" => "application/xml",
        "zip" => "application/zip",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "pem" | "crt" | "cer" => "application/x-pem-file",
        "key" | "pub" => "text/plain",
        _ => "application/octet-stream",
    }
}

/// Extensions of programs and scripts: opening one would run it, so they are only saved.
const PROGRAMS: &[&str] = &[
    "exe", "com", "bat", "cmd", "msi", "msp", "msix", "appx", "ps1", "psm1", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "scr", "pif", "lnk", "url", "hta", "cpl", "reg", "inf", "jar", "dll",
    "sys", "app", "command", "sh", "bash", "zsh", "csh", "run", "bin", "appimage", "desktop",
    "pkg", "dmg", "deb", "rpm", "scpt", "workflow", "action", "py", "pyw", "pl", "rb",
    "application", "gadget", "msc", "settingcontent-ms", "library-ms", "search-ms",
    // More that Windows or macOS runs or installs on opening, and disk images that hold such files.
    "appinstaller", "appref-ms", "appxbundle", "chm", "diagcab", "fileloc", "img", "inetloc", "iso", "jnlp",
    "mobileconfig", "msixbundle", "scf", "sct", "terminal", "vhd", "vhdx", "webloc", "ws", "wsc", "xll",
];

pub(crate) fn is_program(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| PROGRAMS.contains(&ext))
}

/// `name` as a file name every system accepts: no folders, no characters Windows refuses, no
/// reserved device names, no trailing dots or spaces.
pub(crate) fn safe_file_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // No hidden files (a leading dot) and nothing Windows would trim.
    out = out.trim().trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    if out.is_empty() || out.chars().all(|c| c == '.') {
        return "file".into();
    }
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        out.insert(0, '_');
    }
    if out.chars().count() > 200 {
        let ext = out
            .rsplit_once('.')
            .map(|(_, e)| e.chars().take(16).collect::<String>())
            .unwrap_or_default();
        let keep: String = out.chars().take(180).collect();
        out = if ext.is_empty() { keep } else { format!("{keep}.{ext}") };
    }
    out
}

/// The private folder that files opened from the vault are written to.
fn open_root() -> PathBuf {
    crate::settings::local_dir().join("open")
}

/// A new folder in [`open_root`] for one opened file.
fn new_open_dir() -> Res<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = open_root();
    std::fs::create_dir_all(&root).map_err(|e| crate::errors::logged(tr!("errors.file_not_opened"), "attachments", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = root.join(format!(
        "{:x}{:x}{:x}",
        nanos,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| crate::errors::logged(tr!("errors.file_not_opened"), "attachments", e))?;
    Ok(dir)
}

/// Opened files another app still held when the vault locked, by folder.
static LEFT: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
const RETRY_EVERY: Duration = Duration::from_secs(15);

/// Removes the files opened from the vault (on lock, quit and start). One that another app still holds open is tried
/// again until that app lets go of it; the rest go now.
pub fn on_lock() {
    let left = remove_opened(&open_root());
    if left.is_empty() {
        return;
    }
    crate::applog::plog!("attachments: {} opened files are still in use, removed later", left.len());
    let mut waiting = lock(&LEFT);
    let running = !waiting.is_empty();
    waiting.extend(left);
    drop(waiting);
    if running {
        return;
    }
    let spawned = thread::Builder::new().name("pass-opened-files".into()).spawn(|| loop {
        thread::sleep(RETRY_EVERY);
        let mut waiting = lock(&LEFT);
        waiting.retain(|dir| !remove_folder(dir));
        if waiting.is_empty() {
            return;
        }
    });
    if spawned.is_err() {
        lock(&LEFT).clear();
    }
}

/// Empties `root`, one folder per opened file, and returns the folders that could not go.
fn remove_opened(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let left = entries
        .flatten()
        .map(|e| e.path())
        .filter(|dir| !remove_folder(dir))
        .collect::<Vec<_>>();
    if left.is_empty() {
        let _ = std::fs::remove_dir(root);
    }
    left
}

/// `true`: it is gone.
fn remove_folder(dir: &Path) -> bool {
    std::fs::remove_dir_all(dir).is_ok() || !dir.exists()
}

fn open_with_default_app(path: &Path) -> Res<()> {
    let failed = |e: std::io::Error| crate::errors::logged(tr!("errors.file_not_opened"), "attachments", e);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // In quotes always: Explorer takes a comma outside them as the end of the path.
        let mut child = std::process::Command::new("explorer.exe")
            .raw_arg(format!("\"{}\"", path.display()))
            .spawn()
            .map_err(failed)?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let mut child = std::process::Command::new("/usr/bin/open")
            .arg(path)
            .spawn()
            .map_err(failed)?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = failed;
        pass_linux::files::open(path).map_err(|e| crate::errors::logged(tr!("errors.file_not_opened"), "attachments", e))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (failed, path);
        Err(tr!("errors.file_not_opened"))
    }
}

/// What "Add file" did with each picked file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Added {
    added: u32,
    too_large: Vec<String>,
    too_many: Vec<String>,
    failed: Vec<String>,
}

/// Attaches the files at `paths` to item `item_id` of `vault`, as far as the limits allow.
fn add_paths(vault: &Vault, item_id: &str, paths: &[PathBuf]) -> Added {
    let mut out = Added::default();
    let mut count = vault
        .get(item_id.to_string())
        .map(|i| i.attachments.len())
        .unwrap_or(0);
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if count >= MAX_ITEM_FILES {
            out.too_many.push(name);
            continue;
        }
        match std::fs::metadata(path) {
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                out.too_large.push(name);
                continue;
            }
            Ok(meta) if meta.is_file() => {}
            _ => {
                out.failed.push(name);
                continue;
            }
        }
        let data = match std::fs::read(path) {
            Ok(data) => Zeroizing::new(data),
            Err(_) => {
                out.failed.push(name);
                continue;
            }
        };
        if data.len() as u64 > MAX_FILE_BYTES {
            out.too_large.push(name);
            continue;
        }
        let mime = mime_of(&name).to_string();
        match vault.attachment_add(item_id.to_string(), name.clone(), mime, data.to_vec()) {
            Ok(_) => {
                out.added += 1;
                count += 1;
            }
            Err(e) => {
                crate::applog::plog!("attachments: a file wasn't attached: {e}");
                out.failed.push(name);
            }
        }
    }
    out
}

/// "Add file": the system's file dialog (several files), then each picked file attached to item
/// `id`. `null` if cancelled.
#[tauri::command]
pub async fn attachment_add(app: AppHandle, id: String) -> Res<Option<Value>> {
    blocking(move || {
        let (vault_ref, _, _) = item_in(&app, &id)?;
        editable(&vault_ref)?;
        let _open = crate::front::own_dialog();
        let mut dialog = app.dialog().file().set_title(tr!("dialog.attach_title"));
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(picked) = dialog.blocking_pick_files() else {
            return Ok(None);
        };
        let paths: Vec<PathBuf> = picked.into_iter().filter_map(|p| p.into_path().ok()).collect();
        if paths.is_empty() {
            return Ok(None);
        }
        attach(&app, id, &paths).map(Some)
    })
    .await
}

/// The files just dropped on the main window, attached to item `id`. `null` if they were taken already.
#[tauri::command]
pub async fn attachment_add_dropped(app: AppHandle, id: String) -> Res<Option<Value>> {
    blocking(move || {
        let (vault_ref, _, _) = item_in(&app, &id)?;
        editable(&vault_ref)?;
        let paths = crate::import::take_dropped();
        if paths.is_empty() {
            return Ok(None);
        }
        attach(&app, id, &paths).map(Some)
    })
    .await
}

fn attach(app: &AppHandle, id: String, paths: &[PathBuf]) -> Res<Value> {
    // The vault may have locked while the dialog was open.
    let (vault_ref, vault, _) = item_in(app, &id)?;
    editable(&vault_ref)?;
    let added = add_paths(&vault, &id, paths);
    if added.added > 0 {
        saved(app)?;
    }
    let item = vault.get(id).ok_or_else(|| tr!("errors.item_not_found"))?;
    Ok(json!({
        "attachments": infos_in(&vault, &item.attachments),
        "added": added.added,
        "too_large": added.too_large,
        "too_many": added.too_many,
        "failed": added.failed,
        "usage": usage_json(&vault),
    }))
}

/// Open: the file decrypted into a private folder and opened with its default app.
#[tauri::command]
pub async fn attachment_open(app: AppHandle, id: String, attachment: String) -> Res<Value> {
    blocking(move || {
        let (_, _, item) = item_in(&app, &id)?;
        let file = file_of(&item, &attachment)?;
        if is_program(&file.name) {
            return Err(tr!("errors.file_is_program"));
        }
        let Some((file, data)) = read(&app, &id, &attachment)? else {
            return Ok(json!({ "not_available": true }));
        };
        let dir = new_open_dir()?;
        let path = dir.join(safe_file_name(&file.name));
        std::fs::write(&path, data.as_slice())
            .map_err(|e| crate::errors::logged(tr!("errors.file_not_opened"), "attachments", e))?;
        // The vault may have locked while the file downloaded: the lock removed the opened files before this one.
        if app_state(&app).require_agent()?.is_locked() {
            remove_folder(&dir);
            return Err(VAULT_LOCKED.to_string());
        }
        open_with_default_app(&path)?;
        Ok(json!({ "opened": true }))
    })
    .await
}

/// Save as: the system's save dialog, then the file decrypted to the place picked.
#[tauri::command]
pub async fn attachment_save_as(app: AppHandle, id: String, attachment: String) -> Res<Value> {
    blocking(move || {
        let Some((file, data)) = read(&app, &id, &attachment)? else {
            return Ok(json!({ "not_available": true }));
        };
        let name = safe_file_name(&file.name);
        let _open = crate::front::own_dialog();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(tr!("dialog.save_file_title"))
            .set_file_name(&name);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_save_file().and_then(|p| p.into_path().ok()) else {
            return Ok(json!({ "cancelled": true }));
        };
        std::fs::write(&path, data.as_slice())
            .map_err(|e| crate::errors::logged(tr!("errors.file_not_saved"), "attachments", e))?;
        let shown = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or(name);
        Ok(json!({ "saved": true, "name": shown }))
    })
    .await
}

#[tauri::command]
pub async fn attachment_rename(
    app: AppHandle,
    id: String,
    attachment: String,
    name: String,
) -> Res<Value> {
    blocking(move || {
        let (vault_ref, vault, item) = item_in(&app, &id)?;
        editable(&vault_ref)?;
        file_of(&item, &attachment)?;
        if name.trim().is_empty() {
            return Err(tr!("attachments.name_empty"));
        }
        let item = vault
            .attachment_rename(id, attachment, name.trim().to_string())
            .map_err(pass_err)?;
        saved(&app)?;
        Ok(json!({ "attachments": infos_in(&vault, &item.attachments) }))
    })
    .await
}

#[tauri::command]
pub async fn attachment_remove(app: AppHandle, id: String, attachment: String) -> Res<Value> {
    blocking(move || {
        let (vault_ref, vault, item) = item_in(&app, &id)?;
        editable(&vault_ref)?;
        file_of(&item, &attachment)?;
        let item = vault.attachment_remove(id, attachment).map_err(pass_err)?;
        saved(&app)?;
        Ok(json!({ "attachments": infos_in(&vault, &item.attachments) }))
    })
    .await
}

/// How much the files of the vault holding item `id` take, with the limits.
#[tauri::command]
pub async fn attachments_usage(app: AppHandle, id: String) -> Res<Value> {
    blocking(move || {
        let (_, vault, _) = item_in(&app, &id)?;
        Ok(usage_json(&vault))
    })
    .await
}

/// "Send this file": file `attachment` of item `id` as the content of a file Send.
pub(crate) fn send_content(app: &AppHandle, id: &str, attachment: &str) -> Res<SendContent> {
    let Some((file, data)) = read(app, id, attachment)? else {
        return Err(tr!("attachments.not_available"));
    };
    Ok(SendContent {
        kind: SendKind::File,
        name: file.name,
        mime: if file.mime.is_empty() {
            "application/octet-stream".into()
        } else {
            file.mime
        },
        data: data.to_vec(),
    })
}

/// [`pass_agent::Ui::download_file`]: a home vault's file from Google Drive.
pub(crate) fn download_from_drive(
    app: &AppHandle,
    vault: &Arc<Vault>,
    item_id: &str,
    attachment_id: &str,
) -> Option<Result<Vec<u8>, PassError>> {
    let agent = app_state(app).agent()?;
    crate::gdrive::read_file(app, &agent, vault, item_id, attachment_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_safe_everywhere() {
        assert_eq!(safe_file_name("scan.pdf"), "scan.pdf");
        assert_eq!(safe_file_name("..\\..\\boot.ini"), "_.._boot.ini");
        assert_eq!(safe_file_name("a/b:c?.txt"), "a_b_c_.txt");
        assert_eq!(safe_file_name("notes. . "), "notes");
        assert_eq!(safe_file_name("   "), "file");
        assert_eq!(safe_file_name(".."), "file");
        assert_eq!(safe_file_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_file_name("com1"), "_com1");
        assert_eq!(safe_file_name("COMPUTER.txt"), "COMPUTER.txt");
        assert_eq!(safe_file_name("tab\there"), "tab_here");
        let long = format!("{}.pdf", "x".repeat(400));
        let safe = safe_file_name(&long);
        assert!(safe.chars().count() <= 200 && safe.ends_with(".pdf"), "{safe}");
    }

    #[test]
    fn programs_are_never_opened() {
        for name in ["setup.EXE", "run.bat", "x.ps1", "a.lnk", "deploy.sh", "evil.exe. ", "s.js"] {
            assert!(is_program(name), "{name}");
        }
        for name in ["help.chm", "disk.ISO", "app.appinstaller", "site.webloc", "sheet.xll"] {
            assert!(is_program(name), "{name}");
        }
        for name in ["scan.pdf", "photo.jpg", "notes", "archive.zip", "exe"] {
            assert!(!is_program(name), "{name}");
        }
    }

    #[test]
    fn a_file_in_use_does_not_keep_the_other_opened_files() {
        let root = std::env::temp_dir().join(format!("pass-opened-test-{}", std::process::id()));
        let file = |dir: &str| {
            let dir = root.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("scan.pdf");
            std::fs::write(&path, b"demo").unwrap();
            path
        };
        let (first, held, last) = (file("a"), file("b"), file("c"));
        // An app that shares nothing, as Office opens a document.
        #[cfg(windows)]
        let in_use = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().read(true).share_mode(0).open(&held).unwrap()
        };
        #[cfg(windows)]
        {
            assert_eq!(remove_opened(&root), [root.join("b")]);
            assert!(!first.exists() && held.exists() && !last.exists());
            drop(in_use);
        }
        assert!(remove_opened(&root).is_empty());
        assert!(!first.exists() && !held.exists() && !last.exists() && !root.exists());
        assert!(remove_opened(&root).is_empty(), "nothing there");
    }

    #[test]
    fn media_types_follow_the_extension() {
        assert_eq!(mime_of("Scan.PDF"), "application/pdf");
        assert_eq!(mime_of("photo.jpeg"), "image/jpeg");
        assert_eq!(mime_of("README"), "application/octet-stream");
    }

    #[test]
    fn adding_files_keeps_to_the_limits() {
        let dir = std::env::temp_dir().join(format!("pass-attach-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kdf = pass_core::KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            ..Default::default()
        };
        let vault = Vault::create_with_kdf("demo", "laptop", kdf).unwrap();
        let item = vault
            .upsert(Item {
                title: "Lease".into(),
                ..Default::default()
            })
            .unwrap();
        let small = dir.join("scan.pdf");
        std::fs::write(&small, b"demo").unwrap();
        let big = dir.join("video.mp4");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let missing = dir.join("gone.txt");
        let added = add_paths(&vault, &item.id, &[small.clone(), big, missing]);
        assert_eq!(added.added, 1);
        assert_eq!(added.too_large, ["video.mp4"]);
        assert_eq!(added.failed, ["gone.txt"]);
        let item = vault.get(item.id.clone()).unwrap();
        assert_eq!(item.attachments[0].name, "scan.pdf");
        assert_eq!(item.attachments[0].mime, "application/pdf");
        assert_eq!(
            vault
                .attachment_read_local(item.id.clone(), item.attachments[0].id.clone())
                .unwrap()
                .unwrap(),
            b"demo"
        );
        // Its storage can't be written to: a sync marks it, and says so for the vault.
        assert!(!infos_in(&vault, &item.attachments)[0].waiting, "goes up at the next sync");
        let blocked = dir.join("blocked.vault");
        std::fs::write(dir.join("blocked.vault.files"), b"in the way").unwrap();
        let store = pass_core::attachments::folder_blob_store(blocked.display().to_string());
        let _ = vault.attachments_upload(store);
        let marked = infos_in(&vault, &item.attachments);
        assert!(marked[0].waiting);
        assert!(serde_json::to_string(&marked).unwrap().contains("\"waiting\":true"));
        let store = pass_core::attachments::folder_blob_store(small.display().to_string());
        vault.attachments_upload(store).unwrap();
        let sent = serde_json::to_string(&infos_in(&vault, &item.attachments)).unwrap();
        assert!(!sent.contains("waiting"));
        // The 50th file goes in, the next ones are over the count.
        let paths: Vec<PathBuf> = std::iter::repeat_n(small, MAX_ITEM_FILES).collect();
        let added = add_paths(&vault, &item.id, &paths);
        assert_eq!(added.added as usize, MAX_ITEM_FILES - 1);
        assert_eq!(added.too_many.len(), 1);
        let infos = infos(&vault.get(item.id).unwrap().attachments);
        assert_eq!(infos.len(), MAX_ITEM_FILES);
        assert!(serde_json::to_string(&infos).unwrap().contains("\"created_at\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
