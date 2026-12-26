//! File attachments on the agent's side: the cache beside each vault file, the home vault's folder
//! storage (a vault file in a synced folder, or on this PC only), reading a file from wherever its
//! vault keeps it, and the short grant that lets `attachments.read` hand one file out in chunks
//! after a single verification.
//!
//! A home vault without a sync account keeps its files in `<vault file>.files/`, beside it: that
//! folder is the cache and the storage at once. Before each write of the vault file the pending
//! files are put there (they usually are already), each save counts as a sync, and once a day the
//! files no item has used for 30 days are deleted from it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pass_core::attachments::FilesWaiting;
use pass_core::{PassError, Vault};
use zeroize::Zeroizing;

use super::{Agent, VaultRef};
use crate::clock::Instant;

/// How long a file read with `attachments.read` stays open for its next chunks.
pub(crate) const READ_GRANT: Duration = Duration::from_secs(120);
/// How often the folder storage is cleaned of unused files.
const GC_EVERY_MS: i64 = 24 * 60 * 60 * 1000;

/// Where an open vault keeps its files, besides this device's cache.
#[derive(Clone, Debug)]
pub enum FileRemote {
    /// The folder beside the vault file (`<vault file>.files`).
    Folder(PathBuf),
    /// The vault's WebDAV server, Passyble Server or Passyble Cloud.
    #[cfg(feature = "webdav")]
    WebDav(pass_core::WebDavConfig),
    /// Google Drive: the host holds the token ([`crate::Ui::download_file`]).
    GDrive,
    /// Nowhere this agent can reach.
    Nowhere,
}

/// A file `attachments.read` decrypted, kept for its next chunks until [`READ_GRANT`] passes or
/// its last chunk is read.
pub(crate) struct OpenFile {
    pub item_id: String,
    pub attachment_id: String,
    pub data: Zeroizing<Vec<u8>>,
    pub at: Instant,
}

#[derive(Default)]
pub(crate) struct FilesRuntime {
    pub open: Option<OpenFile>,
    /// When the folder storage was last cleaned (Unix ms).
    gc_at: i64,
}

#[cfg(not(target_arch = "wasm32"))]
fn folder_store(path: &Path) -> Arc<dyn pass_core::attachments::BlobStore> {
    pass_core::attachments::folder_blob_store(path.to_string_lossy().into_owned())
}

/// The core's own "File not available yet" for `item_id`'s file (or its "no such file").
fn not_available(vault: &Vault, item_id: &str, attachment_id: &str) -> PassError {
    let empty: Arc<dyn pass_core::attachments::BlobStore> = pass_core::attachments::MemoryBlobStore::new();
    match vault.attachment_read(empty, item_id.to_string(), attachment_id.to_string()) {
        Err(e) => e,
        Ok(_) => PassError::NotFound(String::new()),
    }
}

impl Agent {
    pub(crate) fn files(&self) -> std::sync::MutexGuard<'_, FilesRuntime> {
        self.files.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Gives `vault`, read from `path`, its cache of files beside that file (desktop hosts).
    pub(crate) fn attach_file_cache(&self, vault: &Vault, path: &Path) {
        #[cfg(not(target_arch = "wasm32"))]
        if self.store.files_beside() {
            vault.set_attachment_cache(Some(folder_store(path)));
        }
        let _ = (vault, path);
    }

    /// The home vault file when its folder is its files' storage: a desktop host without a WebDAV,
    /// Passyble or Google Drive account.
    fn folder_storage(&self) -> Option<PathBuf> {
        if !self.store.files_beside() || self.has_sync_account() {
            return None;
        }
        Some(self.cfg().vault_path.clone())
    }

    /// Before the home vault file at `path` is written: with folder storage, the files waiting
    /// for upload go into the folder first, so no copy of the vault file names a file the folder
    /// lacks.
    pub(crate) fn files_before_write(&self, vault: &Vault, path: &Path) {
        if self.folder_storage().as_deref() != Some(path) || vault.attachments_pending().is_empty()
        {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        match vault.attachments_upload(folder_store(path)) {
            Ok(_) => {
                if let Some(w) = vault.attachments_waiting() {
                    crate::say!("pass-agent: files not stored beside the vault: {}", w.message);
                }
            }
            Err(e) => crate::say!("pass-agent: files not stored beside the vault: {e}"),
        }
    }

    /// The open vaults with attached files their storage wouldn't take at the last sync, and why.
    /// Their passwords synced. For the app to say so; files that only wait for the next sync
    /// aren't listed. No network.
    pub fn files_waiting(&self) -> Vec<(VaultRef, FilesWaiting)> {
        let Some(opened) = self.opened() else {
            return Vec::new();
        };
        opened
            .0
            .into_iter()
            .filter_map(|(vault_ref, vault)| {
                let waiting = vault.attachments_waiting().filter(|w| w.reason.is_some())?;
                Some((vault_ref, waiting))
            })
            .collect()
    }

    /// After a save of the home vault: with folder storage, the save counts as a sync, and once a
    /// day the files no item has used for 30 days leave the folder.
    pub(crate) fn files_after_save(&self) {
        let Some(path) = self.folder_storage() else {
            return;
        };
        let Some(vault) = self.state().vault.clone() else {
            return;
        };
        let now = self.unix_ms();
        vault.attachments_synced(now);
        if !files_gc_due(&mut self.files(), now) {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            // The cache is that same folder.
            if let Err(e) = vault.attachments_collect_folder(folder_store(&path), now) {
                crate::say!("pass-agent: unused files not cleaned up: {e}");
            }
            if vault.is_dirty() {
                self.save_soon();
            }
        }
        let _ = path;
    }

    /// Where open vault `vault_ref` keeps its files besides this device.
    pub fn file_remote(&self, vault_ref: &VaultRef) -> FileRemote {
        if vault_ref.home {
            if let Some(path) = self.folder_storage() {
                return FileRemote::Folder(path);
            }
            let config = self.cfg();
            #[cfg(feature = "gdrive")]
            if config.gdrive.is_some() {
                return FileRemote::GDrive;
            }
            #[cfg(feature = "webdav")]
            if let Some(webdav) = config.webdav.clone() {
                return FileRemote::WebDav(webdav);
            }
            let _ = &config;
            return FileRemote::Nowhere;
        }
        let state = self.state();
        let Some(open) = state
            .linked
            .open
            .iter()
            .find(|o| o.id == vault_ref.id)
        else {
            return FileRemote::Nowhere;
        };
        let Some(config) = state.linked.configs.iter().find(|c| c.key == open.key) else {
            return FileRemote::Nowhere;
        };
        #[cfg(feature = "webdav")]
        if let Some(webdav) = config.webdav.clone() {
            return FileRemote::WebDav(webdav);
        }
        if self.store.files_beside() {
            return FileRemote::Folder(config.path.clone());
        }
        FileRemote::Nowhere
    }

    /// File `attachment_id` of item `item_id` in open vault `vault` (`vault_ref`): from this
    /// device, else from where the vault keeps its files (kept in the cache then). `NotFound`
    /// with the core's "File not available yet" while it isn't there. Blocking (network).
    pub fn read_file(
        &self,
        vault_ref: &VaultRef,
        vault: &Arc<Vault>,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>, PassError> {
        if let Some(data) =
            vault.attachment_read_local(item_id.to_string(), attachment_id.to_string())?
        {
            return Ok(data);
        }
        match self.file_remote(vault_ref) {
            #[cfg(not(target_arch = "wasm32"))]
            FileRemote::Folder(path) => vault.attachment_read(
                folder_store(&path),
                item_id.to_string(),
                attachment_id.to_string(),
            ),
            #[cfg(feature = "webdav")]
            FileRemote::WebDav(config) => pass_core::attachments::webdav_file_read(
                vault.clone(),
                config,
                item_id.to_string(),
                attachment_id.to_string(),
            ),
            FileRemote::GDrive => self
                .ui
                .download_file(vault, item_id, attachment_id)
                .unwrap_or_else(|| Err(not_available(vault, item_id, attachment_id))),
            _ => Err(not_available(vault, item_id, attachment_id)),
        }
    }

    /// Forgets the file `attachments.read` kept open (on lock).
    pub(crate) fn close_open_file(&self) {
        self.files().open = None;
    }
}

/// Whether the daily clean-up of the folder storage is due at `now`; if so, it counts as run.
fn files_gc_due(rt: &mut FilesRuntime, now: i64) -> bool {
    if rt.gc_at != 0 && now.saturating_sub(rt.gc_at) < GC_EVERY_MS {
        return false;
    }
    rt.gc_at = now;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_is_cleaned_once_a_day() {
        let mut rt = FilesRuntime::default();
        assert!(files_gc_due(&mut rt, 1_000));
        assert!(!files_gc_due(&mut rt, 1_000 + GC_EVERY_MS - 1));
        assert!(files_gc_due(&mut rt, 1_000 + GC_EVERY_MS));
    }
}
