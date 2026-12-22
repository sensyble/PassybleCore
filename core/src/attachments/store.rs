//! Where blobs are kept: the [`BlobStore`] trait (implemented by the platforms through UniFFI, by
//! a folder next to the vault file, by WebDAV and Google Drive), and its async form the sync code
//! runs over.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::{PassError, Result};

use super::{blob, NotStored};

/// Why a [`BlobStore`] call failed. Its own type (not `PassError`) so the apps' implementations
/// can throw it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum BlobStoreError {
    /// The storage can't be read or written now (offline, full, permission taken away). `detail`
    /// is shown to the user after "Files: ".
    #[error("{detail}")]
    Unavailable { detail: String },
    /// The storage needs the user to sign in again (a cloud account).
    #[error("{detail}")]
    AuthRequired { detail: String },
}

#[cfg(feature = "uniffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for BlobStoreError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        BlobStoreError::Unavailable { detail: e.reason }
    }
}

impl From<BlobStoreError> for PassError {
    fn from(e: BlobStoreError) -> Self {
        match e {
            BlobStoreError::Unavailable { detail } => PassError::Network(crate::i18n::tr!(
                "attachments.storage_failed",
                detail = detail
            )),
            BlobStoreError::AuthRequired { detail } => PassError::AuthRequired(detail),
        }
    }
}

/// What a [`BlobStore`] call returns.
pub type BlobResult<T> = std::result::Result<T, BlobStoreError>;

/// A place for blobs, by blob id. Blobs never change: `put` of an id that is there already may
/// keep the stored copy. Used for the storage next to the vault file (a folder, iCloud Drive,
/// Android's storage access framework) and for the device's local cache of downloaded files.
///
/// Platforms implement it (UniFFI callback interface). Calls block; the core makes them from the
/// thread that called it.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait BlobStore: Send + Sync {
    /// Stores blob `id`.
    fn put(&self, id: String, blob: Vec<u8>) -> BlobResult<()>;
    /// Blob `id`, `None` if it isn't there.
    fn get(&self, id: String) -> BlobResult<Option<Vec<u8>>>;
    /// Deletes blob `id`; done when it isn't there.
    fn delete(&self, id: String) -> BlobResult<()>;
    /// The ids of the blobs there (other names may be listed too; they are ignored).
    fn list(&self) -> BlobResult<Vec<String>>;
}

/// Blobs in memory, for tests and for hosts that keep their own storage.
#[derive(Default)]
pub struct MemoryBlobStore {
    blobs: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBlobStore {
    pub fn new() -> Arc<MemoryBlobStore> {
        Arc::default()
    }

    fn blobs(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.blobs.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl BlobStore for MemoryBlobStore {
    fn put(&self, id: String, blob: Vec<u8>) -> BlobResult<()> {
        self.blobs().insert(id, blob);
        Ok(())
    }

    fn get(&self, id: String) -> BlobResult<Option<Vec<u8>>> {
        Ok(self.blobs().get(&id).cloned())
    }

    fn delete(&self, id: String) -> BlobResult<()> {
        self.blobs().remove(&id);
        Ok(())
    }

    fn list(&self) -> BlobResult<Vec<String>> {
        Ok(self.blobs().keys().cloned().collect())
    }
}

/// Blobs as files in a folder: `<vault file>.files/<id>` for folder sync (a synced folder, a USB
/// stick) and the desktop app's local cache. Writes go to a temporary file renamed into place.
#[cfg(not(target_arch = "wasm32"))]
pub struct FolderBlobStore {
    dir: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FolderBlobStore {
    /// The store next to the vault file at `vault_file` (`<vault_file>.files`).
    pub fn beside(vault_file: impl AsRef<std::path::Path>) -> FolderBlobStore {
        let mut dir = vault_file.as_ref().as_os_str().to_owned();
        dir.push(".files");
        FolderBlobStore { dir: dir.into() }
    }

    /// A store in folder `dir`.
    pub fn in_folder(dir: impl Into<std::path::PathBuf>) -> FolderBlobStore {
        FolderBlobStore { dir: dir.into() }
    }

    fn path(&self, id: &str) -> BlobResult<std::path::PathBuf> {
        if !blob::is_id(id) {
            return Err(BlobStoreError::Unavailable {
                detail: crate::i18n::tr!("attachments.no_file"),
            });
        }
        Ok(self.dir.join(id))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn io_error(e: std::io::Error) -> BlobStoreError {
    BlobStoreError::Unavailable {
        detail: e.to_string(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl BlobStore for FolderBlobStore {
    fn put(&self, id: String, blob: Vec<u8>) -> BlobResult<()> {
        let path = self.path(&id)?;
        if path.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.dir).map_err(io_error)?;
        let tmp = self.dir.join(format!(".{id}.{}.tmp", blob::new_id()));
        // On the disk before it has its name: the folder may be the file's only home, and a power
        // cut must not leave an empty file under it.
        let written = std::fs::File::create(&tmp).and_then(|mut file| {
            std::io::Write::write_all(&mut file, &blob)?;
            file.sync_all()
        });
        written.and_then(|()| std::fs::rename(&tmp, &path)).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io_error(e)
        })
    }

    fn get(&self, id: String) -> BlobResult<Option<Vec<u8>>> {
        match std::fs::read(self.path(&id)?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(e)),
        }
    }

    fn delete(&self, id: String) -> BlobResult<()> {
        match std::fs::remove_file(self.path(&id)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_error(e)),
        }
    }

    fn list(&self) -> BlobResult<Vec<String>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_error(e)),
        };
        let mut ids: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|name| blob::is_id(name))
            .collect();
        ids.sort();
        Ok(ids)
    }
}

/// The folder store next to the vault file at `vault_file` (`<vault_file>.files/<id>`), for
/// folder sync and for a desktop cache. Not on Android or iOS, whose apps implement
/// [`BlobStore`] themselves.
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn folder_blob_store(vault_file: String) -> Arc<dyn BlobStore> {
    Arc::new(FolderBlobStore::beside(vault_file))
}

/// A blob storage the sync code talks to: [`BlobStore`] (blocking) or Google Drive over a
/// [`crate::http::Transport`] (the browser extension's exchange).
#[allow(async_fn_in_trait)]
pub(crate) trait Remote {
    async fn put(&self, id: &str, blob: &[u8]) -> std::result::Result<(), NotStored>;
    async fn get(&self, id: &str) -> Result<Option<Vec<u8>>>;
    async fn delete(&self, id: &str) -> Result<()>;
    async fn list(&self) -> Result<Vec<String>>;

    /// The error, once a request found no way to the storage at all. Later requests of this sync
    /// end with it at once, and so must the vault file's own sync: each would wait for the same
    /// connection again (10 seconds a time while a server is down).
    fn unreachable(&self) -> Option<PassError> {
        None
    }
}

/// A [`BlobStore`] as a [`Remote`]: every call answers at once.
pub(crate) struct Blocking<'a>(pub &'a dyn BlobStore);

impl Remote for Blocking<'_> {
    async fn put(&self, id: &str, blob: &[u8]) -> std::result::Result<(), NotStored> {
        Ok(self
            .0
            .put(id.to_string(), blob.to_vec())
            .map_err(PassError::from)?)
    }

    async fn get(&self, id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.get(id.to_string())?)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        Ok(self.0.delete(id.to_string())?)
    }

    async fn list(&self) -> Result<Vec<String>> {
        Ok(self
            .0
            .list()?
            .into_iter()
            .filter(|id| blob::is_id(id))
            .collect())
    }
}

/// Runs a future that never waits (one over [`Blocking`]) to its end.
pub(crate) fn ready<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(out) => out,
        Poll::Pending => unreachable!("a blocking blob store never waits"),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn a_folder_store_keeps_blobs_beside_the_vault_file() {
        let dir = std::env::temp_dir().join(format!("pass-files-{}", blob::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = FolderBlobStore::beside(dir.join("work.vault"));
        let id = blob::new_id();
        assert_eq!(store.list().unwrap(), Vec::<String>::new());
        assert_eq!(store.get(id.clone()).unwrap(), None);
        store.put(id.clone(), b"one".to_vec()).unwrap();
        // Blobs never change: a second put keeps the first.
        store.put(id.clone(), b"two".to_vec()).unwrap();
        assert_eq!(store.get(id.clone()).unwrap(), Some(b"one".to_vec()));
        assert!(dir.join("work.vault.files").join(&id).exists());
        std::fs::write(dir.join("work.vault.files").join("notes.txt"), b"x").unwrap();
        assert_eq!(store.list().unwrap(), vec![id.clone()]);
        assert!(store.get("../work.vault".into()).is_err());
        store.delete(id.clone()).unwrap();
        store.delete(id.clone()).unwrap();
        assert_eq!(store.list().unwrap(), Vec::<String>::new());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
