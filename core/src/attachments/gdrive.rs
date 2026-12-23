//! Blobs in Google Drive's app folder, beside the vault file: `pass-<vault id>.file-<blob id>`
//! with the vault id in `appProperties` (`pass_file_vault_id`), in the user's own Drive quota.
//! Over the same [`Transport`] as the vault's sync, so the browser extension drives it request by
//! request too.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
#[cfg(feature = "gdrive")]
use std::sync::Arc;

use crate::gdrive::{escape_query, Api, DriveFile, GDriveConfig};
use crate::http::{Exchange, Step, Transport};
use crate::vault::{SyncResult, Vault};
use crate::{PassError, Result};

use super::{blob, not_available, NotStored, Remote};

/// The `appProperties` key naming the vault a blob belongs to.
pub(crate) const PROP_FILE_VAULT_ID: &str = "pass_file_vault_id";

/// `pass-<vault id>.file-` (then the blob id).
fn name_prefix(vault_id: &str) -> String {
    format!("pass-{vault_id}.file-")
}

pub(crate) fn blob_file_name(vault_id: &str, id: &str) -> String {
    format!("{}{id}", name_prefix(vault_id))
}

/// Whether Drive file `file` is a blob of vault `vault_id` ("Remove vault from Google Drive"
/// deletes those too).
// Used by the apps' "Remove vault from Google Drive" only.
#[cfg_attr(not(feature = "gdrive"), allow(dead_code))]
pub(crate) fn is_blob_of(file: &DriveFile, vault_id: &str) -> bool {
    file.name.starts_with(&name_prefix(vault_id))
        || file
            .app_properties
            .get(PROP_FILE_VAULT_ID)
            .map(String::as_str)
            == Some(vault_id)
}

/// Vault `vault_id`'s blobs in the app folder.
pub(crate) struct DriveBlobs<'a, 'b, T> {
    pub api: &'a Api<'b, T>,
    pub vault_id: String,
    /// See [`Remote::unreachable`].
    unreachable: RefCell<Option<PassError>>,
}

impl<'a, 'b, T: Transport> DriveBlobs<'a, 'b, T> {
    pub(crate) fn new(api: &'a Api<'b, T>, vault_id: String) -> Self {
        DriveBlobs {
            api,
            vault_id,
            unreachable: RefCell::new(None),
        }
    }

    /// The files named like blob `id`. Everything but the daily listing starts here, with a
    /// request without a body: no answer means no connection, not an upload Drive cut off.
    async fn find(&self, id: &str) -> Result<Vec<DriveFile>> {
        self.reach(self.api.find(&blob_file_name(&self.vault_id, id)))
            .await
    }

    async fn reach<R>(&self, request: impl Future<Output = Result<R>>) -> Result<R> {
        if let Some(e) = self.unreachable() {
            return Err(e);
        }
        let answer = request.await;
        if let Err(e) = &answer {
            if super::is_text(e, &["pinning.cant_connect"]) {
                *self.unreachable.borrow_mut() = Some(e.clone());
            }
        }
        answer
    }
}

impl<T: Transport> Remote for DriveBlobs<'_, '_, T> {
    async fn put(&self, id: &str, bytes: &[u8]) -> std::result::Result<(), NotStored> {
        let name = blob_file_name(&self.vault_id, id);
        // Blobs never change: one there already (an upload whose answer was lost) is it.
        if !self.find(id).await?.is_empty() {
            return Ok(());
        }
        let props = HashMap::from([(PROP_FILE_VAULT_ID.to_string(), self.vault_id.clone())]);
        self.api.create_unpinned(&name, &props, bytes).await?;
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let files = self.find(id).await?;
        for file in files {
            if let Some(bytes) = self.api.download(&file.id).await? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        for file in self.find(id).await? {
            self.api.delete(&file.id).await?;
        }
        Ok(())
    }

    async fn list(&self) -> Result<Vec<String>> {
        let query = format!(
            "appProperties has {{ key='{PROP_FILE_VAULT_ID}' and value='{}' }} and trashed = false",
            escape_query(&self.vault_id)
        );
        let prefix = name_prefix(&self.vault_id);
        let mut ids: Vec<String> = self
            .reach(self.api.list(&query))
            .await?
            .into_iter()
            .filter_map(|f| f.name.strip_prefix(&prefix).map(str::to_string))
            .filter(|id| blob::is_id(id))
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    fn unreachable(&self) -> Option<PassError> {
        self.unreachable.borrow().clone()
    }
}

/// Google Drive as the vault's storage (`LocalFiles::storage`). Another Google account is told by
/// its missing vault file.
const STORAGE: &str = "gdrive";

/// The Google Drive sync with the file attachments: pending blobs first, then the vault file
/// (`crate::gdrive::sync_flow`), then the daily garbage collection.
pub(crate) async fn sync_flow_with_files<T: Transport>(
    api: &Api<'_, T>,
    vault: &Vault,
    config: &GDriveConfig,
) -> Result<SyncResult> {
    vault.refuse_old_copy()?;
    let blobs = DriveBlobs::new(api, vault.vault_id());
    let entered = super::entering_storage(vault, &blobs, STORAGE).await;
    super::upload_pending(vault, &blobs, STORAGE).await;
    if let Some(offline) = blobs.unreachable() {
        return Err(offline);
    }
    let mut result = crate::gdrive::sync_flow(api, vault, config).await?;
    super::after_sync(vault, &blobs, STORAGE, entered, result.created_remote).await;
    result.files_waiting = vault.attachments_waiting();
    Ok(result)
}

async fn get_flow<T: Transport>(
    api: &Api<'_, T>,
    vault_id: &str,
    blob_id: &str,
) -> Result<Vec<u8>> {
    if !blob::is_id(blob_id) {
        return Err(not_available());
    }
    let blobs = DriveBlobs::new(api, vault_id.to_string());
    blobs.get(blob_id).await?.ok_or_else(not_available)
}

#[cfg(feature = "gdrive")]
pub(crate) fn read_with(
    base: &crate::gdrive::Endpoints,
    vault: &Vault,
    config: &GDriveConfig,
    item_id: &str,
    attachment_id: &str,
) -> Result<Vec<u8>> {
    crate::gdrive::blocking::run(base, &config.access_token, async |api| {
        let blobs = DriveBlobs::new(api, vault.vault_id());
        super::read_file(vault, &blobs, item_id, attachment_id).await
    })
}

/// File `attachment_id` of item `item_id`: from this device if it has it, else downloaded from
/// Google Drive and kept in the cache. `NotFound` with `attachments.not_available` ("File not
/// available yet") while the blob isn't there. Blocking.
#[cfg(feature = "gdrive")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn gdrive_file_read(
    vault: Arc<Vault>,
    config: GDriveConfig,
    item_id: String,
    attachment_id: String,
) -> Result<Vec<u8>> {
    read_with(
        &crate::gdrive::Endpoints::google(),
        &vault,
        &config,
        &item_id,
        &attachment_id,
    )
}

/// The encrypted blob `blob_id` of vault `vault_id` on Google Drive, for copying a file to another
/// vault (`Vault::attachments_unavailable`, then `Vault::attachment_stage`). `NotFound` with
/// `attachments.not_available` if it isn't there. Blocking.
#[cfg(feature = "gdrive")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn gdrive_file_get(access_token: String, vault_id: String, blob_id: String) -> Result<Vec<u8>> {
    crate::gdrive::blocking::run(
        &crate::gdrive::Endpoints::google(),
        &access_token,
        async |api| get_flow(api, &vault_id, &blob_id).await,
    )
}

pub(crate) fn get_exchange_with(
    base: crate::gdrive::Endpoints,
    access_token: String,
    vault_id: String,
    blob_id: String,
) -> (Exchange<Vec<u8>>, Step<Vec<u8>>) {
    crate::gdrive::exchange_with(base, access_token, async move |api| {
        get_flow(api, &vault_id, &blob_id).await
    })
}

/// [`gdrive_file_get`] driven by the host request by request (the browser extension): the
/// encrypted blob, to keep (IndexedDB) and open with `Vault::attachment_open`. Pending blobs go
/// up with `gdrive_sync_exchange`, which uploads them before the vault file.
pub fn gdrive_file_get_exchange(
    access_token: String,
    vault_id: String,
    blob_id: String,
) -> (Exchange<Vec<u8>>, Step<Vec<u8>>) {
    get_exchange_with(
        crate::gdrive::Endpoints::google(),
        access_token,
        vault_id,
        blob_id,
    )
}
