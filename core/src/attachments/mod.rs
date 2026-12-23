//! File attachments: each file is an immutable encrypted blob ([`blob`], PSBF version 1) stored
//! next to the vault file, never inside it, and referenced by an [`AttachmentRef`] in its item.
//! The reference holds the file's own key and is sealed with the item, so the vault key protects
//! the file key.
//!
//! Where blobs live:
//! - WebDAV, Passyble Server and Cloud: `<vault file URL>.files/<id>` ([`webdav`]).
//! - Google Drive: `pass-<vault id>.file-<id>` in the app folder ([`gdrive`]).
//! - A folder, iCloud Drive, Android's storage access framework: a [`BlobStore`], the folder one
//!   beside the vault file ([`FolderBlobStore`]) or the app's own.
//!
//! A new file is kept on the device (the local cache set with [`Vault::set_attachment_cache`],
//! or in memory) and marked pending; the next sync uploads pending blobs before the vault file,
//! so other devices rarely see a reference before its blob. A blob that can't go up (a server
//! without files, no room, too large, offline) never holds back the vault file: it stays pending
//! and [`Vault::attachments_waiting`] says why. A file downloads when opened ("File not available
//! yet" while its blob hasn't arrived) and is kept in the cache.
//!
//! Each device keeps, in its local vault file only, which blobs wait for upload and since when
//! each stored blob has had no reference ([`gc`]): one without a reference for 30 days is
//! deleted, if the vault synced in the last 24 hours. Items in the trash keep their files.

mod archive;
mod blob;
pub(crate) mod gc;
#[cfg(feature = "gdrive-core")]
pub(crate) mod gdrive;
mod store;
#[cfg(feature = "webdav")]
pub(crate) mod webdav;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::i18n::tr;
use crate::model::{AttachmentRef, Item};
use crate::vault::Vault;
use crate::{now_ms, PassError, Result};

pub use archive::{export_archive, import_archive, ArchiveExport, ArchiveImport, MissingFile};
pub use blob::is_file_blob;
#[cfg(feature = "gdrive-core")]
pub use gdrive::gdrive_file_get_exchange;
#[cfg(feature = "gdrive")]
pub use gdrive::{gdrive_file_get, gdrive_file_read};
#[cfg(not(target_arch = "wasm32"))]
pub use store::{folder_blob_store, FolderBlobStore};
pub(crate) use store::{ready, Blocking, Remote};
pub use store::{BlobResult, BlobStore, BlobStoreError, MemoryBlobStore};
#[cfg(feature = "webdav")]
pub use webdav::{webdav_file_get, webdav_file_read};

/// The largest file, 10 MiB: the same as a file Send ([`crate::SEND_MAX_BYTES`]).
pub const MAX_FILE_BYTES: u64 = crate::SEND_MAX_BYTES;
/// The most files on one item.
pub const MAX_ITEM_FILES: usize = 50;
/// Past this much (1 GiB) in one vault's files, the apps say the storage may run short.
pub const FILES_WARNING_BYTES: u64 = 1024 * 1024 * 1024;
/// A server that can't hold files is asked again after an hour (or once the vault is opened again).
const NO_FILES_FOR_MS: i64 = 60 * 60 * 1000;
/// Uploaded files whose vault file didn't sync for this long go up again: 7 days, well before
/// another device deletes a file it has seen without a reference for 30.
const SENT_FOR_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// After this many files failed for no reason that names the storage, the rest wait too.
const MAX_FAILURES: u32 = 3;
/// Longest file name kept, in characters.
const MAX_NAME_CHARS: usize = 255;

/// The device-local part of the attachments' state, kept sealed in the local vault file
/// (`VaultFile::local_files`) and never uploaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalFiles {
    /// Blobs made or received here that the vault's storage doesn't have yet.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending: BTreeSet<String>,
    /// Stored blobs without a reference: blob id to when this device first saw that (Unix ms).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unreferenced: BTreeMap<String, i64>,
    /// When the garbage collector last listed the storage (Unix ms).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gc_at: i64,
    /// This vault has had files on this device: only then does the collector list the storage.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seen: bool,
    /// Blobs uploaded since the vault file last synced, and when (Unix ms). Other devices don't
    /// know them yet and may delete them as unused after 30 days, so when the vault file doesn't
    /// follow in time they go up again ([`SENT_FOR_MS`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sent: BTreeMap<String, i64>,
    /// The storage the vault last synced with (a key of its address): with another one, the files
    /// it lacks go up again ([`entering_storage`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

impl LocalFiles {
    pub(crate) fn is_empty(&self) -> bool {
        *self == LocalFiles::default()
    }
}

/// Everything the vault keeps about files on this device: [`LocalFiles`], and in memory only the
/// blobs held here for lack of a cache, the cache, and when the vault last synced.
#[derive(Default)]
pub(crate) struct FilesState {
    pub local: LocalFiles,
    /// Blobs kept in memory: pending ones when there is no cache (or it failed), and blobs handed
    /// over by the host ([`Vault::attachment_stage`]).
    pub staged: HashMap<String, Vec<u8>>,
    /// The device's local ciphertext cache ([`Vault::set_attachment_cache`]).
    pub cache: Option<Arc<dyn BlobStore>>,
    /// The last sync that went through (Unix ms), in memory only.
    pub synced_at: Option<i64>,
    /// Why the last upload left files waiting, with the words for it.
    pub why_waiting: Option<(FilesWaitReason, String)>,
    /// A storage that can't hold files (a server from before them) and until when it isn't asked
    /// again (Unix ms).
    pub no_files: Option<(String, i64)>,
}

impl FilesState {
    /// The vault file synced at `now`: every other device can learn of the uploaded files.
    pub(crate) fn synced(&mut self, now: i64) {
        self.synced_at = Some(now);
        self.local.sent.clear();
    }

    /// Whether `storage` said a moment ago that it can't hold files.
    fn holds_no_files(&self, storage: &str, now: i64) -> bool {
        self.no_files
            .as_ref()
            .is_some_and(|(s, until)| s == storage && (0..NO_FILES_FOR_MS).contains(&(until - now)))
    }

    pub(crate) fn with_local(local: LocalFiles) -> FilesState {
        FilesState {
            local,
            ..Default::default()
        }
    }
}

/// A file just attached ([`Vault::attachment_add`]).
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct NewAttachment {
    /// The new reference (in `item` too).
    pub attachment: AttachmentRef,
    /// The item as saved.
    pub item: Item,
    /// The encrypted blob. The vault keeps it for the next sync already; hosts that keep blobs
    /// themselves (the browser extension) store it too.
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for NewAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAttachment")
            .field("attachment", &self.attachment)
            .field("blob_len", &self.blob.len())
            .finish_non_exhaustive()
    }
}

/// How much a vault's files take ([`Vault::attachments_usage`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FilesUsage {
    /// Distinct files referenced by the vault's items (the trash included).
    pub files: u32,
    /// Their size in bytes, before encryption.
    pub bytes: u64,
    /// Past [`FILES_WARNING_BYTES`]: say the storage may run short.
    pub over_warning: bool,
}

/// Why attached files wait on this device ([`FilesWaiting`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum FilesWaitReason {
    /// The server has no place for files: a Passyble Server from before 0.2.0.
    ServerTooOld,
    /// The storage or the account's quota is full.
    StorageFull,
    /// The server doesn't take files this large.
    TooLarge,
    /// The storage couldn't be reached.
    Offline,
    /// This device doesn't have the files (they were copied from another vault, say):
    /// [`Vault::attachments_unavailable`].
    NotOnThisDevice,
    /// Anything else; the message has the storage's answer.
    Failed,
}

impl FilesWaitReason {
    /// `server_too_old`, `storage_full`, `too_large`, `offline`, `not_on_this_device`, `failed`.
    pub fn as_str(self) -> &'static str {
        match self {
            FilesWaitReason::ServerTooOld => "server_too_old",
            FilesWaitReason::StorageFull => "storage_full",
            FilesWaitReason::TooLarge => "too_large",
            FilesWaitReason::Offline => "offline",
            FilesWaitReason::NotOnThisDevice => "not_on_this_device",
            FilesWaitReason::Failed => "failed",
        }
    }
}

/// Attached files on this device that the vault's storage doesn't have yet
/// ([`Vault::attachments_waiting`]). They are tried again at every sync.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FilesWaiting {
    pub files: u32,
    /// Their size in bytes, before encryption.
    pub bytes: u64,
    /// Why the last sync left them; `None` when none has tried yet.
    pub reason: Option<FilesWaitReason>,
    /// The reason in words for the user, in the core's language; empty without one.
    pub message: String,
}

/// The limits on files, for the apps' messages.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AttachmentLimits {
    pub max_file_bytes: u64,
    pub max_item_files: u32,
    pub warning_bytes: u64,
}

/// [`MAX_FILE_BYTES`], [`MAX_ITEM_FILES`] and [`FILES_WARNING_BYTES`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn attachment_limits() -> AttachmentLimits {
    AttachmentLimits {
        max_file_bytes: MAX_FILE_BYTES,
        max_item_files: MAX_ITEM_FILES as u32,
        warning_bytes: FILES_WARNING_BYTES,
    }
}

pub(crate) fn not_available() -> PassError {
    PassError::NotFound(tr!("attachments.not_available"))
}

fn no_file() -> PassError {
    PassError::NotFound(tr!("attachments.no_file"))
}

fn too_many() -> PassError {
    PassError::InvalidInput(tr!("limits.attachments"))
}

/// A file name as kept: the last part of a path, trimmed, without control characters, at most
/// [`MAX_NAME_CHARS`]; `file` if nothing is left.
fn clean_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    match cleaned.trim() {
        "" => "file".into(),
        t => t.to_string(),
    }
}

/// The reference `attachment_id` of item `item_id` (live or in the trash).
fn find(vault: &Vault, item_id: &str, attachment_id: &str) -> Result<AttachmentRef> {
    let item = vault
        .item_live_or_trashed(item_id)
        .ok_or_else(|| PassError::NotFound(tr!("vault.no_item")))?;
    item.attachments
        .into_iter()
        .find(|a| a.id == attachment_id)
        .ok_or_else(no_file)
}

/// The ids of every blob the vault's items reference.
fn referenced(vault: &Vault) -> HashSet<String> {
    vault
        .attachment_refs()
        .into_iter()
        .map(|(_, a)| a.id)
        .collect()
}

fn cache_of(vault: &Vault) -> Option<Arc<dyn BlobStore>> {
    vault.files_state(|s| s.cache.clone())
}

/// Blob `id` if this device has it: held in memory, or in the cache.
fn local_blob(vault: &Vault, cache: Option<&dyn BlobStore>, id: &str) -> Option<Vec<u8>> {
    if let Some(blob) = vault.files_state(|s| s.staged.get(id).cloned()) {
        return Some(blob);
    }
    cache.and_then(|c| c.get(id.to_string()).ok().flatten())
}

/// Keeps blob `id` on this device (in the cache, else in memory) and marks it for upload. Without
/// `blob` it is marked only: [`Vault::attachments_unavailable`] lists it until the host hands it
/// over.
fn keep_local(vault: &Vault, id: &str, blob: Option<Vec<u8>>) {
    // Marked first: the collector empties the cache of blobs that are neither referenced as of
    // its start nor pending, and may be running.
    vault.files_state(|s| {
        s.local.pending.insert(id.to_string());
        s.local.seen = true;
    });
    let cached = match (&blob, cache_of(vault)) {
        (Some(bytes), Some(cache)) => cache.put(id.to_string(), bytes.clone()).is_ok(),
        _ => false,
    };
    if let (Some(bytes), false) = (blob, cached) {
        vault.files_state(|s| s.staged.insert(id.to_string(), bytes));
    }
}

/// A new reference for `data` and its encrypted blob (a new id and key), within the size limit.
/// The caller adds the reference to an item and hands the blob to [`keep_local`].
pub(crate) fn prepare_file(
    name: &str,
    mime: &str,
    data: &[u8],
) -> Result<(AttachmentRef, Vec<u8>)> {
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(blob::too_large());
    }
    let id = blob::new_id();
    let key = crate::crypto::random_bytes::<32>();
    let blob = blob::seal(&id, &key, data)?;
    let attachment = AttachmentRef {
        id,
        name: clean_name(name),
        mime: mime.trim().chars().take(MAX_NAME_CHARS).collect(),
        size: data.len() as u64,
        key: key.to_vec(),
        created_at: now_ms(),
    };
    Ok((attachment, blob))
}

/// After an import was written: keeps the blobs of the imported files that live items now
/// reference (an entry skipped as a duplicate or whose write failed leaves its blob out), to be
/// uploaded at the next sync like any new attachment.
pub(crate) fn keep_imported(vault: &Vault, blobs: &[(String, Vec<u8>)]) {
    if blobs.is_empty() {
        return;
    }
    let referenced: std::collections::HashSet<String> = vault
        .items()
        .iter()
        .flat_map(|i| i.attachments.iter().map(|a| a.id.clone()))
        .collect();
    for (id, blob) in blobs {
        if referenced.contains(id) {
            keep_local(vault, id, Some(blob.clone()));
        }
    }
}

/// After item `item` was copied from `source` into `target` (`Vault::copy_item_to`,
/// `Vault::move_item_to`): `target` uploads its files to its own storage at its next sync, from
/// the blobs `source` has on this device. The others are listed by
/// [`Vault::attachments_unavailable`] for the host to fetch from `source`'s storage.
pub(crate) fn adopt(source: &Vault, target: &Vault, item: &Item) {
    if item.attachments.is_empty() {
        return;
    }
    let cache = cache_of(source);
    for attachment in &item.attachments {
        let blob = local_blob(source, cache.as_deref(), &attachment.id);
        keep_local(target, &attachment.id, blob);
    }
}

/// Why a storage didn't take a blob ([`Remote::put`]).
#[derive(Debug)]
pub(crate) struct NotStored {
    pub reason: FilesWaitReason,
    pub error: PassError,
}

fn is_text(e: &PassError, keys: &[&str]) -> bool {
    let PassError::Network(message) = e else {
        return false;
    };
    keys.iter()
        .any(|key| crate::i18n::core_message_is(message.clone(), key.to_string()))
}

impl From<PassError> for NotStored {
    fn from(error: PassError) -> NotStored {
        let reason = if is_text(
            &error,
            &[
                "webdav.quota_reached",
                "webdav.quota_reached_detail",
                "gdrive.storage_full",
            ],
        ) {
            FilesWaitReason::StorageFull
        } else if is_text(&error, &["net.too_large"]) {
            FilesWaitReason::TooLarge
        } else if is_text(&error, &["pinning.cant_connect"]) {
            FilesWaitReason::Offline
        } else {
            FilesWaitReason::Failed
        };
        NotStored { reason, error }
    }
}

impl NotStored {
    /// The words for the user.
    fn message(&self) -> String {
        match self.reason {
            // The server's own words say whose quota it is and what to do.
            FilesWaitReason::StorageFull
                if is_text(&self.error, &["webdav.quota_reached_detail"]) =>
            {
                error_words(&self.error)
            }
            FilesWaitReason::Failed => error_words(&self.error),
            reason => reason_words(reason),
        }
    }
}

/// An error's text without its English kind prefix.
fn error_words(e: &PassError) -> String {
    match e {
        PassError::AuthRequired(m)
        | PassError::Network(m)
        | PassError::Conflict(m)
        | PassError::NotFound(m)
        | PassError::Corrupt(m)
        | PassError::Crypto(m)
        | PassError::InvalidInput(m)
        | PassError::CertificateChanged(m) => m.clone(),
        PassError::InvalidPassword => e.to_string(),
    }
}

fn reason_words(reason: FilesWaitReason) -> String {
    match reason {
        FilesWaitReason::ServerTooOld => tr!("attachments.waiting.server_too_old"),
        FilesWaitReason::StorageFull => tr!("attachments.waiting.storage_full"),
        FilesWaitReason::TooLarge => tr!("attachments.waiting.too_large"),
        FilesWaitReason::Offline => tr!("attachments.waiting.offline"),
        FilesWaitReason::NotOnThisDevice => tr!("attachments.waiting.not_on_device"),
        FilesWaitReason::Failed => String::new(),
    }
}

/// Marks the vault's files this device has and `remote` lacks for upload, when the vault wasn't
/// last synced with this `storage`: they were stored somewhere else (a folder, another server) and
/// would never arrive here otherwise. `false`: `remote` couldn't be listed, to be tried again at
/// the next sync.
pub(crate) async fn entering_storage<R: Remote>(vault: &Vault, remote: &R, storage: &str) -> bool {
    let (known, no_files) = vault.files_state(|s| {
        (
            s.local.storage.as_deref() == Some(storage),
            s.holds_no_files(storage, now_ms()),
        )
    });
    if known {
        return true;
    }
    if no_files {
        return false;
    }
    mark_missing(vault, remote).await.is_ok()
}

async fn mark_missing<R: Remote>(vault: &Vault, remote: &R) -> Result<()> {
    let mut ids = referenced(vault);
    let (staged, cache) = vault.files_state(|s| {
        ids.retain(|id| !s.local.pending.contains(id));
        (
            s.staged.keys().cloned().collect::<HashSet<_>>(),
            s.cache.clone(),
        )
    });
    if ids.is_empty() {
        return Ok(());
    }
    let cached: HashSet<String> = cache
        .and_then(|c| c.list().ok())
        .unwrap_or_default()
        .into_iter()
        .collect();
    ids.retain(|id| staged.contains(id) || cached.contains(id));
    if ids.is_empty() {
        return Ok(());
    }
    let stored: HashSet<String> = remote.list().await?.into_iter().collect();
    vault.files_state(|s| {
        s.local
            .pending
            .extend(ids.into_iter().filter(|id| !stored.contains(id)))
    });
    Ok(())
}

/// Uploads the vault's pending blobs to `remote`, before the vault file goes up. Returns how many
/// went up. It never fails: whatever keeps a blob from its place (a server without files, no
/// room, one bad blob, no connection) must not keep the passwords from syncing. Such a blob stays
/// pending for the next sync, [`Vault::attachments_waiting`] says why, and an error that concerns
/// the vault file too is told by the vault file's own sync right after. A pending blob no item
/// references any more is dropped.
pub(crate) async fn upload_pending<R: Remote>(vault: &Vault, remote: &R, storage: &str) -> u32 {
    let now = now_ms();
    let (pending, cache, no_files) = vault.files_state(|s| {
        // Uploaded, but the vault file never followed: another device may have deleted them.
        let late: Vec<String> = s
            .local
            .sent
            .iter()
            .filter(|(_, &at)| !(0..SENT_FOR_MS).contains(&now.saturating_sub(at)))
            .map(|(id, _)| id.clone())
            .collect();
        for id in late {
            s.local.sent.remove(&id);
            s.local.pending.insert(id);
        }
        let no_files = s.holds_no_files(storage, now);
        if !no_files {
            s.no_files = None;
            s.why_waiting = None;
        }
        (
            s.local.pending.iter().cloned().collect::<Vec<_>>(),
            s.cache.clone(),
            no_files,
        )
    });
    if pending.is_empty() {
        return 0;
    }
    // Read after the pending ones: a blob is marked once its item is saved, so one attached right
    // now is never taken for one no item references.
    let mut refs: HashMap<String, Vec<AttachmentRef>> = HashMap::new();
    for (_, a) in vault.attachment_refs() {
        refs.entry(a.id.clone()).or_default().push(a);
    }
    let (mut pending, dropped): (Vec<_>, Vec<_>) =
        pending.into_iter().partition(|id| refs.contains_key(id));
    if !dropped.is_empty() {
        vault.files_state(|s| {
            for id in &dropped {
                s.local.pending.remove(id);
                s.staged.remove(id);
            }
        });
    }
    if no_files {
        return 0;
    }
    // The smallest first: once one is refused, the larger ones aren't sent for nothing.
    pending.sort_by_key(|id| refs[id][0].size);
    let mut uploaded = 0;
    let mut failures = 0;
    let mut missing = false;
    let mut why: Option<(FilesWaitReason, String)> = None;
    for id in pending {
        // A damaged copy must not become the file every other device gets.
        let sound = |bytes: &Vec<u8>| refs[&id].iter().any(|a| blob::open(a, bytes).is_ok());
        let Some(bytes) = local_blob(vault, cache.as_deref(), &id).filter(sound) else {
            missing = true;
            continue;
        };
        if let Err(e) = remote.put(&id, &bytes).await {
            if why.is_none() || e.reason != FilesWaitReason::Failed {
                why = Some((e.reason, e.message()));
            }
            failures += 1;
            // Signed out or another certificate: the vault file's sync says so next.
            let refused = matches!(
                &e.error,
                PassError::AuthRequired(_) | PassError::CertificateChanged(_)
            ) || is_text(&e.error, &["webdav.auth_failed"]);
            if refused || e.reason != FilesWaitReason::Failed || failures >= MAX_FAILURES {
                break;
            }
            continue;
        }
        // Held in memory for lack of a cache: into the cache now if there is one.
        let staged = vault.files_state(|s| s.staged.contains_key(&id));
        let cached = staged
            && cache
                .as_deref()
                .is_some_and(|c| c.put(id.clone(), bytes).is_ok());
        vault.files_state(|s| {
            s.local.pending.remove(&id);
            s.local.sent.insert(id.clone(), now);
            if cached {
                s.staged.remove(&id);
            }
        });
        uploaded += 1;
    }
    if why.is_none() && missing {
        let reason = FilesWaitReason::NotOnThisDevice;
        why = Some((reason, reason_words(reason)));
    }
    vault.files_state(|s| {
        if matches!(why, Some((FilesWaitReason::ServerTooOld, _))) {
            s.no_files = Some((storage.to_string(), now + NO_FILES_FOR_MS - 1));
        }
        s.why_waiting = why;
    });
    uploaded
}

/// After the vault file synced: notes the storage and the time, uploads again what a storage that
/// started empty lacks, and runs the collector if it is due. `entered`: what
/// [`entering_storage`] answered; `created`: the vault file was new there. A failure here doesn't
/// fail the sync (the next one tries again).
pub(crate) async fn after_sync<R: Remote>(
    vault: &Vault,
    remote: &R,
    storage: &str,
    entered: bool,
    created: bool,
) {
    let known = vault.files_state(|s| {
        let known = s.local.storage.as_deref() == Some(storage);
        if entered && !known && s.local.seen {
            s.local.storage = Some(storage.to_string());
        }
        known
    });
    // The same address, but the vault file was gone (another account, a folder that was emptied):
    // its files are too.
    if known && created && mark_missing(vault, remote).await.is_ok() {
        upload_pending(vault, remote, storage).await;
    }
    let now = now_ms();
    if vault.files_state(|s| s.holds_no_files(storage, now)) {
        vault.files_state(|s| s.synced(now));
        return;
    }
    gc::after_sync(vault, remote, now).await;
}

/// [`Vault::attachments_upload`]'s key for "a folder" ([`LocalFiles::storage`]).
const FOLDER: &str = "folder";

/// The contents of file `attachment_id` of item `item_id`: from this device if it has the blob,
/// else downloaded from `remote` and kept in the cache. `NotFound` with
/// `attachments.not_available` when the storage doesn't have it (yet).
pub(crate) async fn read_file<R: Remote>(
    vault: &Vault,
    remote: &R,
    item_id: &str,
    attachment_id: &str,
) -> Result<Vec<u8>> {
    let attachment = find(vault, item_id, attachment_id)?;
    let cache = cache_of(vault);
    if let Some(blob) = local_blob(vault, cache.as_deref(), &attachment.id) {
        match blob::open(&attachment, &blob) {
            Ok(plain) => return Ok(plain.to_vec()),
            // A damaged copy in the cache: download it again.
            Err(_) => {
                if let Some(cache) = &cache {
                    let _ = cache.delete(attachment.id.clone());
                }
            }
        }
    }
    let blob = remote
        .get(&attachment.id)
        .await?
        .ok_or_else(not_available)?;
    let plain = blob::open(&attachment, &blob)?;
    if let Some(cache) = &cache {
        let _ = cache.put(attachment.id.clone(), blob);
    }
    Ok(plain.to_vec())
}

/// File attachments.
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// Attaches a file to live item `item_id`: a new reference with its own key, the file
    /// encrypted as a blob kept on this device for the next sync (which uploads it before the
    /// vault file). At most [`MAX_FILE_BYTES`] per file and [`MAX_ITEM_FILES`] per item. Save the
    /// vault afterwards.
    pub fn attachment_add(
        &self,
        item_id: String,
        name: String,
        mime: String,
        data: Vec<u8>,
    ) -> Result<NewAttachment> {
        self.check_writable()?;
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(blob::too_large());
        }
        let mut item = self
            .get(item_id)
            .ok_or_else(|| PassError::NotFound(tr!("vault.no_item")))?;
        if item.attachments.len() >= MAX_ITEM_FILES {
            return Err(too_many());
        }
        let (attachment, blob) = prepare_file(&name, &mime, &data)?;
        let id = attachment.id.clone();
        item.attachments.push(attachment.clone());
        let item = self.upsert(item)?;
        // Marked pending after the item is saved: a sync in between uploads the vault file
        // first at worst (other devices then wait for the blob), never drops the blob.
        keep_local(self, &id, Some(blob.clone()));
        Ok(NewAttachment {
            attachment,
            item,
            blob,
        })
    }

    /// Removes file `attachment_id` from live item `item_id`. Its blob is deleted from the
    /// storage once no item has referenced it for 30 days. Save the vault afterwards.
    pub fn attachment_remove(&self, item_id: String, attachment_id: String) -> Result<Item> {
        let mut item = self
            .get(item_id)
            .ok_or_else(|| PassError::NotFound(tr!("vault.no_item")))?;
        let before = item.attachments.len();
        item.attachments.retain(|a| a.id != attachment_id);
        if item.attachments.len() == before {
            return Err(no_file());
        }
        self.upsert(item)
    }

    /// Renames file `attachment_id` of live item `item_id`. Save the vault afterwards.
    pub fn attachment_rename(
        &self,
        item_id: String,
        attachment_id: String,
        name: String,
    ) -> Result<Item> {
        let mut item = self
            .get(item_id)
            .ok_or_else(|| PassError::NotFound(tr!("vault.no_item")))?;
        let attachment = item
            .attachments
            .iter_mut()
            .find(|a| a.id == attachment_id)
            .ok_or_else(no_file)?;
        attachment.name = clean_name(&name);
        self.upsert(item)
    }

    /// Decrypts `blob`, downloaded by the host, as file `attachment_id` of item `item_id` (live or
    /// in the trash), and keeps it in the cache. `Corrupt` if it isn't that file's blob.
    pub fn attachment_open(
        &self,
        item_id: String,
        attachment_id: String,
        blob: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let attachment = find(self, &item_id, &attachment_id)?;
        let plain = blob::open(&attachment, &blob)?;
        if let Some(cache) = cache_of(self) {
            let _ = cache.put(attachment.id, blob);
        }
        Ok(plain.to_vec())
    }

    /// File `attachment_id` of item `item_id` if this device has its blob (no network), `None`
    /// if it has to be downloaded.
    pub fn attachment_read_local(
        &self,
        item_id: String,
        attachment_id: String,
    ) -> Result<Option<Vec<u8>>> {
        let attachment = find(self, &item_id, &attachment_id)?;
        let cache = cache_of(self);
        Ok(local_blob(self, cache.as_deref(), &attachment.id)
            .and_then(|blob| blob::open(&attachment, &blob).ok())
            .map(|plain| plain.to_vec()))
    }

    /// File `attachment_id` of item `item_id`, from this device or else from `remote` (a folder,
    /// iCloud Drive, the storage access framework). `NotFound` with `attachments.not_available`
    /// ("File not available yet") when `remote` doesn't have it: offer to try again later.
    pub fn attachment_read(
        &self,
        remote: Arc<dyn BlobStore>,
        item_id: String,
        attachment_id: String,
    ) -> Result<Vec<u8>> {
        ready(read_file(
            self,
            &Blocking(remote.as_ref()),
            &item_id,
            &attachment_id,
        ))
    }

    /// The blobs waiting for upload (ids).
    pub fn attachments_pending(&self) -> Vec<String> {
        let referenced = referenced(self);
        self.files_state(|s| {
            s.local
                .pending
                .iter()
                .filter(|id| referenced.contains(*id))
                .cloned()
                .collect()
        })
    }

    /// Blobs waiting for upload that this device doesn't have: files copied from another vault
    /// that weren't downloaded, or blobs the host keeps itself after a restart (the browser
    /// extension). Hand each over with [`Vault::attachment_stage`].
    pub fn attachments_unavailable(&self) -> Vec<String> {
        let pending = self.attachments_pending();
        if pending.is_empty() {
            return pending;
        }
        let cache = cache_of(self);
        let cached: HashSet<String> = cache
            .and_then(|c| c.list().ok())
            .unwrap_or_default()
            .into_iter()
            .collect();
        self.files_state(|s| {
            pending
                .into_iter()
                .filter(|id| !s.staged.contains_key(id) && !cached.contains(id))
                .collect()
        })
    }

    /// The files that wait for upload and why ([`crate::SyncResult::files_waiting`] has the same
    /// after a sync); `None` when every file is in the vault's storage. No network.
    pub fn attachments_waiting(&self) -> Option<FilesWaiting> {
        let mut sizes: HashMap<String, u64> = HashMap::new();
        for (_, a) in self.attachment_refs() {
            sizes.entry(a.id).or_insert(a.size);
        }
        self.files_state(|s| {
            let waiting: Vec<u64> = s
                .local
                .pending
                .iter()
                .filter_map(|id| sizes.get(id).copied())
                .collect();
            if waiting.is_empty() {
                return None;
            }
            let (reason, message) = match &s.why_waiting {
                Some((reason, message)) => (Some(*reason), message.clone()),
                None => (None, String::new()),
            };
            Some(FilesWaiting {
                files: u32::try_from(waiting.len()).unwrap_or(u32::MAX),
                bytes: waiting.iter().sum(),
                reason,
                message,
            })
        })
    }

    /// Marks the files of item `item_id` (`None`: of every item) for upload again, for a vault
    /// that moved to another storage: they keep their ids, so nothing has to be removed and
    /// attached again. The next sync skips those the storage has. Returns the files this device
    /// doesn't have, which are not marked: fetch each from the old storage, hand it over with
    /// [`Vault::attachment_stage`] and call this again. WebDAV, Passyble Server and Google Drive
    /// syncs notice a new storage themselves, and items copied or moved to another vault bring
    /// their files along; this is for what those can't see. Save the vault afterwards.
    pub fn attachments_mark_pending(&self, item_id: Option<String>) -> Result<Vec<String>> {
        self.check_writable()?;
        let wanted = |id: &str| item_id.as_deref().is_none_or(|w| w == id);
        let mut ids: Vec<String> = self
            .attachment_refs()
            .into_iter()
            .filter(|(item, _)| wanted(item))
            .map(|(_, a)| a.id)
            .collect();
        ids.sort();
        ids.dedup();
        let cached: HashSet<String> = cache_of(self)
            .and_then(|c| c.list().ok())
            .unwrap_or_default()
            .into_iter()
            .collect();
        Ok(self.files_state(|s| {
            s.no_files = None;
            ids.retain(|id| {
                let here = s.staged.contains_key(id) || cached.contains(id);
                if here {
                    s.local.pending.insert(id.clone());
                    s.local.seen = true;
                }
                !here
            });
            ids
        }))
    }

    /// Hands over blob `blob_id` (one of the vault's files) for the next sync to upload, or for
    /// [`Vault::attachment_read_local`]. `Corrupt` if it doesn't open as that file.
    pub fn attachment_stage(&self, blob_id: String, blob: Vec<u8>) -> Result<()> {
        let attachment = self
            .attachment_refs()
            .into_iter()
            .map(|(_, a)| a)
            .find(|a| a.id == blob_id)
            .ok_or_else(no_file)?;
        blob::open(&attachment, &blob)?;
        let pending = self.files_state(|s| s.local.pending.contains(&blob_id));
        if pending {
            keep_local(self, &blob_id, Some(blob));
        } else {
            let cached =
                cache_of(self).is_some_and(|c| c.put(blob_id.clone(), blob.clone()).is_ok());
            if !cached {
                self.files_state(|s| s.staged.insert(blob_id, blob));
            }
        }
        Ok(())
    }

    /// Uploads the pending blobs to `remote` (folder sync, iCloud Drive, the storage access
    /// framework): call it before writing the vault file there. WebDAV, Passyble Server and
    /// Google Drive syncs do it themselves. Returns how many were uploaded. A file that can't be
    /// stored is no error, so it never keeps the vault file from being written: it stays pending
    /// and [`Vault::attachments_waiting`] says why. Save the vault afterwards.
    pub fn attachments_upload(&self, remote: Arc<dyn BlobStore>) -> Result<u32> {
        self.refuse_old_copy()?;
        let remote = Blocking(remote.as_ref());
        let entered = ready(entering_storage(self, &remote, FOLDER));
        let uploaded = ready(upload_pending(self, &remote, FOLDER));
        self.files_state(|s| {
            if entered && s.local.seen {
                s.local.storage = Some(FOLDER.into());
            }
        });
        Ok(uploaded)
    }

    /// Notes that the vault just synced with its storage (folder sync); WebDAV, Passyble Server
    /// and Google Drive syncs do it themselves. The garbage collector only deletes blobs within
    /// 24 hours of a sync.
    pub fn attachments_synced(&self, now_ms: i64) {
        self.files_state(|s| s.synced(now_ms));
    }

    /// Deletes the blobs in `remote` that no item has referenced for 30 days, if the vault synced
    /// in the last 24 hours, and drops unreferenced blobs from the cache. Returns how many blobs
    /// were deleted from `remote`. Save the vault afterwards.
    pub fn attachments_collect(&self, remote: Arc<dyn BlobStore>, now_ms: i64) -> Result<u32> {
        self.refuse_old_copy()?;
        let remote = Blocking(remote.as_ref());
        ready(gc::collect(self, &remote, now_ms, true, true))
    }

    /// Sets (or with `None` clears) the device's local cache of blobs: downloaded files are kept
    /// there, and new ones until they are uploaded. Desktop: [`folder_blob_store`] of the vault
    /// file; Android: a folder in the app's files.
    pub fn set_attachment_cache(&self, cache: Option<Arc<dyn BlobStore>>) {
        // Blobs held in memory go to the new cache.
        let staged: Vec<(String, Vec<u8>)> = self.files_state(|s| {
            s.cache = cache.clone();
            s.staged
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        });
        let Some(cache) = cache else { return };
        for (id, blob) in staged {
            if cache.put(id.clone(), blob).is_ok() {
                self.files_state(|s| s.staged.remove(&id));
            }
        }
    }

    /// How much the vault's files take, and whether that is past [`FILES_WARNING_BYTES`].
    pub fn attachments_usage(&self) -> FilesUsage {
        let mut sizes: HashMap<String, u64> = HashMap::new();
        for (_, a) in self.attachment_refs() {
            sizes.entry(a.id).or_insert(a.size);
        }
        let bytes = sizes.values().sum();
        FilesUsage {
            files: u32::try_from(sizes.len()).unwrap_or(u32::MAX),
            bytes,
            over_warning: bytes > FILES_WARNING_BYTES,
        }
    }
}

impl Vault {
    /// [`Vault::attachments_collect`] for a `remote` that is the cache as well (the desktop's
    /// folder beside the vault file): only the 30-day rule applies, nothing leaves it at once.
    pub fn attachments_collect_folder(
        &self,
        remote: Arc<dyn BlobStore>,
        now_ms: i64,
    ) -> Result<u32> {
        self.refuse_old_copy()?;
        let remote = Blocking(remote.as_ref());
        ready(gc::collect(self, &remote, now_ms, true, false))
    }
}

#[cfg(test)]
mod tests;
