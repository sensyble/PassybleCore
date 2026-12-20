//! An export with the files: a ZIP of `export.json` (the Passyble JSON export) and
//! `files/<attachment id>` (each file's contents), wrapped as an encrypted export
//! (`crate::export::encrypt_export`) when a password is given. Importing it restores the files:
//! each gets a new id and key in the vault it goes to.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use zeroize::Zeroizing;

use crate::i18n::{tr, trn};
use crate::import::{
    ImportBatch, ImportFormat, ImportGroupDecision, ImportPreview, ImportResult, MAX_IMPORT_BYTES,
};
use crate::model::{AttachmentRef, Item};
use crate::vault::{KdfParams, Vault};
use crate::{now_ms, PassError, Result};

use super::{blob, cache_of, keep_local, local_blob, MAX_FILE_BYTES, MAX_ITEM_FILES};

const EXPORT_JSON: &str = "export.json";
const FILES_DIR: &str = "files/";
/// Most files read from one archive.
const MAX_ARCHIVE_FILES: usize = 100_000;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

/// What [`export_archive`] made.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ArchiveExport {
    /// The archive (a ZIP, or an encrypted export holding it).
    pub data: Vec<u8>,
    /// Files in the archive.
    pub files: u32,
    /// Files left out because this device doesn't have them: download them (open each once) and
    /// export again to include them.
    pub missing: Vec<MissingFile>,
}

impl std::fmt::Debug for ArchiveExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveExport")
            .field("len", &self.data.len())
            .field("files", &self.files)
            .field("missing", &self.missing)
            .finish()
    }
}

/// A file [`export_archive`] couldn't include.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct MissingFile {
    pub item_id: String,
    pub attachment_id: String,
    pub name: String,
}

fn zip_failed(_: impl std::fmt::Display) -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

/// Every live item as Passyble JSON in a ZIP, with the files (`include_files`) this device has,
/// encrypted with `password` when there is one (as `export_encrypted_json`). Unencrypted, the
/// archive holds every secret and file in readable form.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn export_archive(
    vault: Arc<Vault>,
    password: Option<String>,
    include_files: bool,
) -> Result<ArchiveExport> {
    if !vault.can_reveal_secrets() {
        return Err(PassError::InvalidInput(tr!("share.fill_only")));
    }
    if password.as_deref() == Some("") {
        return Err(PassError::InvalidInput(tr!("export.choose_password")));
    }
    let mut items = vault.items();
    let cache = cache_of(&vault);
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let mut written: HashSet<String> = HashSet::new();
    let mut missing = Vec::new();
    for item in &mut items {
        if !include_files {
            item.attachments.clear();
            continue;
        }
        let mut kept = Vec::with_capacity(item.attachments.len());
        for mut attachment in std::mem::take(&mut item.attachments) {
            let plain = local_blob(&vault, cache.as_deref(), &attachment.id)
                .and_then(|b| blob::open(&attachment, &b).ok());
            let Some(plain) = plain else {
                missing.push(MissingFile {
                    item_id: item.id.clone(),
                    attachment_id: attachment.id.clone(),
                    name: attachment.name.clone(),
                });
                continue;
            };
            if written.insert(attachment.id.clone()) {
                zip.start_file(format!("{FILES_DIR}{}", attachment.id), options)
                    .map_err(zip_failed)?;
                zip.write_all(&plain).map_err(zip_failed)?;
            }
            // The archive has the file itself: its key would only be a secret to leak.
            attachment.key.clear();
            attachment.size = plain.len() as u64;
            kept.push(attachment);
        }
        item.attachments = kept;
    }
    let json = Zeroizing::new(crate::export::items_json(&items, now_ms()));
    zip.start_file(EXPORT_JSON, options).map_err(zip_failed)?;
    zip.write_all(json.as_bytes()).map_err(zip_failed)?;
    let archive = Zeroizing::new(zip.finish().map_err(zip_failed)?.into_inner());
    let data = match password {
        Some(password) => crate::export::encrypt_export(&archive, &password, KdfParams::default())?,
        None => archive.to_vec(),
    };
    Ok(ArchiveExport {
        data,
        files: written.len() as u32,
        missing,
    })
}

/// An archive read by [`import_archive`], waiting to be committed like an `ImportBatch`. Its
/// items and files stay on the Rust side.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct ArchiveImport {
    batch: ImportBatch,
    /// The files re-encrypted for their new references: blob id to blob.
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

impl std::fmt::Debug for ArchiveImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveImport")
            .field("items", &self.batch.report().items.len())
            .finish_non_exhaustive()
    }
}

fn not_archive() -> PassError {
    PassError::InvalidInput(tr!("attachments.not_archive"))
}

/// Reads member `index`, never more than `limit` bytes whatever its header claims.
fn read_member(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    index: usize,
    limit: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let file = archive.by_index(index).map_err(|_| not_archive())?;
    let mut out = Zeroizing::new(Vec::new());
    file.take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| not_archive())?;
    Ok((out.len() <= limit).then_some(out))
}

/// `export.json` and the files (old id to contents) of a decrypted archive, or the JSON itself.
type Opened = (Zeroizing<Vec<u8>>, HashMap<String, Zeroizing<Vec<u8>>>, u32);

fn open_archive(plain: &[u8]) -> Result<Opened> {
    if !plain.starts_with(ZIP_MAGIC) {
        // A JSON export (encrypted or not): items without files.
        return Ok((Zeroizing::new(plain.to_vec()), HashMap::new(), 0));
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(plain)).map_err(|_| not_archive())?;
    if archive.len() > MAX_ARCHIVE_FILES + 1 {
        return Err(not_archive());
    }
    let mut json = None;
    let mut files = HashMap::new();
    let mut too_large = 0;
    for index in 0..archive.len() {
        let name = match archive.by_index_raw(index) {
            Ok(f) if !f.is_dir() => match f.name() {
                Ok(name) => name.replace('\\', "/"),
                Err(_) => return Err(not_archive()),
            },
            Ok(_) => continue,
            Err(_) => return Err(not_archive()),
        };
        if name == EXPORT_JSON {
            json = Some(
                read_member(&mut archive, index, MAX_IMPORT_BYTES)?.ok_or_else(|| {
                    PassError::InvalidInput(tr!(
                        "import.too_large",
                        megabytes = MAX_IMPORT_BYTES / (1024 * 1024)
                    ))
                })?,
            );
        } else if let Some(id) = name.strip_prefix(FILES_DIR).filter(|id| blob::is_id(id)) {
            match read_member(&mut archive, index, MAX_FILE_BYTES as usize)? {
                Some(bytes) => {
                    files.insert(id.to_string(), bytes);
                }
                None => too_large += 1,
            }
        }
    }
    let json = json.ok_or_else(not_archive)?;
    Ok((json, files, too_large))
}

/// The file references of each importable item of `json`, by item id.
fn attachments_by_item(json: &[u8]) -> HashMap<String, Vec<AttachmentRef>> {
    let Ok(value) = serde_json::from_slice::<Value>(json) else {
        return HashMap::new();
    };
    value
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| serde_json::from_value::<Item>(v.clone()).ok())
        .filter(|i| !i.is_trashed() && !i.id.is_empty() && !i.attachments.is_empty())
        .map(|i| (i.id, i.attachments))
        .collect()
}

/// Reads an archive from [`export_archive`] (encrypted ones with `password`), or a Passyble JSON
/// export (encrypted or not), for [`ArchiveImport::preview`] and [`ArchiveImport::commit`].
/// `InvalidPassword` for a wrong password.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn import_archive(data: Vec<u8>, password: Option<String>) -> Result<Arc<ArchiveImport>> {
    let plain = if crate::export::is_encrypted(&data) {
        let password = password.ok_or_else(|| PassError::InvalidInput(tr!("export.encrypted")))?;
        Zeroizing::new(crate::export_decrypt(data, password)?)
    } else {
        Zeroizing::new(data)
    };
    let (json, files, too_large) = open_archive(&plain)?;
    let mut report =
        crate::import::parse_import(&json, EXPORT_JSON, Some(ImportFormat::PassybleJson))?;
    let mut refs = attachments_by_item(&json);
    let mut blobs = HashMap::new();
    let mut lost = too_large;
    for item in &mut report.items {
        let Some(list) = refs.remove(&item.id) else {
            continue;
        };
        for old in list {
            let Some(contents) = files.get(&old.id) else {
                lost += 1;
                continue;
            };
            if item.attachments.len() >= MAX_ITEM_FILES {
                lost += 1;
                continue;
            }
            let id = blob::new_id();
            let key = crate::crypto::random_bytes::<32>();
            blobs.insert(id.clone(), blob::seal(&id, &key, contents)?);
            item.attachments.push(AttachmentRef {
                id,
                key: key.to_vec(),
                size: contents.len() as u64,
                ..old
            });
        }
    }
    if lost > 0 {
        report
            .warnings
            .push(trn!("attachments.archive_files_missing", lost));
    }
    Ok(Arc::new(ArchiveImport {
        batch: ImportBatch::new(report),
        blobs: Mutex::new(blobs),
    }))
}

impl ArchiveImport {
    /// After the items are in `vault`: its new files are kept there for the next sync.
    fn keep_files(&self, vault: &Vault) {
        let referenced: HashSet<String> = vault
            .attachment_refs()
            .into_iter()
            .map(|(_, a)| a.id)
            .collect();
        let blobs = self.blobs.lock().unwrap_or_else(|p| p.into_inner());
        for (id, blob) in blobs.iter() {
            if referenced.contains(id) {
                keep_local(vault, id, Some(blob.clone()));
            }
        }
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl ArchiveImport {
    /// Number of importable entries.
    pub fn item_count(&self) -> u32 {
        self.batch.item_count()
    }

    /// Number of files the importable entries bring.
    pub fn file_count(&self) -> u32 {
        self.blobs.lock().unwrap_or_else(|p| p.into_inner()).len() as u32
    }

    /// What [`ArchiveImport::commit`] would do with the vault as it is now.
    pub fn preview(&self, vault: Arc<Vault>) -> ImportPreview {
        self.batch.preview(vault)
    }

    /// Adds the items as `ImportBatch::commit` does, then keeps their files for the next sync,
    /// which uploads them. Save and sync the vault afterwards.
    pub fn commit(&self, vault: Arc<Vault>) -> Result<ImportResult> {
        self.commit_with(vault, Vec::new())
    }

    /// [`ArchiveImport::commit`] with a decision per clash group (as `ImportBatch::commit_with`).
    pub fn commit_with(
        &self,
        vault: Arc<Vault>,
        decisions: Vec<ImportGroupDecision>,
    ) -> Result<ImportResult> {
        let result = self.batch.commit_with(vault.clone(), decisions)?;
        self.keep_files(&vault);
        Ok(result)
    }
}
