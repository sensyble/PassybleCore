use std::sync::Arc;

use super::*;
use crate::{KdfParams, PassError};

const DAY: i64 = 24 * 60 * 60 * 1000;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn vault(device: &str) -> Arc<Vault> {
    Vault::create_with_kdf("pw", device, fast_kdf()).unwrap()
}

fn note(vault: &Vault, title: &str) -> Item {
    vault
        .upsert(Item {
            title: title.into(),
            ..Default::default()
        })
        .unwrap()
}

/// Another device with the vault, from the copy the sync uploads (no local state).
fn other_device(v: &Vault, device: &str) -> Arc<Vault> {
    let (bytes, _) = v.snapshot().unwrap();
    Vault::unlock(bytes, "pw".into(), device.into()).unwrap()
}

fn store() -> Arc<MemoryBlobStore> {
    MemoryBlobStore::new()
}

fn remote(store: &Arc<MemoryBlobStore>) -> Arc<dyn BlobStore> {
    store.clone()
}

fn not_available_error(result: Result<Vec<u8>>) -> bool {
    match result {
        Err(PassError::NotFound(message)) => {
            crate::core_message_is(message, "attachments.not_available".into())
        }
        _ => false,
    }
}

#[test]
fn a_file_is_attached_kept_for_upload_read_renamed_and_removed() {
    let v = vault("laptop");
    let item = note(&v, "Passport scan");
    let added = v
        .attachment_add(
            item.id.clone(),
            "C:\\scans\\pass.pdf".into(),
            "application/pdf".into(),
            b"%PDF-1".to_vec(),
        )
        .unwrap();
    let a = &added.attachment;
    assert!(blob::is_id(&a.id));
    assert_eq!(
        (a.name.as_str(), a.mime.as_str(), a.size),
        ("pass.pdf", "application/pdf", 6)
    );
    assert_eq!(a.key.len(), 32);
    assert!(is_file_blob(&added.blob));
    assert_eq!(added.item.attachments, vec![a.clone()]);
    assert_eq!(v.get(item.id.clone()).unwrap().attachments, vec![a.clone()]);
    assert_eq!(v.attachments_pending(), vec![a.id.clone()]);
    // No cache: kept in memory until uploaded.
    assert!(v.attachments_unavailable().is_empty());
    assert_eq!(
        v.attachment_read_local(item.id.clone(), a.id.clone())
            .unwrap(),
        Some(b"%PDF-1".to_vec())
    );
    assert_eq!(
        v.attachment_open(item.id.clone(), a.id.clone(), added.blob.clone())
            .unwrap(),
        b"%PDF-1"
    );
    assert_eq!(
        v.attachments_usage(),
        FilesUsage {
            files: 1,
            bytes: 6,
            over_warning: false
        }
    );

    let renamed = v
        .attachment_rename(item.id.clone(), a.id.clone(), "  passport.pdf ".into())
        .unwrap();
    assert_eq!(renamed.attachments[0].name, "passport.pdf");
    assert_eq!(renamed.attachments[0].key, a.key);
    assert!(matches!(
        v.attachment_rename(item.id.clone(), "0".repeat(32), "x".into()),
        Err(PassError::NotFound(_))
    ));

    let removed = v.attachment_remove(item.id.clone(), a.id.clone()).unwrap();
    assert!(removed.attachments.is_empty());
    // Never uploaded and no longer referenced: nothing to upload.
    assert!(v.attachments_pending().is_empty());
    let r = store();
    assert_eq!(v.attachments_upload(remote(&r)).unwrap(), 0);
    assert!(r.list().unwrap().is_empty());
}

#[test]
fn size_and_count_limits() {
    let v = vault("laptop");
    let item = note(&v, "Big");
    let over = vec![0u8; MAX_FILE_BYTES as usize + 1];
    assert!(matches!(
        v.attachment_add(item.id.clone(), "big.bin".into(), String::new(), over),
        Err(PassError::InvalidInput(_))
    ));
    let max = vec![1u8; MAX_FILE_BYTES as usize];
    let added = v
        .attachment_add(item.id.clone(), "max.bin".into(), String::new(), max)
        .unwrap();
    assert_eq!(added.attachment.size, MAX_FILE_BYTES);
    for n in 1..MAX_ITEM_FILES {
        v.attachment_add(
            item.id.clone(),
            format!("{n}.txt"),
            "text/plain".into(),
            vec![b'x'],
        )
        .unwrap();
    }
    assert_eq!(
        v.get(item.id.clone()).unwrap().attachments.len(),
        MAX_ITEM_FILES
    );
    assert!(matches!(
        v.attachment_add(item.id.clone(), "51.txt".into(), String::new(), vec![b'x']),
        Err(PassError::InvalidInput(_))
    ));
    // An app can't save a 51st reference either.
    let mut full = v.get(item.id.clone()).unwrap();
    full.attachments.push(AttachmentRef {
        id: blob::new_id(),
        key: vec![0; 32],
        ..Default::default()
    });
    assert!(matches!(v.upsert(full), Err(PassError::InvalidInput(_))));
    // The warning past 1 GiB.
    let usage = v.attachments_usage();
    assert_eq!(usage.files, MAX_ITEM_FILES as u32);
    assert!(!usage.over_warning);
    let limits = attachment_limits();
    assert_eq!(limits.max_file_bytes, 10 * 1024 * 1024);
    assert_eq!(limits.warning_bytes, 1024 * 1024 * 1024);
}

#[test]
fn pending_blobs_upload_and_other_devices_read_them() {
    let laptop = vault("laptop");
    let cache = store();
    laptop.set_attachment_cache(Some(cache.clone()));
    let item = note(&laptop, "Lease");
    let added = laptop
        .attachment_add(
            item.id.clone(),
            "lease.pdf".into(),
            String::new(),
            b"lease".to_vec(),
        )
        .unwrap();
    let id = added.attachment.id.clone();
    // With a cache, the blob waits there.
    assert_eq!(cache.list().unwrap(), vec![id.clone()]);

    let folder = store();
    assert_eq!(laptop.attachments_upload(remote(&folder)).unwrap(), 1);
    assert_eq!(folder.get(id.clone()).unwrap(), Some(added.blob.clone()));
    assert!(laptop.attachments_pending().is_empty());
    // Nothing left to do.
    assert_eq!(laptop.attachments_upload(remote(&folder)).unwrap(), 0);

    // Another device: the reference comes with the vault, the blob from the folder.
    let phone = other_device(&laptop, "phone");
    let phone_cache = store();
    phone.set_attachment_cache(Some(phone_cache.clone()));
    assert_eq!(
        phone
            .attachment_read_local(item.id.clone(), id.clone())
            .unwrap(),
        None
    );
    assert_eq!(
        phone
            .attachment_read(remote(&folder), item.id.clone(), id.clone())
            .unwrap(),
        b"lease"
    );
    assert_eq!(phone_cache.list().unwrap(), vec![id.clone()]);
    // Read from the cache from now on, even with the folder gone.
    assert_eq!(
        phone
            .attachment_read(remote(&store()), item.id.clone(), id.clone())
            .unwrap(),
        b"lease"
    );
    // A damaged cached copy is downloaded again.
    phone_cache
        .put(id.clone(), b"PSBF garbage".to_vec())
        .unwrap();
    assert_eq!(
        phone
            .attachment_read(remote(&folder), item.id.clone(), id.clone())
            .unwrap(),
        b"lease"
    );
}

#[test]
fn a_blob_that_has_not_arrived_is_not_available_yet() {
    let laptop = vault("laptop");
    let item = note(&laptop, "Deed");
    let added = laptop
        .attachment_add(
            item.id.clone(),
            "deed.pdf".into(),
            String::new(),
            b"deed".to_vec(),
        )
        .unwrap();
    // The vault file reached the phone, the blob didn't (an upload still to come).
    let phone = other_device(&laptop, "phone");
    let folder = store();
    assert!(not_available_error(phone.attachment_read(
        remote(&folder),
        item.id.clone(),
        added.attachment.id.clone()
    )));
    // An unknown file of the item is another error.
    assert!(matches!(
        phone.attachment_read(remote(&folder), item.id.clone(), blob::new_id()),
        Err(PassError::NotFound(m)) if !crate::core_message_is(m.clone(), "attachments.not_available".into())
    ));
    // Once it arrives, it opens.
    laptop.attachments_upload(remote(&folder)).unwrap();
    assert_eq!(
        phone
            .attachment_read(remote(&folder), item.id.clone(), added.attachment.id)
            .unwrap(),
        b"deed"
    );
}

#[test]
fn a_wrong_or_tampered_blob_is_refused() {
    let v = vault("laptop");
    let item = note(&v, "Keys");
    let a = v
        .attachment_add(
            item.id.clone(),
            "a.txt".into(),
            String::new(),
            b"aaa".to_vec(),
        )
        .unwrap();
    let b = v
        .attachment_add(
            item.id.clone(),
            "b.txt".into(),
            String::new(),
            b"bbb".to_vec(),
        )
        .unwrap();
    // Blob a stored under b's name: the AAD binds the id, and b's key differs.
    assert!(matches!(
        v.attachment_open(item.id.clone(), b.attachment.id.clone(), a.blob.clone()),
        Err(PassError::Corrupt(_))
    ));
    let mut tampered = a.blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    assert!(v
        .attachment_open(item.id.clone(), a.attachment.id.clone(), tampered.clone())
        .is_err());
    assert!(v
        .attachment_stage(a.attachment.id.clone(), tampered)
        .is_err());
    // A storage that serves another blob under a's name.
    let folder = store();
    folder.put(a.attachment.id.clone(), b.blob.clone()).unwrap();
    let phone = other_device(&v, "phone");
    assert!(matches!(
        phone.attachment_read(remote(&folder), item.id.clone(), a.attachment.id.clone()),
        Err(PassError::Corrupt(_))
    ));
}

#[test]
fn the_local_state_stays_in_the_local_file_and_survives_a_restart() {
    let v = vault("laptop");
    let item = note(&v, "Will");
    let added = v
        .attachment_add(
            item.id.clone(),
            "will.pdf".into(),
            String::new(),
            b"will".to_vec(),
        )
        .unwrap();
    let local = v.serialize().unwrap();
    let text = String::from_utf8_lossy(&local).to_string();
    assert!(text.contains("\"local_files\""));
    assert!(!text.contains(&added.attachment.id), "the ids are sealed");
    // The copy other devices get has none of it.
    let (uploaded, _) = v.snapshot().unwrap();
    assert!(!String::from_utf8_lossy(&uploaded).contains("local_files"));

    // After a restart the blob is still pending; the host hands its copy over.
    let again = Vault::unlock(local, "pw".into(), "laptop".into()).unwrap();
    assert_eq!(
        again.attachments_pending(),
        vec![added.attachment.id.clone()]
    );
    assert_eq!(
        again.attachments_unavailable(),
        vec![added.attachment.id.clone()]
    );
    // Nothing to upload without the bytes: it stays pending and the sync goes on.
    let folder = store();
    assert_eq!(again.attachments_upload(remote(&folder)).unwrap(), 0);
    assert!(matches!(
        again.attachment_stage(blob::new_id(), added.blob.clone()),
        Err(PassError::NotFound(_))
    ));
    again
        .attachment_stage(added.attachment.id.clone(), added.blob.clone())
        .unwrap();
    assert!(again.attachments_unavailable().is_empty());
    assert_eq!(again.attachments_upload(remote(&folder)).unwrap(), 1);
    assert!(again.attachments_pending().is_empty());
    assert!(again.is_dirty());
}

#[test]
fn unreferenced_blobs_go_after_30_days_and_trashed_items_keep_theirs() {
    let v = vault("laptop");
    let cache = store();
    v.set_attachment_cache(Some(cache.clone()));
    let kept = note(&v, "Kept");
    let trashed = note(&v, "Trashed");
    let dropped = note(&v, "Dropped");
    let mut ids = Vec::new();
    for item in [&kept, &trashed, &dropped] {
        let a = v
            .attachment_add(
                item.id.clone(),
                "f.txt".into(),
                String::new(),
                item.title.clone().into_bytes(),
            )
            .unwrap();
        ids.push(a.attachment.id);
    }
    let folder = store();
    v.attachments_upload(remote(&folder)).unwrap();
    // An orphan someone else left (an upload whose vault file never followed).
    let orphan = blob::new_id();
    folder.put(orphan.clone(), b"PSBF".to_vec()).unwrap();
    v.delete(trashed.id.clone()).unwrap();
    v.attachment_remove(dropped.id.clone(), ids[2].clone())
        .unwrap();

    let t0 = crate::now_ms();
    // Not synced lately: nothing happens, not even a listing.
    assert_eq!(v.attachments_collect(remote(&folder), t0).unwrap(), 0);
    v.attachments_synced(t0);
    assert_eq!(v.attachments_collect(remote(&folder), t0).unwrap(), 0);
    // The cache let go of the unreferenced blob at once; the storage keeps it for now.
    assert_eq!(cache.list().unwrap().len(), 2);
    assert_eq!(folder.list().unwrap().len(), 4);

    let t30 = t0 + 30 * DAY;
    v.attachments_synced(t30 - 2 * DAY);
    assert_eq!(v.attachments_collect(remote(&folder), t30).unwrap(), 0);
    v.attachments_synced(t30);
    assert_eq!(v.attachments_collect(remote(&folder), t30).unwrap(), 2);
    let mut left = folder.list().unwrap();
    left.sort();
    let mut want = vec![ids[0].clone(), ids[1].clone()];
    want.sort();
    assert_eq!(left, want, "the trashed item's file stays");
    // Purging the trashed item lets its file go 30 days later.
    v.purge(trashed.id.clone()).unwrap();
    let t31 = t30 + DAY;
    v.attachments_synced(t31);
    assert_eq!(v.attachments_collect(remote(&folder), t31).unwrap(), 0);
    let t61 = t31 + 30 * DAY;
    v.attachments_synced(t61);
    assert_eq!(v.attachments_collect(remote(&folder), t61).unwrap(), 1);
    assert_eq!(folder.list().unwrap(), vec![ids[0].clone()]);
}

#[test]
fn the_first_seen_times_survive_a_restart() {
    let v = vault("laptop");
    let item = note(&v, "X");
    let a = v
        .attachment_add(item.id.clone(), "x".into(), String::new(), b"x".to_vec())
        .unwrap();
    let folder = store();
    v.attachments_upload(remote(&folder)).unwrap();
    v.attachment_remove(item.id.clone(), a.attachment.id.clone())
        .unwrap();
    let t0 = crate::now_ms();
    v.attachments_synced(t0);
    v.attachments_collect(remote(&folder), t0).unwrap();
    let again = Vault::unlock(v.serialize().unwrap(), "pw".into(), "laptop".into()).unwrap();
    let t30 = t0 + 30 * DAY;
    again.attachments_synced(t30);
    assert_eq!(again.attachments_collect(remote(&folder), t30).unwrap(), 1);
}

#[test]
fn moving_an_item_to_another_vault_takes_its_files_along() {
    let home = vault("laptop");
    let work = vault("laptop");
    let item = note(&home, "Contract");
    let added = home
        .attachment_add(
            item.id.clone(),
            "contract.pdf".into(),
            String::new(),
            b"signed".to_vec(),
        )
        .unwrap();
    let home_folder = store();
    home.attachments_upload(remote(&home_folder)).unwrap();

    let moved = home.move_item_to(&item.id, &work).unwrap();
    assert_eq!(moved.attachments, vec![added.attachment.clone()]);
    assert!(home.get(item.id.clone()).is_none());
    // The blob is on this device (in memory): the work vault uploads it to its own storage.
    assert_eq!(
        work.attachments_pending(),
        vec![added.attachment.id.clone()]
    );
    assert!(work.attachments_unavailable().is_empty());
    let work_folder = store();
    assert_eq!(work.attachments_upload(remote(&work_folder)).unwrap(), 1);
    assert_eq!(
        work_folder.get(added.attachment.id.clone()).unwrap(),
        Some(added.blob.clone())
    );

    // A copy made on a device without the blob: the host fetches it from the source's storage.
    let phone_home = other_device(&home, "phone");
    let item2 = note(&home, "Lease");
    let added2 = home
        .attachment_add(
            item2.id.clone(),
            "lease.pdf".into(),
            String::new(),
            b"lease".to_vec(),
        )
        .unwrap();
    home.attachments_upload(remote(&home_folder)).unwrap();
    phone_home.merge_remote(home.snapshot().unwrap().0).unwrap();
    let phone_work = vault("phone");
    phone_home.copy_item_to(&item2.id, &phone_work).unwrap();
    let missing = phone_work.attachments_unavailable();
    assert_eq!(missing, vec![added2.attachment.id.clone()]);
    let fetched = home_folder.get(missing[0].clone()).unwrap().unwrap();
    phone_work
        .attachment_stage(missing[0].clone(), fetched)
        .unwrap();
    assert!(phone_work.attachments_unavailable().is_empty());
}

#[test]
fn the_cache_takes_over_blobs_held_in_memory() {
    let v = vault("laptop");
    let item = note(&v, "X");
    let a = v
        .attachment_add(item.id.clone(), "x".into(), String::new(), b"x".to_vec())
        .unwrap();
    let cache = store();
    v.set_attachment_cache(Some(cache.clone()));
    assert_eq!(cache.list().unwrap(), vec![a.attachment.id.clone()]);
    assert!(v.files_state(|s| s.staged.is_empty()));
}

#[test]
fn file_names_are_cleaned() {
    assert_eq!(clean_name("/home/ann/scan 1.png"), "scan 1.png");
    assert_eq!(clean_name("C:\\a\\b.txt"), "b.txt");
    assert_eq!(clean_name("  \u{7}  "), "file");
    assert_eq!(clean_name(""), "file");
    assert_eq!(clean_name(&"é".repeat(300)).chars().count(), MAX_NAME_CHARS);
}

fn archive_vault() -> (Arc<Vault>, Item, NewAttachment, NewAttachment) {
    let v = vault("laptop");
    let item = note(&v, "Car");
    let a = v
        .attachment_add(
            item.id.clone(),
            "insurance.pdf".into(),
            "application/pdf".into(),
            b"policy".to_vec(),
        )
        .unwrap();
    let b = v
        .attachment_add(
            item.id.clone(),
            "photo.jpg".into(),
            "image/jpeg".into(),
            vec![0xff; 2000],
        )
        .unwrap();
    (v, item, a, b)
}

fn imported_files(target: &Vault) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    for item in target.items() {
        for a in &item.attachments {
            let data = target
                .attachment_read_local(item.id.clone(), a.id.clone())
                .unwrap()
                .unwrap();
            out.push((item.title.clone(), a.name.clone(), data));
        }
    }
    out.sort();
    out
}

#[test]
fn an_archive_round_trips_with_its_files() {
    let (v, item, a, b) = archive_vault();
    let export = export_archive(v.clone(), None, true).unwrap();
    assert_eq!(export.files, 2);
    assert!(export.missing.is_empty());
    assert!(export.data.starts_with(b"PK\x03\x04"));

    let target = vault("phone");
    let import = import_archive(export.data.clone(), None).unwrap();
    assert_eq!((import.item_count(), import.file_count()), (1, 2));
    let result = import.commit(target.clone()).unwrap();
    assert_eq!(result.added, 1);
    assert_eq!(
        imported_files(&target),
        vec![
            ("Car".into(), "insurance.pdf".into(), b"policy".to_vec()),
            ("Car".into(), "photo.jpg".into(), vec![0xff; 2000]),
        ]
    );
    // New ids and keys in the new vault, uploaded at its next sync.
    let got = target.items()[0].attachments.clone();
    assert!(got
        .iter()
        .all(|g| g.id != a.attachment.id && g.id != b.attachment.id));
    assert!(got.iter().all(|g| g.key.len() == 32));
    assert_eq!(got[0].mime, "application/pdf");
    assert_eq!(target.attachments_pending().len(), 2);
    let folder = store();
    assert_eq!(target.attachments_upload(remote(&folder)).unwrap(), 2);
    // Importing the same archive again adds nothing.
    let again = import_archive(export.data, None)
        .unwrap()
        .commit(target.clone())
        .unwrap();
    assert_eq!(again.added, 0);
    assert_eq!(target.items().len(), 1);

    // Without the files: the items only.
    let plain = export_archive(v.clone(), None, false).unwrap();
    assert_eq!(plain.files, 0);
    let fresh = vault("tablet");
    import_archive(plain.data, None)
        .unwrap()
        .commit(fresh.clone())
        .unwrap();
    assert_eq!(fresh.items()[0].title, item.title);
    assert!(fresh.items()[0].attachments.is_empty());
}

#[test]
fn an_archive_with_a_password_round_trips_and_needs_it() {
    let (v, _, _, _) = archive_vault();
    let export = export_archive(v.clone(), Some("archive pw".into()), true).unwrap();
    assert!(crate::export_is_encrypted(export.data.clone()));
    assert!(!String::from_utf8_lossy(&export.data).contains("insurance"));
    assert!(matches!(
        import_archive(export.data.clone(), None),
        Err(PassError::InvalidInput(_))
    ));
    assert!(matches!(
        import_archive(export.data.clone(), Some("wrong".into())),
        Err(PassError::InvalidPassword)
    ));
    let target = vault("phone");
    import_archive(export.data, Some("archive pw".into()))
        .unwrap()
        .commit(target.clone())
        .unwrap();
    assert_eq!(imported_files(&target).len(), 2);
    assert!(matches!(
        export_archive(v, Some(String::new()), true),
        Err(PassError::InvalidInput(_))
    ));
}

#[test]
fn files_this_device_lacks_are_reported_not_exported() {
    let (v, item, a, _) = archive_vault();
    // A device that has the vault but not the blobs.
    let phone = other_device(&v, "phone");
    phone
        .attachment_stage(a.attachment.id.clone(), a.blob.clone())
        .unwrap();
    let export = export_archive(phone, None, true).unwrap();
    assert_eq!(export.files, 1);
    assert_eq!(export.missing.len(), 1);
    assert_eq!(export.missing[0].name, "photo.jpg");
    assert_eq!(export.missing[0].item_id, item.id);
    let target = vault("tablet");
    import_archive(export.data, None)
        .unwrap()
        .commit(target.clone())
        .unwrap();
    assert_eq!(imported_files(&target).len(), 1);
}

#[test]
fn plain_json_exports_and_other_files_go_through_the_archive_import() {
    let (v, _, _, _) = archive_vault();
    // A JSON export (its references point at no file: dropped).
    let json = crate::export_json(v.clone());
    let import = import_archive(json.into_bytes(), None).unwrap();
    assert_eq!((import.item_count(), import.file_count()), (1, 0));
    let encrypted = crate::export_encrypted_json(v, "pw".into()).unwrap();
    let import = import_archive(encrypted, Some("pw".into())).unwrap();
    assert_eq!(import.item_count(), 1);
    // A ZIP without export.json.
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("data.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    std::io::Write::write_all(&mut zip, b"{}").unwrap();
    let other = zip.finish().unwrap().into_inner();
    assert!(matches!(
        import_archive(other, None),
        Err(PassError::InvalidInput(_))
    ));
}

/// A storage that takes nothing.
struct Refusing;

impl BlobStore for Refusing {
    fn put(&self, _: String, _: Vec<u8>) -> BlobResult<()> {
        Err(BlobStoreError::Unavailable {
            detail: "no permission".into(),
        })
    }
    fn get(&self, _: String) -> BlobResult<Option<Vec<u8>>> {
        Ok(None)
    }
    fn delete(&self, _: String) -> BlobResult<()> {
        Ok(())
    }
    fn list(&self) -> BlobResult<Vec<String>> {
        Ok(Vec::new())
    }
}

fn with_file(v: &Vault, title: &str) -> (String, String) {
    let item = note(v, title);
    let added = v
        .attachment_add(item.id.clone(), "f".into(), String::new(), title.into())
        .unwrap();
    (item.id, added.attachment.id)
}

#[test]
fn a_folder_that_takes_no_files_is_no_error_and_says_why() {
    let v = vault("laptop");
    assert_eq!(v.attachments_waiting(), None);
    let (_, id) = with_file(&v, "Deed");
    let before = v.attachments_waiting().unwrap();
    assert_eq!((before.files, before.reason), (1, None), "no sync yet");
    assert_eq!(v.attachments_upload(Arc::new(Refusing)).unwrap(), 0);
    let waiting = v.attachments_waiting().unwrap();
    assert_eq!(waiting.reason, Some(FilesWaitReason::Failed));
    assert!(waiting.message.contains("no permission"), "{waiting:?}");
    assert_eq!(v.attachments_pending(), [id]);
    assert_eq!(v.attachments_upload(remote(&store())).unwrap(), 1);
    assert_eq!(v.attachments_waiting(), None);
}

/// A vault moves to another folder: its files go there with the same ids, without being attached
/// again; one this device doesn't have is named, and follows once it is handed over.
#[test]
fn files_are_marked_for_upload_again_to_a_new_storage() {
    let (old, new) = (store(), store());
    let v = vault("laptop");
    let (first, a) = with_file(&v, "A");
    let (_, b) = with_file(&v, "B");
    v.attachments_upload(remote(&old)).unwrap();
    v.attachments_synced(1_000 * DAY);
    let phone = other_device(&v, "phone");
    phone.set_attachment_cache(Some(store()));
    phone.attachment_read(remote(&old), first.clone(), a.clone()).unwrap();

    assert_eq!(phone.attachments_mark_pending(Some(first)).unwrap(), Vec::<String>::new());
    assert_eq!(phone.attachments_pending(), [a.clone()]);
    assert_eq!(phone.attachments_mark_pending(None).unwrap(), [b.clone()]);
    assert_eq!(phone.attachments_pending(), [a.clone()], "nothing it can't send");
    let blob = old.get(b.clone()).unwrap().unwrap();
    phone.attachment_stage(b.clone(), blob).unwrap();
    assert!(phone.attachments_mark_pending(None).unwrap().is_empty());
    assert_eq!(phone.attachments_upload(remote(&new)).unwrap(), 2);
    assert_eq!(new.list().unwrap(), old.list().unwrap());
    // Marked again with everything there: harmless.
    phone.attachments_mark_pending(None).unwrap();
    phone.attachments_upload(remote(&new)).unwrap();
    assert_eq!(phone.attachments_waiting(), None);
}

/// Files went up, but the vault file that names them never did (the server went away): other
/// devices see blobs without a reference and delete them after 30 days. They go up again first.
#[test]
fn files_go_up_again_when_the_vault_never_followed() {
    let v = vault("laptop");
    let (_, id) = with_file(&v, "Will");
    let folder = store();
    v.attachments_upload(remote(&folder)).unwrap();
    assert!(v.attachments_pending().is_empty());
    let age = |days: i64| {
        v.files_state(|s| *s.local.sent.get_mut(&id).unwrap() = crate::now_ms() - days * DAY)
    };
    age(6);
    assert_eq!(v.attachments_upload(remote(&folder)).unwrap(), 0);
    age(8);
    folder.delete(id.clone()).unwrap();
    assert_eq!(v.attachments_upload(remote(&folder)).unwrap(), 1);
    assert_eq!(folder.list().unwrap(), [id]);
    // Once the vault synced, it is settled.
    v.attachments_synced(crate::now_ms());
    assert!(v.files_state(|s| s.local.sent.is_empty()));
}
