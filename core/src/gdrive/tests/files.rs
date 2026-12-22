//! File attachments on Google Drive: blobs uploaded before the vault file, read on another device,
//! "not available yet", the browser's exchange, and removal with the vault.

use super::*;
use crate::attachments::gdrive::{blob_file_name, get_exchange_with, read_with};

fn not_available(result: Result<Vec<u8>>) -> bool {
    matches!(result, Err(PassError::NotFound(m)) if crate::core_message_is(m.clone(), "attachments.not_available".into()))
}

/// The file names of every upload, in order.
fn uploaded_names(drive: &Arc<Mutex<Drive>>) -> Vec<String> {
    let d = drive.lock().unwrap();
    d.raw
        .iter()
        .filter(|(url, _)| url.contains("/upload/drive/v3/files") && url.contains("multipart"))
        .filter_map(|(_, raw)| {
            let text = String::from_utf8_lossy(raw);
            let at = text.find("\"name\":\"")? + 8;
            Some(text[at..].split('"').next()?.to_string())
        })
        .collect()
}

#[test]
fn blobs_go_up_before_the_vault_file_and_another_device_reads_them() {
    let (drive, base) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let passport = laptop.upsert(item("Passport")).unwrap();
    let added = laptop
        .attachment_add(
            passport.id.clone(),
            "scan.pdf".into(),
            "application/pdf".into(),
            b"scan".to_vec(),
        )
        .unwrap();
    let vault_id = laptop.vault_id();
    let blob_name = blob_file_name(&vault_id, &added.attachment.id);
    sync_with(&base, &laptop, &config("Personal")).unwrap();
    assert_eq!(
        uploaded_names(&drive),
        [blob_name.clone(), format!("pass-{vault_id}.vault")],
        "the blob first"
    );
    assert!(laptop.attachments_pending().is_empty());
    {
        let d = drive.lock().unwrap();
        let (_, file) = d.files.iter().find(|(_, f)| f.name == blob_name).unwrap();
        assert_eq!(file.content, added.blob);
        assert_eq!(file.props.get("pass_file_vault_id"), Some(&vault_id));
        // Never pinned: a blob doesn't change.
        assert!(!file.revisions[0].keep_forever);
    }
    // The restore list shows the vault once, not its files.
    let phone = restore(&base, "phone");
    log(&drive);
    assert_eq!(
        read_with(
            &base,
            &phone,
            &config(""),
            &passport.id,
            &added.attachment.id
        )
        .unwrap(),
        b"scan"
    );
    assert_eq!(methods(&drive), ["GET list", "GET file"]);
    // An idle sync of a vault with files costs no more than before (the daily collection ran).
    sync_with(&base, &phone, &config("")).unwrap();
    log(&drive);
    sync_with(&base, &phone, &config("")).unwrap();
    assert_eq!(methods(&drive), ["GET file"]);
}

#[test]
fn a_missing_blob_is_not_available_yet() {
    let (drive, base) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let deed = laptop.upsert(item("Deed")).unwrap();
    let added = laptop
        .attachment_add(
            deed.id.clone(),
            "deed.pdf".into(),
            String::new(),
            b"deed".to_vec(),
        )
        .unwrap();
    sync_with(&base, &laptop, &config("")).unwrap();
    let phone = restore(&base, "phone");
    let name = blob_file_name(&laptop.vault_id(), &added.attachment.id);
    drive.lock().unwrap().files.retain(|_, f| f.name != name);
    assert!(not_available(read_with(
        &base,
        &phone,
        &config(""),
        &deed.id,
        &added.attachment.id
    )));
    let (exchange, first) = get_exchange_with(
        base.clone(),
        TOKEN.into(),
        laptop.vault_id(),
        added.attachment.id.clone(),
    );
    assert!(not_available(drive_exchange(exchange, first)));
}

#[test]
fn the_browser_uploads_and_downloads_files_request_by_request() {
    let (drive, base) = setup();
    let browser = Vault::create_with_kdf("pw", "chrome", fast_kdf()).unwrap();
    let lease = browser.upsert(item("Lease")).unwrap();
    let added = browser
        .attachment_add(
            lease.id.clone(),
            "lease.pdf".into(),
            String::new(),
            b"lease".to_vec(),
        )
        .unwrap();
    let (exchange, first) = sync_exchange_with(base.clone(), browser.clone(), config("Personal"));
    drive_exchange(exchange, first).unwrap();
    assert_eq!(
        methods(&drive),
        // The blob: is it there? no, create. Then the vault file as before, then the first
        // daily collection lists the blobs.
        [
            "GET list",
            "POST upload",
            "GET list",
            "POST upload",
            "GET list",
            "GET list"
        ]
    );
    assert!(browser.attachments_pending().is_empty());

    let (exchange, first) = get_exchange_with(
        base.clone(),
        TOKEN.into(),
        browser.vault_id(),
        added.attachment.id.clone(),
    );
    let blob = drive_exchange(exchange, first).unwrap();
    assert_eq!(blob, added.blob);
    let phone = restore(&base, "phone");
    assert_eq!(
        phone
            .attachment_open(lease.id.clone(), added.attachment.id.clone(), blob)
            .unwrap(),
        b"lease"
    );
}

#[test]
fn removing_the_vault_from_drive_removes_its_files() {
    let (drive, base) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let x = laptop.upsert(item("X")).unwrap();
    laptop
        .attachment_add(x.id.clone(), "x.txt".into(), String::new(), b"x".to_vec())
        .unwrap();
    sync_with(&base, &laptop, &config("")).unwrap();
    // Another vault's blob stays.
    let other = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let other_item = other.upsert(item("Y")).unwrap();
    other
        .attachment_add(
            other_item.id.clone(),
            "y.txt".into(),
            String::new(),
            b"y".to_vec(),
        )
        .unwrap();
    sync_with(&base, &other, &config("")).unwrap();
    assert_eq!(drive.lock().unwrap().files.len(), 4);
    assert_eq!(remove_with(&base, TOKEN, &laptop.vault_id()).unwrap(), 2);
    let d = drive.lock().unwrap();
    let mut names: Vec<&str> = d.files.values().map(|f| f.name.as_str()).collect();
    names.sort();
    let other_id = other.vault_id();
    assert!(
        names
            .iter()
            .all(|n| n.contains(&other_id) || n.ends_with(".removed")),
        "{names:?}"
    );
    assert_eq!(names.len(), 3);
}

/// Drive takes no file (full, busy, a refusal): the vault syncs all the same, through the apps'
/// requests and through the browser's, and the file goes up later.
#[test]
fn a_file_drive_refuses_never_holds_back_the_vault() {
    use crate::attachments::FilesWaitReason::*;
    for (answer, reason) in [
        ((403, "storageQuotaExceeded"), StorageFull),
        ((400, "badRequest"), Failed),
        ((500, "backendError"), Failed),
    ] {
        for browser in [false, true] {
            let (drive, base) = setup();
            let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
            let deed = laptop.upsert(item("Deed")).unwrap();
            let added = laptop
                .attachment_add(deed.id.clone(), "d".into(), String::new(), b"deed".to_vec())
                .unwrap();
            let sync = || {
                if browser {
                    let (exchange, first) =
                        sync_exchange_with(base.clone(), laptop.clone(), config(""));
                    drive_exchange(exchange, first)
                } else {
                    sync_with(&base, &laptop, &config(""))
                }
            };
            drive.lock().unwrap().refuse_files = Some(answer);
            let result = sync().unwrap();
            assert!(result.uploaded, "{answer:?}");
            let waiting = result.files_waiting.unwrap();
            assert_eq!((waiting.files, waiting.reason), (1, Some(reason)), "{answer:?}");
            assert!(!waiting.message.is_empty());
            let phone = restore(&base, "phone");
            let read =
                || read_with(&base, &phone, &config(""), &deed.id, &added.attachment.id);
            assert!(not_available(read()), "{answer:?}");

            drive.lock().unwrap().refuse_files = None;
            assert_eq!(sync().unwrap().files_waiting, None, "{answer:?}");
            assert_eq!(read().unwrap(), b"deed");
        }
    }
}

/// A refused token still asks for a new one, whatever waits.
#[test]
fn an_expired_token_is_told_with_files_waiting() {
    let (drive, base) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let x = laptop.upsert(item("X")).unwrap();
    laptop
        .attachment_add(x.id, "x".into(), String::new(), b"x".to_vec())
        .unwrap();
    drive.lock().unwrap().expired = true;
    let err = sync_with(&base, &laptop, &config("")).unwrap_err();
    assert!(matches!(err, PassError::AuthRequired(_)), "{err:?}");
    assert_eq!(laptop.attachments_pending().len(), 1);
}
