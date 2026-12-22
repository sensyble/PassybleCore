//! File attachments over WebDAV (and so Passyble Server and Cloud): blobs in the collection
//! `<vault file>.files/` beside the vault file, uploaded before it, read on another device, "not
//! available yet" while missing.
#![cfg(feature = "webdav")]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use pass_core::attachments::{webdav_file_get, webdav_file_read, BlobStore, FilesWaitReason};
use pass_core::*;

/// A small WebDAV server: files by path, collections, `If-None-Match: *`, `MKCOL`, `PROPFIND`.
#[derive(Default)]
struct Dav {
    files: BTreeMap<String, Vec<u8>>,
    collections: BTreeSet<String>,
    version: u64,
    /// Blobs larger than this are refused with 507.
    max_blob: Option<usize>,
    /// A server from before files: everything under `.files/` gets this status.
    no_files: Option<u16>,
    /// Uploads of blobs get this status, 0: the connection closes without an answer.
    refuse_blobs: Option<u16>,
    /// This blob is refused with 400.
    bad_blob: Option<String>,
    /// `GET /api/v1/info` of a Passyble Server; `None`: another server, 404.
    info: Option<String>,
    /// How often that was asked (not in `log`).
    info_asked: u32,
    /// Everything is answered with 401.
    signed_out: bool,
    /// (method, path, status) of every request.
    log: Vec<(String, String, u16)>,
}

fn serve(dav: Arc<Mutex<Dav>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut headers = Vec::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap();
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
            let header = |name: &str| {
                headers
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            };
            if path == "/api/v1/info" {
                assert_eq!(header("authorization"), None, "public, so no password goes along");
                let mut d = dav.lock().unwrap();
                d.info_asked += 1;
                let (status, body) = match &d.info {
                    Some(info) => (200, info.clone()),
                    None => (404, String::new()),
                };
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                continue;
            }
            assert_eq!(
                header("authorization").as_deref(),
                Some("Basic bWU6c2VjcmV0")
            );
            let mut body = vec![0; header("content-length").map_or(0, |l| l.parse().unwrap())];
            reader.read_exact(&mut body).unwrap();

            let mut d = dav.lock().unwrap();
            let parent = path
                .rsplit_once('/')
                .map(|(p, _)| format!("{p}/"))
                .unwrap_or_default();
            let etag = format!("\"v{}\"", d.version);
            let of_files = path.contains(".files/");
            let refused = match (method.as_str(), d.refuse_blobs) {
                _ if d.signed_out => Some(401),
                _ if of_files && d.no_files.is_some() => d.no_files,
                ("PUT", Some(status)) if of_files => Some(status),
                ("PUT", _) if d.bad_blob.as_ref().is_some_and(|id| path.ends_with(id.as_str())) => {
                    Some(400)
                }
                _ => None,
            };
            if refused == Some(0) {
                d.log.push((method, path, 0));
                continue;
            }
            let (status, extra, payload): (u16, String, Vec<u8>) = match method.as_str() {
                _ if refused.is_some() => (refused.unwrap(), String::new(), Vec::new()),
                "GET" => match d.files.get(&path) {
                    Some(b) => (200, format!("ETag: {etag}\r\n"), b.clone()),
                    None => (404, String::new(), Vec::new()),
                },
                "PUT" if !d.collections.contains(&parent) => (409, String::new(), Vec::new()),
                "PUT" if path.contains(".files/") && d.max_blob.is_some_and(|m| body.len() > m) => {
                    (507, String::new(), Vec::new())
                }
                "PUT" => {
                    let exists = d.files.contains_key(&path);
                    let ok = match (header("if-match"), header("if-none-match")) {
                        (Some(m), _) => exists && m == etag,
                        (_, Some(_)) => !exists,
                        _ => true,
                    };
                    if ok {
                        d.files.insert(path.clone(), body);
                        d.version += 1;
                        (201, format!("ETag: \"v{}\"\r\n", d.version), Vec::new())
                    } else {
                        (412, String::new(), Vec::new())
                    }
                }
                "DELETE" => match d.files.remove(&path) {
                    Some(_) => (204, String::new(), Vec::new()),
                    None => (404, String::new(), Vec::new()),
                },
                "MKCOL" => {
                    let above = path
                        .trim_end_matches('/')
                        .rsplit_once('/')
                        .map(|(p, _)| format!("{p}/"))
                        .unwrap_or_default();
                    if d.collections.contains(&path) {
                        (405, String::new(), Vec::new())
                    } else if !d.collections.contains(&above) {
                        (409, String::new(), Vec::new())
                    } else {
                        d.collections.insert(path.clone());
                        (201, String::new(), Vec::new())
                    }
                }
                "PROPFIND" => {
                    assert_eq!(header("depth").as_deref(), Some("1"));
                    if d.collections.contains(&path) {
                        let mut xml = format!(
                            "<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>{path}</d:href></d:response>"
                        );
                        for name in d.files.keys().filter(|f| f.starts_with(&path)) {
                            xml.push_str(&format!(
                                "<d:response><d:href>{name}</d:href></d:response>"
                            ));
                        }
                        xml.push_str("</d:multistatus>");
                        (207, String::new(), xml.into_bytes())
                    } else {
                        (404, String::new(), Vec::new())
                    }
                }
                _ => (405, String::new(), Vec::new()),
            };
            d.log.push((method, path, status));
            write!(
                stream,
                "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .unwrap();
            stream.write_all(&payload).unwrap();
        }
    });
    format!("http://{addr}/dav/ann/home")
}

fn setup() -> (Arc<Mutex<Dav>>, WebDavConfig) {
    let dav = Arc::new(Mutex::new(Dav {
        collections: BTreeSet::from(["/dav/ann/".to_string()]),
        ..Default::default()
    }));
    let config = WebDavConfig {
        url: serve(dav.clone()),
        username: "me".into(),
        password: "secret".into(),
        pins: Vec::new(),
    };
    (dav, config)
}

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn log(dav: &Arc<Mutex<Dav>>) -> Vec<String> {
    std::mem::take(&mut dav.lock().unwrap().log)
        .into_iter()
        .map(|(m, _, s)| format!("{m} {s}"))
        .collect()
}

fn paths(dav: &Arc<Mutex<Dav>>) -> Vec<(String, String)> {
    std::mem::take(&mut dav.lock().unwrap().log)
        .into_iter()
        .map(|(m, p, _)| (m, p))
        .collect()
}

fn not_available(result: Result<Vec<u8>>) -> bool {
    matches!(result, Err(PassError::NotFound(m)) if core_message_is(m.clone(), "attachments.not_available".into()))
}

#[test]
fn blobs_go_up_before_the_vault_file_and_another_device_reads_them() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let item = laptop
        .upsert(Item {
            title: "Passport".into(),
            ..Default::default()
        })
        .unwrap();
    let added = laptop
        .attachment_add(
            item.id.clone(),
            "scan.pdf".into(),
            "application/pdf".into(),
            b"scan".to_vec(),
        )
        .unwrap();
    let id = added.attachment.id.clone();
    let result = webdav_sync(laptop.clone(), config.clone()).unwrap();
    assert!(result.uploaded && result.created_remote);
    let blob_path = format!("/dav/ann/home.files/{id}");
    assert_eq!(
        paths(&dav),
        [
            // The blob: no collection yet (409), so MKCOL and again.
            ("PUT".into(), blob_path.clone()),
            ("MKCOL".into(), "/dav/ann/home.files/".into()),
            ("PUT".into(), blob_path.clone()),
            // Then the vault file, as before.
            ("GET".into(), "/dav/ann/home".into()),
            ("PUT".into(), "/dav/ann/home".into()),
            // The first daily collection lists the blobs.
            ("PROPFIND".into(), "/dav/ann/home.files/".into()),
        ]
    );
    assert_eq!(dav.lock().unwrap().files.get(&blob_path), Some(&added.blob));
    assert!(laptop.attachments_pending().is_empty());

    // An idle sync with files costs what it did before.
    webdav_sync(laptop.clone(), config.clone()).unwrap();
    assert_eq!(log(&dav), ["GET 200"]);

    // Another device reads the file once and keeps it in its cache.
    let phone = Vault::unlock(
        webdav_download(config.clone()).unwrap(),
        "pw".into(),
        "phone".into(),
    )
    .unwrap();
    let cache = attachments::MemoryBlobStore::new();
    phone.set_attachment_cache(Some(cache.clone()));
    log(&dav);
    assert_eq!(
        webdav_file_read(phone.clone(), config.clone(), item.id.clone(), id.clone()).unwrap(),
        b"scan"
    );
    assert_eq!(log(&dav), ["GET 200"]);
    assert_eq!(
        webdav_file_read(phone.clone(), config.clone(), item.id.clone(), id.clone()).unwrap(),
        b"scan"
    );
    assert!(log(&dav).is_empty(), "from the cache");
    assert_eq!(
        webdav_file_get(config.clone(), id.clone()).unwrap(),
        added.blob
    );
    log(&dav);

    // A second file goes into the existing collection directly.
    laptop
        .attachment_add(
            item.id.clone(),
            "b.txt".into(),
            String::new(),
            b"b".to_vec(),
        )
        .unwrap();
    webdav_sync(laptop, config).unwrap();
    assert_eq!(log(&dav), ["PUT 201", "GET 200", "PUT 201"]);
}

#[test]
fn a_blob_that_has_not_arrived_is_not_available_yet() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let item = laptop
        .upsert(Item {
            title: "Deed".into(),
            ..Default::default()
        })
        .unwrap();
    let added = laptop
        .attachment_add(
            item.id.clone(),
            "deed.pdf".into(),
            String::new(),
            b"deed".to_vec(),
        )
        .unwrap();
    webdav_sync(laptop.clone(), config.clone()).unwrap();
    let path = format!("/dav/ann/home.files/{}", added.attachment.id);
    dav.lock().unwrap().files.remove(&path);
    let phone = Vault::unlock(
        webdav_download(config.clone()).unwrap(),
        "pw".into(),
        "phone".into(),
    )
    .unwrap();
    assert!(not_available(webdav_file_read(
        phone.clone(),
        config.clone(),
        item.id.clone(),
        added.attachment.id.clone()
    )));
    assert!(not_available(webdav_file_get(
        config.clone(),
        added.attachment.id.clone()
    )));
    // The blob arrives: it opens.
    dav.lock().unwrap().files.insert(path, added.blob.clone());
    assert_eq!(
        webdav_file_read(phone, config, item.id, added.attachment.id).unwrap(),
        b"deed"
    );
}

/// An error the vault file runs into as well is told as before, and the file waits.
#[test]
fn a_missing_folder_or_a_refused_sign_in_still_fails_the_sync() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    with_file(&laptop, "X", b"x");
    let mut nowhere = config.clone();
    // A vault in a folder that doesn't exist: neither the blobs' collection nor the file.
    nowhere.url = config.url.replace("/dav/ann/home", "/dav/ann/sub/home");
    let err = webdav_sync(laptop.clone(), nowhere).unwrap_err();
    assert!(
        matches!(&err, PassError::Network(m) if core_message_is(m.clone(), "webdav.no_parent_folder".into())),
        "{err:?}"
    );
    dav.lock().unwrap().signed_out = true;
    let err = webdav_sync(laptop.clone(), config).unwrap_err();
    assert!(
        matches!(&err, PassError::Network(m) if core_message_is(m.clone(), "webdav.auth_failed".into())),
        "{err:?}"
    );
    assert_eq!(laptop.attachments_pending().len(), 1);
}

fn with_file(vault: &Arc<Vault>, title: &str, data: &[u8]) -> (String, String) {
    let item = vault
        .upsert(Item {
            title: title.into(),
            ..Default::default()
        })
        .unwrap();
    let added = vault
        .attachment_add(item.id.clone(), "f".into(), String::new(), data.to_vec())
        .unwrap();
    (item.id, added.attachment.id)
}

/// The server has no room for a file: the passwords sync anyway and other files go up, the file
/// waits, and the person is told.
#[test]
fn a_file_the_server_has_no_room_for_doesnt_hold_back_the_passwords() {
    let (dav, config) = setup();
    dav.lock().unwrap().max_blob = Some(1000);
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let (_, big) = with_file(&laptop, "Big", &[7; 5000]);
    let (_, small) = with_file(&laptop, "Small", b"fits");
    let waiting = webdav_sync(laptop.clone(), config.clone()).unwrap().files_waiting.unwrap();
    assert_eq!((waiting.files, waiting.bytes), (1, 5000));
    assert_eq!(waiting.reason, Some(FilesWaitReason::StorageFull));
    assert!(core_message_is(waiting.message, "attachments.waiting.storage_full".into()));
    assert_eq!(laptop.attachments_pending(), [big.clone()]);
    let files = dav.lock().unwrap().files.clone();
    assert!(files.contains_key(&format!("/dav/ann/home.files/{small}")));
    let phone = Vault::unlock(webdav_download(config.clone()).unwrap(), "pw".into(), "phone".into())
        .unwrap();
    assert_eq!(phone.items().len(), 2, "both items arrived");

    // Room again: it goes up.
    dav.lock().unwrap().max_blob = None;
    assert_eq!(webdav_sync(laptop.clone(), config).unwrap().files_waiting, None);
    assert!(laptop.attachments_pending().is_empty());
    assert!(dav.lock().unwrap().files.contains_key(&format!("/dav/ann/home.files/{big}")));
}

/// A vault that kept its files in the folder beside it gets a sync account: the files go there
/// too, or every other device would wait for them forever.
#[test]
fn files_follow_the_vault_to_a_new_storage() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let folder = attachments::MemoryBlobStore::new();
    laptop.set_attachment_cache(Some(folder.clone()));
    let (item, id) = with_file(&laptop, "Deed", b"deed");
    laptop.attachments_upload(folder.clone()).unwrap();
    assert!(laptop.attachments_pending().is_empty());

    webdav_sync(laptop.clone(), config.clone()).unwrap();
    let phone = Vault::unlock(webdav_download(config.clone()).unwrap(), "pw".into(), "phone".into())
        .unwrap();
    assert_eq!(webdav_file_read(phone, config.clone(), item, id.clone()).unwrap(), b"deed");
    log(&dav);
    webdav_sync(laptop.clone(), config.clone()).unwrap();
    assert_eq!(log(&dav), ["GET 200"], "once is enough");

    // The server was emptied (another account behind the same address): the files go up again
    // with the vault.
    dav.lock().unwrap().files.clear();
    webdav_sync(laptop, config).unwrap();
    assert!(dav.lock().unwrap().files.contains_key(&format!("/dav/ann/home.files/{id}")));
}

/// Whatever keeps a file from its place, the passwords arrive, the other device sees the file as
/// not there yet, and the file goes up once it can.
#[test]
fn no_refused_file_keeps_the_passwords_from_syncing() {
    use FilesWaitReason::*;
    let old = |status: u16| (Some(status), None);
    let refuse = |status: u16| (None, Some(status));
    for ((no_files, refuse_blobs), reason) in [
        (old(404), ServerTooOld),
        (old(405), ServerTooOld),
        (old(501), ServerTooOld),
        (refuse(413), TooLarge),
        (refuse(507), StorageFull),
        (refuse(500), Failed),
        (refuse(403), Failed),
        (refuse(0), Failed),
    ] {
        // Small ones go straight up; before a large one the collection is asked for.
        for size in [10, 200_000] {
            let case = format!("{no_files:?} {refuse_blobs:?} {size}");
            let (dav, config) = setup();
            {
                let mut d = dav.lock().unwrap();
                d.no_files = no_files;
                d.refuse_blobs = refuse_blobs;
            }
            let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
            let (item, id) = with_file(&laptop, "Deed", &vec![7; size]);
            let result = webdav_sync(laptop.clone(), config.clone()).unwrap();
            assert!(result.uploaded, "{case}");
            let waiting = result.files_waiting.unwrap();
            assert_eq!((waiting.files, waiting.bytes), (1, size as u64), "{case}");
            if refuse_blobs == Some(0) {
                // A dropped connection reads as either.
                assert!(matches!(waiting.reason, Some(Offline | Failed)), "{case}: {waiting:?}");
            } else {
                assert_eq!(waiting.reason, Some(reason), "{case}: {waiting:?}");
            }
            assert!(!waiting.message.is_empty(), "{case}");
            assert_eq!(laptop.attachments_waiting().unwrap(), waiting, "{case}");
            if size > 100_000 && no_files.is_some() {
                let sent = dav.lock().unwrap().log.clone();
                assert!(
                    !sent.iter().any(|(m, p, _)| m == "PUT" && p.contains(".files/")),
                    "not sent for nothing: {sent:?}"
                );
            }

            let phone = Vault::unlock(
                webdav_download(config.clone()).unwrap(),
                "pw".into(),
                "phone".into(),
            )
            .unwrap();
            assert_eq!(phone.get(item.clone()).unwrap().attachments.len(), 1, "{case}");
            let read = webdav_file_read(phone.clone(), config.clone(), item.clone(), id.clone());
            assert!(not_available(read), "{case}");
            // The phone has nothing to upload, and its sync leaves the reference alone.
            assert_eq!(webdav_sync(phone.clone(), config.clone()).unwrap().files_waiting, None);

            {
                let mut d = dav.lock().unwrap();
                d.no_files = None;
                d.refuse_blobs = None;
                d.log.clear();
            }
            if reason == ServerTooOld {
                // An old server isn't asked with every sync.
                let result = webdav_sync(laptop.clone(), config.clone()).unwrap();
                assert_eq!(result.files_waiting.unwrap().reason, Some(ServerTooOld), "{case}");
                assert_eq!(log(&dav), ["GET 200"], "{case}");
                assert!(laptop.attachments_mark_pending(None).unwrap().is_empty());
            }
            let result = webdav_sync(laptop, config.clone()).unwrap();
            assert_eq!(result.files_waiting, None, "{case}");
            assert_eq!(
                webdav_file_read(phone, config, item, id).unwrap(),
                vec![7; size],
                "{case}"
            );
        }
    }
}

/// One file the server won't have doesn't stop the others, nor a copy that is damaged here.
#[test]
fn one_bad_file_stops_no_other() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let cache = attachments::MemoryBlobStore::new();
    laptop.set_attachment_cache(Some(cache.clone()));
    let (_, refused) = with_file(&laptop, "Refused", b"1");
    let (_, damaged) = with_file(&laptop, "Damaged", b"22");
    let (_, good) = with_file(&laptop, "Good", b"333");
    cache.put(damaged.clone(), b"PSBF rubbish".to_vec()).unwrap();
    dav.lock().unwrap().bad_blob = Some(refused.clone());
    let waiting = webdav_sync(laptop.clone(), config).unwrap().files_waiting.unwrap();
    assert_eq!((waiting.files, waiting.reason), (2, Some(FilesWaitReason::Failed)));
    let mut left = [refused, damaged.clone()];
    left.sort();
    assert_eq!(laptop.attachments_pending(), left);
    let files = dav.lock().unwrap().files.clone();
    assert!(files.contains_key(&format!("/dav/ann/home.files/{good}")));
    assert!(!files.contains_key(&format!("/dav/ann/home.files/{damaged}")));
}

/// A Passyble Server says what it can do: one from before files gets no file at all, and one with
/// a lower limit no file above it. The person is told which it is, and the passwords sync.
#[test]
fn a_passyble_server_is_asked_before_a_large_file_goes_up() {
    let info = |features: &str| {
        Some(format!(
            r#"{{"service":"pass-server","version":"0.2.0","api":1,"features":{features}}}"#
        ))
    };
    let (dav, config) = setup();
    dav.lock().unwrap().info = info(r#"{"versions":true}"#);
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let (_, middle) = with_file(&laptop, "Middle", &[7; 100_000]);
    let (_, large) = with_file(&laptop, "Large", &[8; 300_000]);

    let result = webdav_sync(laptop.clone(), config.clone()).unwrap();
    assert!(result.uploaded, "the passwords went up");
    let waiting = result.files_waiting.unwrap();
    assert_eq!(waiting.reason, Some(FilesWaitReason::ServerTooOld));
    assert_eq!(waiting.files, 2);
    assert_eq!(log(&dav), ["GET 404", "PUT 201"], "no file was tried");
    assert_eq!(dav.lock().unwrap().info_asked, 1);

    // Updated, with a limit of its own. "Try again" doesn't wait for the hour to pass.
    dav.lock().unwrap().info = info(r#"{"files":true,"max_file_bytes":200000,"kem_keys":true}"#);
    assert!(laptop.attachments_mark_pending(None).unwrap().is_empty());
    let waiting = webdav_sync(laptop.clone(), config.clone()).unwrap().files_waiting.unwrap();
    assert_eq!(waiting.reason, Some(FilesWaitReason::TooLarge));
    assert_eq!((waiting.files, waiting.bytes), (1, 300_000));
    assert!(core_message_is(waiting.message, "attachments.waiting.too_large".into()));
    let puts = |dav: &Arc<Mutex<Dav>>| -> Vec<String> {
        paths(dav).into_iter().filter(|(m, _)| m == "PUT").map(|(_, p)| p).collect()
    };
    let sent = puts(&dav);
    assert!(sent.iter().any(|p| p.ends_with(&middle)));
    assert!(!sent.iter().any(|p| p.ends_with(&large)), "{sent:?}");

    // A higher limit: it goes up.
    dav.lock().unwrap().info = info(r#"{"files":true,"max_file_bytes":11534336}"#);
    assert_eq!(webdav_sync(laptop, config).unwrap().files_waiting, None);
    assert!(puts(&dav).iter().any(|p| p.ends_with(&large)));
}

/// Hangs up on every connection before it is secure, like a server that is down behind its
/// address, and counts them.
fn unreachable_server() -> (WebDavConfig, Arc<Mutex<u32>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            *count.lock().unwrap() += 1;
            drop(stream);
        }
    });
    let config = WebDavConfig {
        url: format!("https://{addr}/dav/ann/home"),
        username: "me".into(),
        password: "secret".into(),
        pins: Vec::new(),
    };
    (config, asked)
}

/// Offline, a sync waits for the connection once, not once for the file list, once per file and
/// once for the vault: the files stay, and the person is told why.
#[test]
fn offline_a_sync_asks_once_and_says_why_the_files_wait() {
    let (dav, config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let (_, one) = with_file(&laptop, "One", b"one");
    let (_, two) = with_file(&laptop, "Two", &[7; 100_000]);
    let (offline, asked) = unreachable_server();

    let error = webdav_sync(laptop.clone(), offline.clone()).unwrap_err();
    assert_eq!(*asked.lock().unwrap(), 1, "one wait for all of it");
    let PassError::Network(message) = error else {
        panic!("{error:?}");
    };
    assert!(core_message_is(message, "pinning.cant_connect".into()));
    let waiting = laptop.attachments_waiting().unwrap();
    assert_eq!((waiting.files, waiting.bytes), (2, 100_003));
    assert_eq!(waiting.reason, Some(FilesWaitReason::Offline));
    assert_eq!(waiting.reason.unwrap().as_str(), "offline");
    assert!(core_message_is(waiting.message, "attachments.waiting.offline".into()));
    assert_eq!(laptop.attachments_pending().len(), 2);

    // The next sync asks again; back online everything goes up.
    assert!(webdav_sync(laptop.clone(), offline).is_err());
    assert_eq!(*asked.lock().unwrap(), 2);
    let result = webdav_sync(laptop.clone(), config).unwrap();
    assert!(result.uploaded);
    assert_eq!((result.files_waiting, laptop.attachments_waiting()), (None, None));
    let files = &dav.lock().unwrap().files;
    for id in [one, two] {
        assert!(files.contains_key(&format!("/dav/ann/home.files/{id}")));
    }
}
