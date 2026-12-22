//! File attachments over WebDAV (and so Passyble Server and Cloud): blobs in the collection
//! `<vault file>.files/` beside the vault file, uploaded before it, read on another device, "not
//! available yet" while missing.
#![cfg(feature = "webdav")]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use pass_core::attachments::{webdav_file_get, webdav_file_read};
use pass_core::*;

/// A small WebDAV server: files by path, collections, `If-None-Match: *`, `MKCOL`, `PROPFIND`.
#[derive(Default)]
struct Dav {
    files: BTreeMap<String, Vec<u8>>,
    collections: BTreeSet<String>,
    version: u64,
    /// Blobs larger than this are refused with 507.
    max_blob: Option<usize>,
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
            let (status, extra, payload): (u16, String, Vec<u8>) = match method.as_str() {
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

#[test]
fn a_failed_blob_upload_keeps_the_vault_file_back() {
    let (dav, mut config) = setup();
    let laptop = Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap();
    let item = laptop
        .upsert(Item {
            title: "X".into(),
            ..Default::default()
        })
        .unwrap();
    laptop
        .attachment_add(item.id.clone(), "x".into(), String::new(), b"x".to_vec())
        .unwrap();
    // A vault in a folder that doesn't exist: the blob's collection can't be made.
    config.url = config.url.replace("/dav/ann/home", "/dav/ann/sub/home");
    let err = webdav_sync(laptop.clone(), config).unwrap_err();
    assert!(matches!(err, PassError::Network(_)), "{err:?}");
    let methods: Vec<String> = paths(&dav).into_iter().map(|(m, _)| m).collect();
    assert!(
        !methods.iter().any(|m| m == "GET"),
        "the vault file wasn't touched: {methods:?}"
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
    let err = webdav_sync(laptop.clone(), config.clone()).unwrap_err();
    assert!(
        matches!(&err, PassError::Network(m) if core_message_is(m.clone(), "webdav.quota_reached".into())),
        "{err:?}"
    );
    assert_eq!(laptop.attachments_pending(), [big.clone()]);
    let files = dav.lock().unwrap().files.clone();
    assert!(files.contains_key(&format!("/dav/ann/home.files/{small}")));
    let phone = Vault::unlock(webdav_download(config.clone()).unwrap(), "pw".into(), "phone".into())
        .unwrap();
    assert_eq!(phone.items().len(), 2, "both items arrived");

    // Room again: it goes up and the sync succeeds.
    dav.lock().unwrap().max_blob = None;
    webdav_sync(laptop.clone(), config).unwrap();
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
