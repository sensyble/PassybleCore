//! Blobs on a WebDAV server, Passyble Server and Passyble Cloud: the collection
//! `<vault file URL>.files/` beside the vault file (`/dav/{owner}/{vault}.files/{id}` on Passyble
//! Server), with the vault's credentials and certificate pins.
//!
//! - `PUT` with `If-None-Match: *`. A 412 means the blob is there already (an upload whose answer
//!   was lost): fine when its ETag is this blob's (Passyble Server sends the first 32 hex digits
//!   of its SHA-256). `MKCOL` of the collection when the server says it is missing (404 or 409).
//! - A server without files (Passyble Server before 0.2.0) answers 404, 405 or 501, and may hang up
//!   on a body it doesn't want. So before the first large blob a Passyble Server is asked what it
//!   can do (`GET /api/v1/info`), and any other server for the collection (`PROPFIND`).
//! - Blobs may take as long as the link needs, while data moves ([`crate::net::for_transfers`]).
//! - `GET` (404: not there), `DELETE` (404 is fine), `PROPFIND` with `Depth: 1` to list.

use std::cell::{Cell, OnceCell, RefCell};
use std::io::Read;
use std::sync::Arc;

use crate::i18n::tr;
use crate::vault::Vault;
use crate::webdav::{auth, client, Client, WebDavConfig};
use crate::{PassError, Result};

use super::blob::{self, MAX_BLOB_BYTES};
use super::{not_available, ready, FilesWaitReason, NotStored, Remote};

/// Largest PROPFIND answer read.
const MAX_LISTING_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `/api/v1/info` answer read.
const MAX_INFO_BYTES: u64 = 256 * 1024;
/// Blobs up to this size are sent without asking for the collection first.
const SMALL_BLOB: usize = 64 * 1024;
const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;

/// What the server says about files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    /// Not a Passyble Server, or no usable answer: found out by trying.
    Nothing,
    /// A Passyble Server from before files.
    NoFiles,
    /// Files up to this many bytes (the encrypted blob); `None`: it names no limit.
    Files(Option<u64>),
}

/// A Passyble Server's `/api/v1/info` for the vault at `vault_url`, `…/dav/{owner}/{vault}`.
fn info_url(vault_url: &str) -> Option<String> {
    let mut url = url::Url::parse(vault_url.trim()).ok()?;
    let mut path: Vec<&str> = url.path().trim_end_matches('/').split('/').collect();
    let (vault, owner) = (path.pop()?, path.pop()?);
    if vault.is_empty() || owner.is_empty() || path.pop()? != "dav" {
        return None;
    }
    let path = format!("{}/api/v1/info", path.join("/"));
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}

/// What the answer to `GET /api/v1/info` says about files. `features.files` came with them.
fn says(info: &serde_json::Value) -> Says {
    if info["service"] != "pass-server" {
        return Says::Nothing;
    }
    let features = &info["features"];
    if features["files"] != true {
        return Says::NoFiles;
    }
    Says::Files(features["max_file_bytes"].as_u64())
}

/// The blob collection of the vault at `config.url`. The HTTP client is made on first use, so a
/// sync with nothing to do for files costs nothing.
pub(crate) struct WebDavBlobs {
    config: WebDavConfig,
    client: OnceCell<Client>,
    /// The collection is known to be there.
    found: Cell<bool>,
    /// Asked at most once a sync ([`WebDavBlobs::says`]).
    says: Cell<Option<Says>>,
    /// See [`Remote::unreachable`]; worded like the vault file's sync does.
    unreachable: RefCell<Option<PassError>>,
}

/// `<vault file URL>.files/` (with `id`: `.files/<id>`), query kept.
pub(crate) fn files_url(vault_url: &str, id: Option<&str>) -> Result<String> {
    let mut url = url::Url::parse(vault_url.trim())
        .map_err(|_| PassError::InvalidInput(tr!("server.invalid_address")))?;
    let path = format!(
        "{}.files/{}",
        url.path().trim_end_matches('/'),
        id.unwrap_or_default()
    );
    url.set_path(&path);
    Ok(url.to_string())
}

/// Whether `etag` (Passyble Server's: the first 32 hex digits of the blob's SHA-256, quoted) is
/// that of `bytes`. An ETag of another form can't be checked and counts as a match.
fn same_blob(etag: &str, bytes: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let tag = etag.trim().trim_start_matches("W/").trim_matches('"');
    if tag.len() != 32 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let digest: String = Sha256::digest(bytes)[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    tag.eq_ignore_ascii_case(&digest)
}

/// The blob ids among the `href`s of a PROPFIND answer (any namespace prefix).
fn listed_ids(xml: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for segment in xml.split('<') {
        let Some((tag, text)) = segment.split_once('>') else {
            continue;
        };
        let name = tag.split_whitespace().next().unwrap_or_default();
        if name != "href" && !name.ends_with(":href") {
            continue;
        }
        let last = text
            .trim()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let decoded = percent_encoding::percent_decode_str(last).decode_utf8_lossy();
        if blob::is_id(&decoded) && !ids.iter().any(|i| i == &*decoded) {
            ids.push(decoded.into_owned());
        }
    }
    ids
}

impl WebDavBlobs {
    pub(crate) fn new(config: &WebDavConfig) -> WebDavBlobs {
        WebDavBlobs {
            config: config.clone(),
            client: OnceCell::new(),
            found: Cell::new(false),
            says: Cell::new(None),
            unreachable: RefCell::new(None),
        }
    }

    fn client(&self) -> Result<&Client> {
        if let Some(c) = self.client.get() {
            return Ok(c);
        }
        let made = client(&self.config)?;
        Ok(self.client.get_or_init(|| made))
    }

    /// `error`, after noting whether there is a connection at all ([`Remote::unreachable`]).
    fn error(&self, action: &str, error: ureq::Error) -> PassError {
        let client = match self.client() {
            Ok(client) => client,
            Err(e) => return e,
        };
        let never = matches!(&error, ureq::Error::Transport(t) if crate::net::never_connected(t));
        let error = client.error(action, error);
        if never && super::is_text(&error, &["pinning.cant_connect"]) {
            *self.unreachable.borrow_mut() = Some(error.clone());
        }
        error
    }

    fn request(&self, method: &str, url: &str) -> Result<ureq::Request> {
        if let Some(e) = self.unreachable() {
            return Err(e);
        }
        let client = self.client()?;
        let agent = match method {
            "GET" | "PUT" => &client.transfers,
            _ => &client.agent,
        };
        Ok(agent
            .request(method, url)
            .set("Authorization", &auth(&self.config)))
    }

    /// What the server says it can do. No answer is no error: trying tells it too.
    fn says(&self) -> Result<Says> {
        if let Some(says) = self.says.get() {
            return Ok(says);
        }
        if let Some(e) = self.unreachable() {
            return Err(e);
        }
        let mut says = Says::Nothing;
        if let Some(url) = info_url(&self.config.url) {
            match self.client()?.agent.get(&url).call() {
                Ok(response) => {
                    let mut bytes = Vec::new();
                    let read = response
                        .into_reader()
                        .take(MAX_INFO_BYTES)
                        .read_to_end(&mut bytes);
                    if read.is_ok() {
                        says = serde_json::from_slice(&bytes)
                            .map_or(Says::Nothing, |info| self::says(&info));
                    }
                }
                Err(ureq::Error::Status(..)) => {}
                Err(err) => {
                    let error = self.error(&tr!("action.upload"), err);
                    if self.unreachable().is_some() {
                        return Err(error);
                    }
                }
            }
        }
        self.says.set(Some(says));
        Ok(says)
    }

    /// The error for an upload answered with `err`.
    fn not_stored(&self, err: ureq::Error) -> NotStored {
        let no_route = matches!(err, ureq::Error::Status(404 | 405 | 501, _));
        let error = self.error(&tr!("action.upload"), err);
        // Not when the server said something of its own (no access to this vault any more).
        if no_route && super::is_text(&error, &["net.not_found", "net.refused", "net.server_error"])
        {
            return NotStored {
                reason: FilesWaitReason::ServerTooOld,
                error,
            };
        }
        error.into()
    }

    /// `missing`: the server just said there is no collection, so "it exists" (405) means the
    /// server doesn't know collections.
    fn make_collection(&self, missing: bool) -> std::result::Result<(), NotStored> {
        let url = files_url(&self.config.url, None)?;
        match self.request("MKCOL", &url)?.call() {
            Ok(_) => Ok(()),
            // 405: it exists already.
            Err(ureq::Error::Status(405, _)) if !missing => Ok(()),
            Err(err) => Err(self.not_stored(err)),
        }
    }

    /// Asks for the collection, and makes it if it is missing.
    fn find_collection(&self) -> std::result::Result<(), NotStored> {
        let url = files_url(&self.config.url, None)?;
        let answer = self
            .request("PROPFIND", &url)?
            .set("Depth", "1")
            .set("Content-Type", "application/xml; charset=utf-8")
            .send_string(PROPFIND_BODY);
        match answer {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(404 | 409, _)) => self.make_collection(true),
            Err(err) => Err(self.not_stored(err)),
        }
    }

    pub(crate) fn put_now(&self, id: &str, bytes: &[u8]) -> std::result::Result<(), NotStored> {
        let url = files_url(&self.config.url, Some(id))?;
        if bytes.len() > SMALL_BLOB {
            let action = || tr!("action.upload");
            match self.says()? {
                Says::NoFiles => {
                    return Err(NotStored {
                        reason: FilesWaitReason::ServerTooOld,
                        error: crate::net::status_error(&action(), 404),
                    })
                }
                Says::Files(Some(max)) if bytes.len() as u64 > max => {
                    return Err(crate::net::status_error(&action(), 413).into())
                }
                Says::Files(_) => self.found.set(true),
                Says::Nothing if !self.found.get() => {
                    self.find_collection()?;
                    self.found.set(true);
                }
                Says::Nothing => {}
            }
        }
        for first in [true, false] {
            let request = self
                .request("PUT", &url)?
                .set("Content-Type", "application/octet-stream")
                .set("If-None-Match", "*");
            match crate::net::send_paced(request, bytes) {
                Ok(_) => {
                    self.found.set(true);
                    return Ok(());
                }
                // There already (an upload whose answer was lost): fine when it is this blob.
                Err(ureq::Error::Status(412, response)) => {
                    return match response.header("ETag").map(str::to_string) {
                        Some(etag) if !same_blob(&etag, bytes) => {
                            Err(PassError::Conflict(tr!("webdav.kept_changing")).into())
                        }
                        _ => Ok(()),
                    };
                }
                // No collection yet.
                Err(ureq::Error::Status(404 | 409, _)) if first => self.make_collection(false)?,
                Err(err) => return Err(self.not_stored(err)),
            }
        }
        Err(PassError::Network(tr!(
            "webdav.no_parent_folder",
            action = tr!("action.upload")
        ))
        .into())
    }

    pub(crate) fn get_now(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let url = files_url(&self.config.url, Some(id))?;
        match self.request("GET", &url)?.call() {
            Ok(response) => {
                let mut bytes = Vec::new();
                crate::net::Paced::new(response.into_reader())
                    .take(MAX_BLOB_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| {
                        let action = tr!("action.download");
                        crate::net::read_error(&action, &e, || {
                            crate::net::unexpected_answer(&action)
                        })
                    })?;
                Ok(Some(bytes))
            }
            // 405 and 501: a server that holds no files yet.
            Err(ureq::Error::Status(404 | 405 | 410 | 501, _)) => Ok(None),
            Err(err) => Err(self.error(&tr!("action.download"), err)),
        }
    }

    fn delete_now(&self, id: &str) -> Result<()> {
        let url = files_url(&self.config.url, Some(id))?;
        match self.request("DELETE", &url)?.call() {
            Ok(_) | Err(ureq::Error::Status(404 | 410, _)) => Ok(()),
            Err(err) => Err(self.error(&tr!("action.delete"), err)),
        }
    }

    fn list_now(&self) -> Result<Vec<String>> {
        let url = files_url(&self.config.url, None)?;
        let sent = self
            .request("PROPFIND", &url)?
            .set("Depth", "1")
            .set("Content-Type", "application/xml; charset=utf-8")
            .send_string(PROPFIND_BODY);
        match sent {
            Ok(response) => {
                let mut bytes = Vec::new();
                response
                    .into_reader()
                    .take(MAX_LISTING_BYTES)
                    .read_to_end(&mut bytes)
                    .map_err(|e| {
                        let action = tr!("action.list");
                        crate::net::read_error(&action, &e, || {
                            crate::net::unexpected_answer(&action)
                        })
                    })?;
                Ok(listed_ids(&String::from_utf8_lossy(&bytes)))
            }
            Err(ureq::Error::Status(404, _)) => Ok(Vec::new()),
            Err(err) => Err(self.error(&tr!("action.list"), err)),
        }
    }
}

impl Remote for WebDavBlobs {
    async fn put(&self, id: &str, blob: &[u8]) -> std::result::Result<(), NotStored> {
        self.put_now(id, blob)
    }

    async fn get(&self, id: &str) -> Result<Option<Vec<u8>>> {
        self.get_now(id)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        self.delete_now(id)
    }

    async fn list(&self) -> Result<Vec<String>> {
        self.list_now()
    }

    fn unreachable(&self) -> Option<PassError> {
        self.unreachable.borrow().clone()
    }
}

/// File `attachment_id` of item `item_id`: from this device if it has it, else downloaded from
/// the vault's WebDAV server (or Passyble Server / Cloud) and kept in the cache. `NotFound` with
/// `attachments.not_available` ("File not available yet") while the blob isn't there. Blocking.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn webdav_file_read(
    vault: Arc<Vault>,
    config: WebDavConfig,
    item_id: String,
    attachment_id: String,
) -> Result<Vec<u8>> {
    let files = WebDavBlobs::new(&config);
    ready(super::read_file(&vault, &files, &item_id, &attachment_id))
}

/// The encrypted blob `blob_id` stored beside the vault file at `config`, for copying a file to
/// another vault ([`Vault::attachments_unavailable`], then `Vault::attachment_stage`). `NotFound`
/// with `attachments.not_available` if it isn't there. Blocking.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn webdav_file_get(config: WebDavConfig, blob_id: String) -> Result<Vec<u8>> {
    if !blob::is_id(&blob_id) {
        return Err(not_available());
    }
    WebDavBlobs::new(&config)
        .get_now(&blob_id)?
        .ok_or_else(not_available)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_collection_sits_beside_the_vault_file() {
        assert_eq!(
            files_url(
                "https://dav.example.com/remote.php/dav/files/me/pass.vault",
                None
            )
            .unwrap(),
            "https://dav.example.com/remote.php/dav/files/me/pass.vault.files/"
        );
        assert_eq!(
            files_url(
                "https://pass.example.com/dav/ann/home",
                Some("0123456789abcdef0123456789abcdef")
            )
            .unwrap(),
            "https://pass.example.com/dav/ann/home.files/0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            files_url("https://x.example/v/my%20vault.vault?a=1", Some("ab")).unwrap(),
            "https://x.example/v/my%20vault.vault.files/ab?a=1"
        );
    }

    #[test]
    fn the_info_address_is_on_the_vaults_server() {
        let info = |url: &str| info_url(url);
        assert_eq!(
            info("https://pass.example.com/dav/ann/home").as_deref(),
            Some("https://pass.example.com/api/v1/info")
        );
        assert_eq!(
            info("https://h:8443/pass/dav/ann/my%20home/?a=1").as_deref(),
            Some("https://h:8443/pass/api/v1/info")
        );
        // Nextcloud and other WebDAV servers.
        for url in [
            "https://dav.example.com/remote.php/dav/files/me/pass.vault",
            "https://dav.example.com/pass.vault",
            "https://dav.example.com/dav/pass.vault",
            "https://dav.example.com/",
        ] {
            assert_eq!(info(url), None, "{url}");
        }
    }

    #[test]
    fn a_server_that_names_no_files_is_older() {
        let of = |json: &str| says(&serde_json::from_str(json).unwrap());
        assert_eq!(of(r#"{"service":"pass-server"}"#), Says::NoFiles);
        assert_eq!(
            of(r#"{"service":"pass-server","features":{"files":true,"max_file_bytes":5}}"#),
            Says::Files(Some(5))
        );
        assert_eq!(
            of(r#"{"service":"pass-server","features":{"files":true}}"#),
            Says::Files(None)
        );
        assert_eq!(of(r#"{"service":"other","features":{}}"#), Says::Nothing);
        assert_eq!(of("[1]"), Says::Nothing);
    }

    #[test]
    fn a_stored_blob_is_recognised_by_its_server_etag() {
        use sha2::{Digest, Sha256};
        let blob = b"PSBF\x01 some blob".to_vec();
        let hex: String = Sha256::digest(&blob)[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(same_blob(&format!("\"{hex}\""), &blob));
        assert!(!same_blob(&format!("\"{hex}\""), b"other"));
        // ETags of other servers can't be checked.
        assert!(same_blob("\"v3\"", &blob));
        assert!(same_blob("W/\"abc\"", &blob));
    }

    #[test]
    fn propfind_answers_are_read_with_any_prefix() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
 <d:response><d:href>/dav/ann/home.files/</d:href></d:response>
 <d:response><d:href>/dav/ann/home.files/0123456789abcdef0123456789abcdef</d:href></d:response>
 <D:response><D:href>https://h/dav/ann/home.files/fedcba9876543210fedcba9876543210</D:href></D:response>
 <response><href> /x/ffffffffffffffffffffffffffffffff/ </href></response>
 <d:response><d:href>/dav/ann/home.files/readme.txt</d:href></d:response>
 <D:response><D:href>/dav/ann/home.files//abcdefabcdefabcdefabcdefabcdefab</D:href><D:propstat><D:prop><D:getcontentlength>45</D:getcontentlength></D:prop></D:propstat></D:response>
</d:multistatus>"#;
        assert_eq!(
            listed_ids(xml),
            vec![
                "0123456789abcdef0123456789abcdef",
                "fedcba9876543210fedcba9876543210",
                "ffffffffffffffffffffffffffffffff",
                "abcdefabcdefabcdefabcdefabcdefab"
            ]
        );
    }
}
