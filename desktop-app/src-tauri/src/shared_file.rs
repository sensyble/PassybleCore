//! A shared vault's file on its server with the version it is: read with its ETag, replaced only while the server still
//! has that version. For taking a vault over (teams_handover.rs), where a file somebody else changed meanwhile is read
//! again and never merged. Every ordinary sync goes through `pass_core::webdav_sync`.

use pass_core::WebDavConfig;

use crate::i18n::tr;

pub struct File {
    pub bytes: Vec<u8>,
    /// A strong ETag.
    pub etag: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Stored,
    /// The server has another version by now (412). Nothing was written.
    Changed,
}

/// Up to this much of a vault file is read, as in pass-core.
#[cfg(feature = "webdav")]
const MAX_FILE: u64 = 64 * 1024 * 1024;

#[cfg(feature = "webdav")]
fn call(webdav: &WebDavConfig, method: &str) -> Result<ureq::Request, String> {
    use base64::Engine;
    pass_core::check_plain_http(&webdav.url).map_err(crate::commands::pass_err)?;
    let agent = crate::teams_api::file_agent(&webdav.pins).map_err(|e| e.message())?;
    let login = zeroize::Zeroizing::new(format!("{}:{}", webdav.username, webdav.password));
    let login = zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(login.as_bytes()));
    Ok(agent
        .request(method, &webdav.url)
        .set("Authorization", &format!("Basic {}", login.as_str())))
}

/// The host's own trouble in plain words; never the URL's path or the login.
#[cfg(feature = "webdav")]
fn refused(e: ureq::Error, webdav: &WebDavConfig) -> String {
    let asked = crate::errors::Asked::of(&webdav.url);
    match e {
        ureq::Error::Status(status, _) => {
            crate::applog::plog!("teams: the vault's file server answered {status}");
            match asked {
                Some(asked) if status >= 500 => asked.problem(),
                Some(asked) => asked.refused(),
                None => tr!("errors.server_problem"),
            }
        }
        ureq::Error::Transport(t) => crate::errors::network(&t.to_string()),
    }
}

/// The file as the server has it now. One without a version to compare is refused: it couldn't be replaced safely.
#[cfg(feature = "webdav")]
pub fn read(webdav: &WebDavConfig) -> Result<File, String> {
    use std::io::Read;
    let response = call(webdav, "GET")?.set("Cache-Control", "no-cache").call().map_err(|e| refused(e, webdav))?;
    let etag = response.header("ETag").map(|t| t.trim().to_string()).unwrap_or_default();
    if etag.is_empty() || etag.starts_with("W/") {
        let asked = crate::errors::Asked::of(&webdav.url);
        return Err(asked.map_or_else(|| tr!("errors.server_problem"), |a| a.unreadable()));
    }
    let mut bytes = Vec::new();
    pass_core::Paced::new(response.into_reader())
        .take(MAX_FILE)
        .read_to_end(&mut bytes)
        .map_err(|e| crate::errors::network(&e.to_string()))?;
    Ok(File { bytes, etag })
}

/// Puts `bytes` in the place of the version `etag`.
#[cfg(feature = "webdav")]
pub fn replace(webdav: &WebDavConfig, bytes: &[u8], etag: &str) -> Result<Put, String> {
    let request = call(webdav, "PUT")?
        .set("Content-Type", "application/octet-stream")
        .set("If-Match", etag);
    match pass_core::send_paced(request, bytes) {
        Ok(_) => Ok(Put::Stored),
        Err(ureq::Error::Status(412, _)) => Ok(Put::Changed),
        Err(e) => Err(refused(e, webdav)),
    }
}

#[cfg(not(feature = "webdav"))]
pub fn read(_webdav: &WebDavConfig) -> Result<File, String> {
    Err(tr!("errors.teams_no_network"))
}

#[cfg(not(feature = "webdav"))]
pub fn replace(_webdav: &WebDavConfig, _bytes: &[u8], _etag: &str) -> Result<Put, String> {
    Err(tr!("errors.teams_no_network"))
}
