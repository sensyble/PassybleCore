//! Attached files for the extension popup: `attachments.list` and `attachments.read`.
//!
//! Both are verified like `items.get` (a fill-only member's items never), for any kind of item,
//! logins included. A file leaves in chunks of at most [`MAX_CHUNK`] bytes, base64url, because
//! Chrome caps a native message from the host at 1 MB: the first chunk (offset 0) is verified
//! ("Open the file {name} from {title}") and decrypts the file, which then stays open for its next
//! chunks for two minutes, until its last chunk or a lock. A file this
//! device doesn't have is downloaded from the vault's storage; while that has none either the
//! answer is `{ "not_available": true }` ("File not available yet": try again later).

use serde::Deserialize;
use serde_json::{json, Value};

use super::{fill_only, vault_json, ErrorCode, RpcError, RpcResult};
use crate::agent::{OpenFileGrant, FILE_READ_GRANT};
use crate::{Agent, Reason};

/// Largest chunk `attachments.read` returns (512 KiB, about 683 KiB in base64url).
pub const MAX_CHUNK: u64 = 512 * 1024;
const LISTS_PER_MINUTE: usize = 30;
const READS_PER_MINUTE: usize = 240;
const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListParams {
    item: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadParams {
    item: String,
    /// The file's id from `attachments.list` or `items.get`.
    id: String,
    #[serde(default)]
    offset: u64,
    /// At most [`MAX_CHUNK`] (the default).
    length: Option<u64>,
}

fn rate_limited() -> RpcError {
    RpcError::new(
        ErrorCode::RateLimited,
        "Too many requests. Wait a minute and try again",
    )
}

fn no_item() -> RpcError {
    RpcError::new(ErrorCode::NotFound, "no such item")
}

fn no_file() -> RpcError {
    RpcError::new(ErrorCode::NotFound, "this item has no such file")
}

fn file_json(a: &pass_core::AttachmentRef) -> Value {
    json!({ "id": a.id, "name": a.name, "mime": a.mime, "size": a.size, "created": a.created_at })
}

/// The bytes `offset..offset+length` of `data` (`length` clamped to [`MAX_CHUNK`]), and whether
/// they reach its end.
pub(crate) fn chunk(data: &[u8], offset: u64, length: Option<u64>) -> Result<(&[u8], bool), RpcError> {
    let length = length.unwrap_or(MAX_CHUNK);
    if length == 0 || length > MAX_CHUNK {
        return Err(RpcError::new(
            ErrorCode::InvalidParams,
            format!("length must be 1 to {MAX_CHUNK}"),
        ));
    }
    let size = data.len() as u64;
    if offset > size {
        return Err(RpcError::new(ErrorCode::InvalidParams, "offset is past the end"));
    }
    let end = offset.saturating_add(length).min(size);
    Ok((&data[offset as usize..end as usize], end == size))
}

impl Agent {
    /// The live item `id` (any kind) of an open vault with its ref; fill-only refused.
    fn item_with_files(
        &self,
        id: &str,
    ) -> Result<(crate::VaultRef, std::sync::Arc<pass_core::Vault>, pass_core::Item), RpcError>
    {
        let opened = self.opened_or_locked()?;
        let (vault_ref, vault) = opened.holding(id).cloned().ok_or_else(no_item)?;
        let item = vault
            .get(id.to_string())
            .filter(|i| !i.is_trashed())
            .ok_or_else(no_item)?;
        if !vault_ref.can_reveal {
            return Err(fill_only());
        }
        Ok((vault_ref, vault, item))
    }

    /// `attachments.list`: an item's files (id, name, MIME type, size, when attached), verified.
    pub(super) fn rpc_attachments_list(&self, p: ListParams) -> RpcResult {
        let (vault_ref, _, item) = self.item_with_files(&p.item)?;
        if !self.within_rate("attachments_list", LISTS_PER_MINUTE, MINUTE) {
            return Err(rate_limited());
        }
        self.verified(Reason::ShowItem {
            title: item.title.clone(),
        })?;
        let files: Vec<Value> = item.attachments.iter().map(file_json).collect();
        Ok(json!({
            "item": item.id, "title": item.title, "attachments": files,
            "vault": vault_json(&vault_ref),
        }))
    }

    /// `attachments.read`: one chunk of a file, base64url, with `eof` on its last one. Offset 0
    /// verifies and opens the file; the next chunks of the same file follow without asking again
    /// while it stays open.
    pub(super) fn rpc_attachments_read(&self, p: ReadParams) -> RpcResult {
        let (vault_ref, vault, item) = self.item_with_files(&p.item)?;
        let file = item
            .attachments
            .iter()
            .find(|a| a.id == p.id)
            .cloned()
            .ok_or_else(no_file)?;
        if !self.within_rate("attachments_read", READS_PER_MINUTE, MINUTE) {
            return Err(rate_limited());
        }
        let now = self.now();
        let open = {
            let mut files = self.files();
            let kept = files.open.as_ref().is_some_and(|o| {
                o.item_id == item.id
                    && o.attachment_id == file.id
                    && self.since(o.at) < FILE_READ_GRANT
            });
            if !kept {
                files.open = None;
            }
            // A chunk after the first continues a verified read; one that doesn't is verified now.
            kept && p.offset > 0
        };
        if !open {
            self.verified(Reason::OpenFile {
                title: item.title.clone(),
                name: file.name.clone(),
            })?;
            let data = match self.read_file(&vault_ref, &vault, &item.id, &file.id) {
                Ok(data) => data,
                Err(e @ pass_core::PassError::NotFound(_))
                    if pass_core::core_message_is(e.to_string(), "attachments.not_available".into()) =>
                {
                    return Ok(json!({ "not_available": true, "message": e.to_string() }));
                }
                Err(e) => return Err(e.into()),
            };
            self.record_use(&item.id);
            self.files().open = Some(OpenFileGrant {
                item_id: item.id.clone(),
                attachment_id: file.id.clone(),
                data: zeroize::Zeroizing::new(data),
                at: now,
            });
        }
        let mut files = self.files();
        let Some(opened) = files.open.as_ref() else {
            return Err(RpcError::new(ErrorCode::Cancelled, "the vault locked"));
        };
        let (bytes, eof) = chunk(&opened.data, p.offset, p.length)?;
        let answer = json!({
            "id": file.id, "name": file.name, "mime": file.mime,
            "size": opened.data.len(), "offset": p.offset,
            "data": pass_core::b64url_encode(bytes.to_vec()), "eof": eof,
        });
        if eof {
            files.open = None;
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_cover_the_file_and_end_on_eof() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1_200_000).collect();
        let mut offset = 0u64;
        let mut joined = Vec::new();
        loop {
            let (bytes, eof) = chunk(&data, offset, None).unwrap();
            assert!(bytes.len() as u64 <= MAX_CHUNK);
            joined.extend_from_slice(bytes);
            offset += bytes.len() as u64;
            if eof {
                break;
            }
        }
        assert_eq!(joined, data);
        assert_eq!(chunk(&data, 0, Some(10)).unwrap(), (&data[..10], false));
        assert!(chunk(&data, 0, Some(MAX_CHUNK + 1)).is_err());
        assert!(chunk(&data, 0, Some(0)).is_err());
        assert!(chunk(&data, data.len() as u64 + 1, None).is_err());
        let empty: [u8; 0] = [];
        assert_eq!(chunk(&empty, 0, None).unwrap(), (&empty[..], true));
    }
}
