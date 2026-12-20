//! The encrypted blob of one attached file (PSBF version 1):
//!
//! ```text
//! "PSBF" | 0x01 | nonce (24 bytes) | XChaCha20-Poly1305 ciphertext and tag
//! ```
//!
//! sealed with the attachment's own 32-byte key (kept in its [`AttachmentRef`], sealed with the
//! item) and AAD `pass/file/v1:<blob id>`, so a blob renamed to another id doesn't open.

use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, NONCE_LEN};
use crate::i18n::tr;
use crate::model::AttachmentRef;
use crate::{PassError, Result};

use super::MAX_FILE_BYTES;

pub(crate) const MAGIC: &[u8; 4] = b"PSBF";
pub(crate) const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 1 + NONCE_LEN;
/// The Poly1305 tag.
const TAG_LEN: usize = 16;
/// The largest blob: a file of [`MAX_FILE_BYTES`] with the header and the tag.
pub(crate) const MAX_BLOB_BYTES: usize = MAX_FILE_BYTES as usize + HEADER_LEN + TAG_LEN;

fn aad(id: &str) -> Vec<u8> {
    format!("pass/file/v1:{id}").into_bytes()
}

/// A new random blob id: 128 bits, lowercase hex.
pub(crate) fn new_id() -> String {
    crypto::random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether `id` is a blob id (32 lowercase hex digits). Ids from other devices and from storage
/// listings are checked before they become a path or a URL.
pub(crate) fn is_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `bytes` starts like a PSBF version 1 blob (the check a server can make on upload).
pub fn is_file_blob(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN + TAG_LEN && bytes.starts_with(MAGIC) && bytes[MAGIC.len()] == VERSION
}

fn key_of(key: &[u8]) -> Result<&[u8; KEY_LEN]> {
    key.try_into()
        .map_err(|_| PassError::Corrupt(tr!("attachments.damaged")))
}

/// Encrypts `data` as blob `id` with `key`.
pub(crate) fn seal(id: &str, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(too_large());
    }
    let (nonce, ct) = crypto::seal(key_of(key)?, data, &aad(id))?;
    let mut blob = Vec::with_capacity(HEADER_LEN + ct.len());
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Decrypts the blob of `attachment`. A wrong key, another blob, a changed byte or an unknown
/// format: `Corrupt`.
pub(crate) fn open(attachment: &AttachmentRef, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let damaged = || PassError::Corrupt(tr!("attachments.damaged"));
    if !is_file_blob(blob) || blob.len() > MAX_BLOB_BYTES {
        return Err(damaged());
    }
    let nonce = &blob[MAGIC.len() + 1..HEADER_LEN];
    crypto::open(
        key_of(&attachment.key)?,
        nonce,
        &blob[HEADER_LEN..],
        &aad(&attachment.id),
    )
    .ok_or_else(damaged)
}

pub(crate) fn too_large() -> PassError {
    PassError::InvalidInput(tr!(
        "attachments.too_large",
        max = MAX_FILE_BYTES / (1024 * 1024)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(id: &str, key: &[u8]) -> AttachmentRef {
        AttachmentRef {
            id: id.into(),
            name: "a.txt".into(),
            key: key.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn a_blob_opens_with_its_key_and_id_only() {
        let id = new_id();
        assert!(is_id(&id));
        let key = crypto::random_bytes::<32>();
        let blob = seal(&id, &key, b"hello file").unwrap();
        assert!(blob.starts_with(b"PSBF\x01"));
        assert!(is_file_blob(&blob));
        assert_eq!(blob.len(), 5 + 24 + 10 + 16);
        assert_eq!(
            &open(&reference(&id, &key), &blob).unwrap()[..],
            b"hello file"
        );

        // Another key.
        let other = crypto::random_bytes::<32>();
        assert!(matches!(
            open(&reference(&id, &other), &blob),
            Err(PassError::Corrupt(_))
        ));
        // The same blob under another id (the AAD binds the id).
        assert!(open(&reference(&new_id(), &key), &blob).is_err());
        // Any changed byte, the header included.
        for at in [0, 4, 5, 20, 29, blob.len() - 1] {
            let mut bad = blob.clone();
            bad[at] ^= 1;
            assert!(open(&reference(&id, &key), &bad).is_err(), "byte {at}");
        }
        // Cut short, a short key.
        assert!(open(&reference(&id, &key), &blob[..30]).is_err());
        assert!(open(&reference(&id, &key[..16]), &blob).is_err());
        assert!(seal(&id, &key[..16], b"x").is_err());
    }

    #[test]
    fn files_over_the_limit_are_refused() {
        let key = crypto::random_bytes::<32>();
        let max = vec![0u8; MAX_FILE_BYTES as usize];
        let blob = seal("0123456789abcdef0123456789abcdef", &key, &max).unwrap();
        assert_eq!(blob.len(), MAX_BLOB_BYTES);
        let over = vec![0u8; MAX_FILE_BYTES as usize + 1];
        assert!(matches!(
            seal("0123456789abcdef0123456789abcdef", &key, &over),
            Err(PassError::InvalidInput(_))
        ));
    }

    #[test]
    fn ids_are_checked() {
        assert!(is_id("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "../23456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(!is_id(bad), "{bad}");
        }
    }
}
