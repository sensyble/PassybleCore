//! What this device's own file of a shared vault says about its members list, besides the list: which
//! list the server has, if it isn't this one, and the member changes nobody else has confirmed.
//!
//! The user's trust record ([`crate::share::ShareTrust`]) syncs to their other devices, so it may name
//! only lists those can get. A file alone doesn't show whether the server has its list. So the file on
//! this device says it, signed by the user's keyset for this device. It is never part of an uploaded
//! copy, and older versions drop it. A file without it counts as a downloaded one.
//!
//! It also has a digest of the file's items: with it, the signature shows that this user wrote them all on
//! this device, whoever else has the vault key by now ([`super::own_file`]).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::shared::{invalid, open_own_key};
use super::{open, seal, Key, RecordFile, Result, Sealed, VaultFile};
use crate::encoding::b64_encode;
use crate::now_ms;
use crate::share::keys::verify_signature;
use crate::share::members::{cert_digest, verify_genesis, CertRef};
use crate::share::{MemberChange, UserKeyset};

/// Member changes by the digest of the list each made, the oldest first. Those that lost to another
/// list already are under no digest.
pub(super) type ChangesByList = Vec<(String, Vec<MemberChange>)>;

/// The unconfirmed member changes of one shared vault. They are kept in the file of that vault and in
/// the home vault's, which are written one after the other: the later `rev` counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredChanges")]
pub(crate) struct PendingChanges {
    /// Moves with every change of `lists`; 0 in what a 0.2 test build kept.
    pub(super) rev: i64,
    pub(super) lists: ChangesByList,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredChanges {
    Now { rev: i64, lists: ChangesByList },
    TestBuild(ChangesByList),
}

impl From<StoredChanges> for PendingChanges {
    fn from(s: StoredChanges) -> Self {
        match s {
            StoredChanges::Now { rev, lists } => PendingChanges { rev, lists },
            StoredChanges::TestBuild(lists) => PendingChanges { rev: 0, lists },
        }
    }
}

impl PendingChanges {
    /// Takes over `lists`, under a later `rev` if they differ.
    pub(super) fn update(&mut self, lists: ChangesByList) {
        if self.lists != lists {
            self.lists = lists;
            self.rev = now_ms().max(self.rev.saturating_add(1));
        }
    }
}

/// What else this device keeps about the list, for as long as its key or the list stays.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Notes {
    /// The `vk_commitment` of the key about which the user was told that somebody who left has it
    /// ([`super::SharedState::note_key_stays`]).
    pub(super) told_key: Option<String>,
    /// Digests of the lists, not on the server yet, with a new key the user asked for.
    pub(super) own_keys: Vec<String>,
    /// Managers in the list who signed one without themselves that lost to it.
    pub(super) leaving: Vec<String>,
}

/// See the module's description.
#[derive(Serialize, Deserialize)]
pub(super) struct LocalList {
    /// Digest of the list the file has.
    list: String,
    /// Digest of the newest list on the way there that the server had; `None` if none is known.
    published: Option<String>,
    pub(super) pending: PendingChanges,
    #[serde(default)]
    pub(super) notes: Notes,
    /// [`items_digest`] of the file; `None` from the first test builds that wrote this.
    #[serde(default)]
    items: Option<String>,
}

/// Of every item of a file: id, version and ciphertext, in the file's order.
fn items_digest(items: &[RecordFile]) -> Result<String> {
    let json = serde_json::to_vec(items).map_err(|_| invalid())?;
    Ok(b64_encode(&Sha256::digest(&json)))
}

/// As it is sealed in the file: the JSON of a [`LocalList`] and the user's signature.
#[derive(Serialize, Deserialize)]
struct SignedLocalList {
    body: String,
    sig: String,
}

fn message(vault_id: &str, genesis: &str, device_id: &str, body: &str) -> Result<Vec<u8>> {
    let mut msg = b"pass/local-list/v1:".to_vec();
    let parts = serde_json::to_vec(&(vault_id, genesis, device_id, body));
    msg.extend(parts.map_err(|_| invalid())?);
    Ok(msg)
}

fn aad(vault_id: &str) -> Vec<u8> {
    format!("pass/local-list/v1:{vault_id}").into_bytes()
}

impl LocalList {
    pub(super) fn new(
        list: &CertRef,
        published: Option<&CertRef>,
        pending: PendingChanges,
        notes: Notes,
        items: &[RecordFile],
    ) -> Result<LocalList> {
        Ok(LocalList {
            list: list.digest.clone(),
            published: published.map(|p| p.digest.clone()),
            pending,
            notes,
            items: Some(items_digest(items)?),
        })
    }

    /// Whether these are the items this device wrote the file with.
    pub(super) fn has_items(&self, items: &[RecordFile]) -> bool {
        self.items.is_some() && self.items == items_digest(items).ok()
    }

    /// Signed for this device and sealed with the vault key `vk`.
    pub(super) fn seal(
        &self,
        keyset: &UserKeyset,
        vault_id: &str,
        genesis: &str,
        device_id: &str,
        vk: &Key,
    ) -> Result<Sealed> {
        let body = serde_json::to_string(self).map_err(|_| invalid())?;
        let sig = keyset.sign(&message(vault_id, genesis, device_id, &body)?);
        let signed = serde_json::to_vec(&SignedLocalList { body, sig }).map_err(|_| invalid())?;
        seal(vk, &signed, &aad(vault_id))
    }

    /// What `file` says, if this user wrote it on this very device for the list the file has. A server
    /// can't make that up. Nothing else about the file is checked here.
    pub(super) fn of(file: &VaultFile, keyset: &UserKeyset, device_id: &str) -> Option<LocalList> {
        let sealed = file.local_list.as_ref()?;
        let (genesis, members) = (file.genesis.as_ref()?, file.members.as_ref()?);
        let vault_id = &file.vault_id;
        let genesis = verify_genesis(vault_id, genesis).ok()?;
        let vk = open_own_key(vault_id, members, keyset).ok()?;
        let plain = open(&vk, sealed, &aad(vault_id)).ok()??;
        let signed: SignedLocalList = serde_json::from_slice(&plain).ok()?;
        let msg = message(vault_id, &genesis, device_id, &signed.body).ok()?;
        if !verify_signature(keyset.sig_pub(), &msg, &signed.sig) {
            return None;
        }
        let local: LocalList = serde_json::from_str(&signed.body).ok()?;
        let list = cert_digest(vault_id, &genesis, &members.cert).ok()?;
        (local.list == list).then_some(local)
    }

    /// The part of `path`, the lists up to the file's, that the server had.
    pub(super) fn published<'a>(&self, path: &'a [CertRef]) -> Option<&'a [CertRef]> {
        let digest = self.published.as_ref()?;
        let at = path.iter().position(|r| &r.digest == digest)?;
        Some(&path[..=at])
    }
}
