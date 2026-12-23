//! This device's own file of a shared vault that no longer opens as the current one, since another
//! device of the user has seen a later members list, say. Before the app writes a downloaded copy over it,
//! the user's edits in it that never left this device go into that copy ([`Vault::take_unsent_edits`]).
//!
//! A shared vault takes nothing from a copy on a replaced key ([`OnOldKey::Ignore`]): somebody who was
//! removed still has that key. This file may be on one. What tells it from anything they can make is this
//! user's signature over its items, for this device ([`LocalList`]).

use serde::{Deserialize, Serialize};

use super::field_merge::{COPY_MARK, MERGE_MARK};
use super::local_list::LocalList;
use super::shared::open_own_key;
use super::{
    check_key, decrypt_record, local_files_aad, open, parse_file, split_fingerprint,
    unseen_passwords, Inner, Key, OnOldKey, Record, RecordFile, Result, Vault, VaultFile,
    RESCUE_MARK,
};
use crate::attachments::LocalFiles;
use crate::share::members::verify_genesis;
use crate::share::UserKeyset;

/// What [`Vault::take_unsent_edits`] did. After `None` and `Taken` the app may write over the file. After
/// any other it keeps the file under another name first, and tells the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum UnsentEdits {
    /// The file has no edit this vault lacks.
    None,
    /// This vault has the edits now: store and upload it.
    Taken,
    /// The file may hold edits, but nothing shows that this user made them on this device: it was written
    /// by an app up to 0.1.4, changed by somebody else, is for other keys of the user, or is another
    /// vault's.
    Unproven,
    /// The file is damaged.
    Unreadable,
    /// It has edits of the user, who may not change this vault any more.
    NotAllowed,
}

impl UnsentEdits {
    /// Whether the file has to be kept.
    pub fn keep_file(self) -> bool {
        !matches!(self, UnsentEdits::None | UnsentEdits::Taken)
    }
}

/// Whether this device wrote the version `r`, or merged it from one it wrote.
fn written_here(r: &Record, device_id: &str) -> bool {
    match r.device_id.chars().next() {
        Some(MERGE_MARK) => {
            let meta = r.meta.as_ref();
            meta.is_some_and(|m| m.s.contains_key(device_id))
        }
        // Whose version lost to whose isn't in it. It may be the only place left with this user's.
        Some(COPY_MARK) => true,
        _ => r.device_id.trim_end_matches(RESCUE_MARK) == device_id,
    }
}

/// Whether `file` is of the vault with the genesis digest `genesis`, which covers the vault's id.
fn is_of(file: &VaultFile, genesis: &str) -> bool {
    let of_file = file.genesis.as_ref();
    let digest = of_file.and_then(|g| verify_genesis(&file.vault_id, g).ok());
    digest.as_deref() == Some(genesis)
}

/// The vault key of `file` for its member `keyset`. `None`: it isn't theirs to open.
fn key_of(file: &VaultFile, keyset: &UserKeyset) -> Option<Key> {
    open_own_key(&file.vault_id, file.members.as_ref()?, keyset).ok()
}

impl Inner {
    /// Whether this vault may lack the version `r`, as far as the file shows without its key.
    fn may_lack(&self, r: &RecordFile) -> bool {
        let theirs = (r.updated_at, r.device_id.as_str());
        match self.records.get(&r.id) {
            None => !r.deleted,
            Some(ours) => theirs > ours.version() || (theirs < ours.version() && !r.deleted),
        }
    }

    /// The same once it is open: an earlier version this vault's was made from is no loss.
    fn lacks(&self, r: &Record) -> bool {
        let Some(ours) = self.records.get(&r.id) else {
            return true;
        };
        match (&ours.item, &ours.meta, &r.item, &r.meta) {
            (_, Some(ours), _, Some(theirs)) => !ours.includes(theirs),
            _ if r.version() > ours.version() => true,
            (Some(ours), _, Some(theirs), _) => !unseen_passwords(theirs, ours).is_empty(),
            _ => false,
        }
    }

    fn take_unsent(&mut self, mut file: VaultFile, device_id: &str) -> Result<UnsentEdits> {
        let Some(shared) = self.shared.as_ref() else {
            return Ok(UnsentEdits::NotAllowed);
        };
        // Before anything the file says of itself counts.
        if !is_of(&file, &shared.genesis_digest) {
            return Ok(UnsentEdits::Unproven);
        }
        // Written right after the server got every item in it.
        let synced = file.sync.as_ref().is_some_and(|s| {
            split_fingerprint(&s.fingerprint).0 == split_fingerprint(&file.fingerprint()).0
        });
        let items_left = !synced && file.items.iter().any(|r| self.may_lack(r));
        if !items_left && file.local_files.is_none() {
            return Ok(UnsentEdits::None);
        }
        let Some(key) = key_of(&file, &shared.keyset) else {
            return Ok(UnsentEdits::Unproven);
        };
        check_key(&file, &key)?;
        let proven = LocalList::of(&file, &shared.keyset, device_id)
            .is_some_and(|local| local.has_items(&file.items));
        let mut unsent = Vec::new();
        for r in std::mem::take(&mut file.items) {
            if !items_left || !self.may_lack(&r) {
                continue;
            }
            let (record, authentic) = decrypt_record(&file.vault_id, &key, &r)?;
            // Of what others wrote, this device only ever had what the server had too.
            let mine = !proven || (authentic && written_here(&record, device_id));
            if mine && self.lacks(&record) {
                unsent.push(r);
            }
        }
        // Attachments that wait for upload are on this device only, too.
        let files: LocalFiles = match &file.local_files {
            Some(sealed) => open(&key, sealed, &local_files_aad(&file.vault_id))?
                .and_then(|json| serde_json::from_slice(&json).ok())
                .unwrap_or_default(),
            None => LocalFiles::default(),
        };
        if unsent.is_empty() && !files.pending.iter().any(|id| self.waits_for(id)) {
            return Ok(UnsentEdits::None);
        }
        if !proven {
            return Ok(UnsentEdits::Unproven);
        }
        if self.check_writable().is_err() {
            return Ok(UnsentEdits::NotAllowed);
        }
        file.items = unsent;
        let same_key = key.as_slice() == self.vk.as_slice();
        self.merge_items(&file, &key, same_key, OnOldKey::Merge)?;
        for id in files.pending {
            if self.waits_for(&id) {
                self.files.local.seen = true;
                self.files.local.pending.insert(id);
            }
        }
        for (id, at) in files.sent {
            if self.waits_for(&id) {
                self.files.local.sent.insert(id, at);
            }
        }
        self.mark_dirty();
        Ok(UnsentEdits::Taken)
    }

    /// Whether an item has the attachment `id`, which this vault doesn't know to be on its way yet.
    fn waits_for(&self, id: &String) -> bool {
        let mut items = self.records.values().filter_map(|r| r.item.as_ref());
        !self.files.local.pending.contains(id)
            && !self.files.local.sent.contains_key(id)
            && items.any(|i| i.attachments.iter().any(|a| &a.id == id))
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// For an app about to write this shared vault, just opened from a download, over `own_file`, the file
    /// this device had of it and that no longer opens (`share.members_rollback`, say). Takes over the edits
    /// the user made on this device that never reached the server: new and changed items, and deletions, by
    /// the rules of any merge ([`Vault::merge_remote`]), so a later change or deletion of the same item by
    /// somebody else wins. Then store and upload this vault. Its files still waiting for upload come along.
    ///
    /// Only items count: never the members list of `own_file`, its keys, its settings or what others wrote.
    /// Nothing is taken unless the file is proven to be the one this user wrote on this device, since it
    /// may be on a key that somebody who was removed still has. See [`UnsentEdits`] for what to do with
    /// the file afterwards. A file that opens as usual needs none of this.
    pub fn take_unsent_edits(&self, own_file: Vec<u8>) -> UnsentEdits {
        let Ok(file) = parse_file(&own_file) else {
            return UnsentEdits::Unreadable;
        };
        let mut inner = self.lock();
        let device_id = inner.device_id.clone();
        let taken = inner.take_unsent(file, &device_id);
        taken.unwrap_or(UnsentEdits::Unreadable)
    }
}
