//! Deleting blobs no item references any more. Each device keeps, in its local vault file, when it
//! first saw each stored blob without a reference ([`super::LocalFiles::unreferenced`]). A blob is
//! deleted once it has had no reference for [`UNREFERENCED_FOR_MS`] and only within
//! [`SYNCED_WITHIN_MS`] of a sync, so a device that has been offline doesn't delete files that
//! other devices still use. Items in the trash keep their files; blobs waiting for upload are
//! never deleted.

use std::collections::HashSet;

use crate::vault::Vault;
use crate::Result;

use super::{referenced, LocalFiles, Remote};

/// How long a blob stays without a reference before it is deleted: 30 days.
pub(crate) const UNREFERENCED_FOR_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Blobs are deleted only this soon after a sync: 24 hours.
pub(crate) const SYNCED_WITHIN_MS: i64 = 24 * 60 * 60 * 1000;
/// After a sync, the storage is listed at most this often: once a day.
pub(crate) const RUN_EVERY_MS: i64 = 24 * 60 * 60 * 1000;

/// Updates `local` with the blobs `stored` in the storage and returns the ones to delete. `keep`:
/// the blobs referenced by an item, or waiting for upload. `synced_at`: the vault's last sync.
pub(crate) fn plan(
    local: &mut LocalFiles,
    stored: &[String],
    keep: &HashSet<String>,
    now: i64,
    synced_at: Option<i64>,
) -> Vec<String> {
    let stored_set: HashSet<&str> = stored.iter().map(String::as_str).collect();
    // Referenced again (a merge brought a reference back), or gone from the storage.
    local
        .unreferenced
        .retain(|id, _| stored_set.contains(id.as_str()) && !keep.contains(id));
    let fresh = synced_at.is_some_and(|t| t <= now && now - t < SYNCED_WITHIN_MS);
    let mut delete = Vec::new();
    for id in stored {
        if keep.contains(id) {
            continue;
        }
        let first = *local.unreferenced.entry(id.clone()).or_insert(now);
        if fresh && now.saturating_sub(first) >= UNREFERENCED_FOR_MS {
            delete.push(id.clone());
        }
    }
    delete
}

/// Runs the collector on `remote` when it is due (`force`: whatever the last run). Returns how
/// many blobs were deleted. With `empty_cache`, unreferenced blobs are dropped from the local
/// cache at once (they can be downloaded again).
pub(crate) async fn collect<R: Remote>(
    vault: &Vault,
    remote: &R,
    now: i64,
    force: bool,
    empty_cache: bool,
) -> Result<u32> {
    let any = !referenced(vault).is_empty();
    let (due, synced_at) = vault.files_state(|s| {
        if any {
            s.local.seen = true;
        }
        let fresh = s
            .synced_at
            .is_some_and(|t| t <= now && now - t < SYNCED_WITHIN_MS);
        let due =
            s.local.seen && fresh && (force || now.saturating_sub(s.local.gc_at) >= RUN_EVERY_MS);
        (due, s.synced_at)
    });
    if !due {
        return Ok(0);
    }
    let stored = remote.list().await?;
    // Read after the listing, which may take a while: a file attached or restored meanwhile is
    // kept. Pending ones first, since a blob is marked once its item references it.
    let mut keep: HashSet<String> = vault.files_state(|s| s.local.pending.iter().cloned().collect());
    keep.extend(referenced(vault));
    let (delete, cache) = vault.files_state(|s| {
        keep.extend(s.local.pending.iter().cloned());
        s.local.gc_at = now;
        let delete = plan(&mut s.local, &stored, &keep, now, synced_at);
        (delete, s.cache.clone())
    });
    let mut deleted = 0;
    for id in delete {
        remote.delete(&id).await?;
        vault.files_state(|s| s.local.unreferenced.remove(&id));
        deleted += 1;
    }
    if let Some(cache) = cache.filter(|_| empty_cache) {
        for id in cache.list().unwrap_or_default() {
            if super::blob::is_id(&id) && !keep.contains(&id) {
                let _ = cache.delete(id);
            }
        }
    }
    Ok(deleted)
}

/// After a sync of the vault with the storage `remote`: notes the time and runs the collector if
/// it is due. A failure here doesn't fail the sync (the next one tries again).
pub(crate) async fn after_sync<R: Remote>(vault: &Vault, remote: &R, now: i64) {
    vault.files_state(|s| s.synced_at = Some(now));
    let _ = collect(vault, remote, now, false, true).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60 * 1000;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_blob_goes_after_30_days_without_a_reference_and_only_right_after_a_sync() {
        let mut local = LocalFiles::default();
        let keep: HashSet<String> = ["kept".to_string()].into();
        let stored = ids(&["kept", "old"]);
        let t0 = 1_000 * DAY;
        // First seen without a reference: noted, not deleted.
        assert!(plan(&mut local, &stored, &keep, t0, Some(t0)).is_empty());
        assert_eq!(local.unreferenced.get("old"), Some(&t0));
        assert!(!local.unreferenced.contains_key("kept"));
        // 29 days later: still kept.
        let t29 = t0 + 29 * DAY;
        assert!(plan(&mut local, &stored, &keep, t29, Some(t29)).is_empty());
        // 30 days, but the last sync was 2 days ago: kept.
        let t30 = t0 + 30 * DAY;
        assert!(plan(&mut local, &stored, &keep, t30, Some(t30 - 2 * DAY)).is_empty());
        assert!(plan(&mut local, &stored, &keep, t30, None).is_empty());
        // 30 days and a sync an hour ago: deleted. The first-seen time didn't move.
        assert_eq!(local.unreferenced.get("old"), Some(&t0));
        assert_eq!(
            plan(&mut local, &stored, &keep, t30, Some(t30 - DAY / 24)),
            ids(&["old"])
        );
    }

    #[test]
    fn a_reference_that_comes_back_resets_the_clock() {
        let mut local = LocalFiles::default();
        let stored = ids(&["a"]);
        let t0 = 500 * DAY;
        plan(&mut local, &stored, &HashSet::new(), t0, Some(t0));
        assert!(local.unreferenced.contains_key("a"));
        // A merge brings the reference back (an older app had dropped it).
        plan(
            &mut local,
            &stored,
            &["a".to_string()].into(),
            t0 + 10 * DAY,
            Some(t0),
        );
        assert!(local.unreferenced.is_empty());
        // Dropped again later: the 30 days start over.
        let t = t0 + 35 * DAY;
        assert!(plan(&mut local, &stored, &HashSet::new(), t, Some(t)).is_empty());
        assert_eq!(local.unreferenced.get("a"), Some(&t));
        // A blob gone from the storage leaves the map.
        plan(&mut local, &[], &HashSet::new(), t + DAY, Some(t + DAY));
        assert!(local.unreferenced.is_empty());
        // A clock that went back never deletes.
        plan(&mut local, &stored, &HashSet::new(), t, Some(t));
        assert!(plan(&mut local, &stored, &HashSet::new(), t - DAY, Some(t - DAY)).is_empty());
    }
}
