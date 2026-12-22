//! A vault on this computer is more than its `.vault` file: its attached files are in the folder
//! beside it (`<vault file>.files`), and changes that couldn't be saved wait in `-unsaved-` copies
//! for the next unlock. They follow the vault to a new place, and go with it when its local copy is
//! deleted.

use std::path::{Path, PathBuf};

use pass_core::attachments::{BlobStore, FolderBlobStore};

type Res<T> = Result<T, String>;

fn stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pass".into())
}

/// `<stem>-unsaved-<ms>.vault` beside `path`: the agent merges it into the vault at an unlock.
fn unsaved_beside(path: &Path, ms: &str) -> PathBuf {
    path.with_file_name(format!("{}-unsaved-{ms}.vault", stem(path)))
}

/// The `-unsaved-` copies beside the vault at `path`: when each was made, and where it is.
fn unsaved_copies(path: &Path) -> Vec<(String, PathBuf)> {
    let prefix = format!("{}-unsaved-", stem(path));
    let Some(entries) = path.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let ms = name.strip_prefix(&prefix)?.strip_suffix(".vault")?;
            let digits = !ms.is_empty() && ms.chars().all(|c| c.is_ascii_digit());
            digits.then(|| (ms.to_string(), entry.path()))
        })
        .collect()
}

/// A vault copied to a new place. Until [`Moved::settle`] it is taken back when dropped, so a change
/// of the settings that fails leaves nothing at the new place that a second try would open as an
/// older version of the vault.
#[derive(Debug)]
pub struct Moved {
    from: PathBuf,
    to: PathBuf,
    /// The vault file as it was copied.
    vault: Vec<u8>,
    /// The attached files the copy added there.
    files: Vec<String>,
    unsaved: Vec<PathBuf>,
    vault_written: bool,
    kept: bool,
}

/// Copies the vault at `from`, with its attached files and unsaved changes, to `to` (where there is
/// no vault yet) and reads every copy back. The attached files go first, so the vault file never
/// names one its folder lacks. The old place stays as it is.
pub fn copy_vault(from: &Path, to: &Path) -> Res<Moved> {
    let failed = crate::errors::file_not_saved;
    let mut moved = Moved {
        from: from.to_path_buf(),
        to: to.to_path_buf(),
        vault: std::fs::read(from).map_err(failed)?,
        files: Vec::new(),
        unsaved: Vec::new(),
        vault_written: false,
        kept: false,
    };
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).map_err(failed)?;
    }
    moved.copy_files()?;
    for (ms, copy) in unsaved_copies(from) {
        let target = unsaved_beside(to, &ms);
        if !target.exists() {
            let bytes = std::fs::read(&copy).map_err(failed)?;
            moved.unsaved.push(target.clone());
            write_checked(&target, &bytes)?;
        }
    }
    moved.vault_written = true;
    write_checked(to, &moved.vault)?;
    Ok(moved)
}

fn write_checked(path: &Path, bytes: &[u8]) -> Res<()> {
    pass_agent::store::write_file_atomically(path, bytes).map_err(crate::errors::file_not_saved)?;
    let back = std::fs::read(path).map_err(crate::errors::file_not_saved)?;
    if back != bytes {
        return Err(crate::errors::file_not_saved(format!(
            "{} reads back differently",
            path.display()
        )));
    }
    Ok(())
}

impl Moved {
    fn copy_files(&mut self) -> Res<()> {
        let failed = crate::errors::file_not_saved;
        let (old, new) = (FolderBlobStore::beside(&self.from), FolderBlobStore::beside(&self.to));
        for id in old.list().map_err(failed)? {
            let Some(bytes) = old.get(id.clone()).map_err(failed)? else {
                continue;
            };
            match new.get(id.clone()).map_err(failed)? {
                Some(there) if there == bytes => continue,
                // `put` keeps what is there: a damaged copy has to go first.
                Some(_) => new.delete(id.clone()).map_err(failed)?,
                None => {}
            }
            self.files.push(id.clone());
            new.put(id.clone(), bytes.clone()).map_err(failed)?;
            if new.get(id.clone()).map_err(failed)?.as_ref() != Some(&bytes) {
                return Err(crate::errors::file_not_saved(format!(
                    "attached file {id} reads back differently"
                )));
            }
        }
        Ok(())
    }

    /// The settings point at the new place: the copy stays, whatever happens next.
    pub fn settle(&mut self) {
        self.kept = true;
    }

    /// The old vault is closed too. What was still saved to the old place in between (an edit in the browser while Windows Hello asked)
    /// goes along as an unsaved copy, which the next unlock merges in.
    pub fn keep(mut self) -> Res<()> {
        self.settle();
        self.copy_files()?;
        for (ms, copy) in unsaved_copies(&self.from) {
            let target = unsaved_beside(&self.to, &ms);
            if !self.unsaved.contains(&target) && !target.exists() {
                let bytes = std::fs::read(&copy).map_err(crate::errors::file_not_saved)?;
                write_checked(&target, &bytes)?;
            }
        }
        let now = std::fs::read(&self.from).map_err(crate::errors::file_not_saved)?;
        if now != self.vault {
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis());
            write_checked(&unsaved_beside(&self.to, &ms.to_string()), &now)?;
        }
        Ok(())
    }
}

impl Drop for Moved {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        if self.vault_written {
            let _ = std::fs::remove_file(&self.to);
        }
        for copy in &self.unsaved {
            let _ = std::fs::remove_file(copy);
        }
        remove_ids(&self.to, &self.files);
    }
}

fn files_dir(vault: &Path) -> PathBuf {
    let mut dir = vault.as_os_str().to_owned();
    dir.push(".files");
    dir.into()
}

fn remove_ids(vault: &Path, ids: &[String]) {
    let store = FolderBlobStore::beside(vault);
    for id in ids {
        let _ = store.delete(id.clone());
    }
    // Only an empty folder goes.
    let _ = std::fs::remove_dir(files_dir(vault));
}

/// Deletes the local copy of the vault at `path`: the vault file, then its attached files. Anything
/// else in their folder stays.
pub fn delete_vault(path: &Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            crate::applog::plog!("vaults: a deleted vault's local copy stays: {e}");
            return;
        }
    }
    let ids = FolderBlobStore::beside(path).list().unwrap_or_default();
    remove_ids(path, &ids);
}

/// Takes shared vault `key` off this computer (left or deleted), its local copy with the attached
/// files too.
pub fn remove_shared(agent: &pass_agent::Agent, key: &str) {
    let path = agent
        .linked_configs()
        .into_iter()
        .find(|c| c.key == key)
        .map(|c| c.path);
    agent.remove_shared(key, true);
    if let Some(path) = path {
        delete_vault(&path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("pass-move-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("old")).unwrap();
            Folder(dir)
        }

        fn old(&self) -> PathBuf {
            self.0.join("old/pass.vault")
        }

        fn new_place(&self) -> PathBuf {
            self.0.join("cloud/mine.vault")
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A real vault with one attached file, saved at `path` with its files beside it: the item's
    /// and the file's id.
    fn demo_vault(path: &Path) -> (String, String) {
        let kdf = pass_core::KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            ..Default::default()
        };
        let vault = pass_core::Vault::create_with_kdf("demo", "laptop", kdf).unwrap();
        vault.set_attachment_cache(Some(std::sync::Arc::new(FolderBlobStore::beside(path))));
        let item = vault
            .upsert(pass_core::Item {
                title: "Lease".into(),
                ..Default::default()
            })
            .unwrap();
        vault
            .attachment_add(item.id.clone(), "scan.pdf".into(), "application/pdf".into(), b"demo".to_vec())
            .unwrap();
        let item = vault.get(item.id).unwrap();
        std::fs::write(path, vault.serialize().unwrap()).unwrap();
        (item.id, item.attachments[0].id.clone())
    }

    fn read_file(path: &Path, item: &str, file: &str) -> Option<Vec<u8>> {
        let vault = pass_core::Vault::unlock(std::fs::read(path).unwrap(), "demo".into(), "laptop".into()).unwrap();
        vault.set_attachment_cache(Some(std::sync::Arc::new(FolderBlobStore::beside(path))));
        vault
            .attachment_read_local(item.to_string(), file.to_string())
            .unwrap()
    }

    #[test]
    fn a_moved_vault_opens_its_attached_files_at_the_new_place() {
        let dir = Folder::new("files");
        let (item, file) = demo_vault(&dir.old());
        std::fs::write(dir.0.join("old/pass-unsaved-17.vault"), b"later edits").unwrap();
        std::fs::write(dir.0.join("old/pass-backup.vault"), b"the person's own").unwrap();
        copy_vault(&dir.old(), &dir.new_place()).unwrap().keep().unwrap();
        assert_eq!(read_file(&dir.new_place(), &item, &file).unwrap(), b"demo");
        // The old place is kept whole, as the note in Settings says.
        assert_eq!(read_file(&dir.old(), &item, &file).unwrap(), b"demo");
        assert_eq!(
            std::fs::read(dir.0.join("cloud/mine-unsaved-17.vault")).unwrap(),
            b"later edits"
        );
        assert_eq!(std::fs::read_dir(dir.0.join("cloud")).unwrap().count(), 3);
    }

    #[test]
    fn a_damaged_file_already_there_is_replaced() {
        let dir = Folder::new("damaged");
        let (item, file) = demo_vault(&dir.old());
        let there = files_dir(&dir.new_place());
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join(&file), b"half").unwrap();
        copy_vault(&dir.old(), &dir.new_place()).unwrap().keep().unwrap();
        assert_eq!(read_file(&dir.new_place(), &item, &file).unwrap(), b"demo");
    }

    #[test]
    fn a_change_of_the_settings_that_fails_leaves_nothing_behind() {
        let dir = Folder::new("undone");
        demo_vault(&dir.old());
        std::fs::write(dir.0.join("old/pass-unsaved-17.vault"), b"later edits").unwrap();
        drop(copy_vault(&dir.old(), &dir.new_place()).unwrap());
        assert_eq!(std::fs::read_dir(dir.0.join("cloud")).unwrap().count(), 0);
        assert!(dir.old().exists());
    }

    #[test]
    fn a_copy_that_fails_leaves_no_vault_there() {
        let dir = Folder::new("failed");
        demo_vault(&dir.old());
        // The files' folder can't be made: a file has its name.
        std::fs::create_dir_all(dir.0.join("cloud")).unwrap();
        std::fs::write(files_dir(&dir.new_place()), b"in the way").unwrap();
        assert!(copy_vault(&dir.old(), &dir.new_place()).is_err());
        assert!(!dir.new_place().exists());
        assert!(files_dir(&dir.new_place()).is_file());
    }

    #[test]
    fn an_edit_saved_to_the_old_place_meanwhile_goes_along() {
        let dir = Folder::new("meanwhile");
        demo_vault(&dir.old());
        let moved = copy_vault(&dir.old(), &dir.new_place()).unwrap();
        let (item, file) = demo_vault(&dir.old());
        moved.keep().unwrap();
        let unsaved = unsaved_copies(&dir.new_place());
        assert_eq!(unsaved.len(), 1);
        assert_eq!(
            std::fs::read(&unsaved[0].1).unwrap(),
            std::fs::read(dir.old()).unwrap()
        );
        let store = FolderBlobStore::beside(dir.new_place());
        assert!(store.get(file).unwrap().is_some());
        assert!(!item.is_empty());
    }

    #[test]
    fn deleting_a_local_copy_takes_its_files_and_nothing_else() {
        let dir = Folder::new("deleted");
        demo_vault(&dir.old());
        let own = files_dir(&dir.old()).join("my notes.txt");
        std::fs::write(&own, b"kept").unwrap();
        delete_vault(&dir.old());
        assert!(!dir.old().exists());
        let left: Vec<_> = std::fs::read_dir(files_dir(&dir.old())).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        std::fs::remove_file(own).unwrap();
        delete_vault(&dir.old());
        assert!(!files_dir(&dir.old()).exists());
    }
}
