//! "The user quit Passyble": a note the app leaves when it is ended on purpose (Quit in the tray or the menu bar) and
//! takes away when it starts. While it is there, the native messaging host starts the app only for something the user
//! does in the extension, never for a request the extension sends by itself. A crash, an update, a restart of the app
//! and the end of the Windows session leave no note.
//!
//! It is for this sign-in to the computer only: after the next one the app starts with the browser as if it had never
//! been quit. On Windows it is a volatile registry key (gone with the sign-out, also with fast startup), on unix a
//! file beside the agent's socket. Named after the same user name as the pipe and the socket.

use std::io;

/// Leaves the note. The app calls it before it ends because the user chose Quit.
pub fn leave() -> io::Result<()> {
    imp::leave(&name())
}

/// Takes the note away: the app is starting.
pub fn clear() {
    imp::clear(&name());
}

/// Whether the user quit the app and it hasn't started since. An error reads as no.
pub fn left() -> bool {
    imp::left(&name())
}

fn name() -> String {
    format!("pass-agent-{}.quit", crate::ipc::user())
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, REG_OPTION_VOLATILE,
    };

    /// Directly under `Software`, which always exists: a missing key above it would be created
    /// volatile too, and nothing lasting could be written there until the next sign-in.
    fn path(name: &str) -> Vec<u16> {
        // A backslash would name a key below another one.
        format!("Software\\{}", name.replace('\\', "_"))
            .encode_utf16()
            .chain([0])
            .collect()
    }

    pub fn leave(name: &str) -> io::Result<()> {
        let path = path(name);
        let mut key: HKEY = null_mut();
        // SAFETY: `path` ends with a NUL and outlives the call; `key` receives a handle closed below.
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                null(),
                REG_OPTION_VOLATILE,
                KEY_READ,
                null(),
                &mut key,
                null_mut(),
            )
        };
        if code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // SAFETY: the handle just opened.
        unsafe { RegCloseKey(key) };
        Ok(())
    }

    pub fn clear(name: &str) {
        let path = path(name);
        // SAFETY: `path` ends with a NUL and outlives the call. A missing key is fine.
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) };
    }

    pub fn left(name: &str) -> bool {
        let path = path(name);
        let mut key: HKEY = null_mut();
        // SAFETY: as in `leave`.
        let code =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) };
        if code != ERROR_SUCCESS {
            return false;
        }
        // SAFETY: the handle just opened.
        unsafe { RegCloseKey(key) };
        true
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::PathBuf;

    /// Beside the agent's socket: `$XDG_RUNTIME_DIR` ends with the session, macOS empties `$TMPDIR` at a restart.
    fn path(name: &str) -> PathBuf {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join(name.replace('/', "_"))
    }

    pub fn leave(name: &str) -> io::Result<()> {
        let path = path(name);
        let _ = std::fs::remove_file(&path);
        // Never through a link somebody else put there (the fallback is a shared folder).
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map(|_| ())
    }

    pub fn clear(name: &str) {
        let _ = std::fs::remove_file(path(name));
    }

    pub fn left(name: &str) -> bool {
        std::fs::symlink_metadata(path(name)).is_ok_and(|m| m.is_file())
    }
}

#[cfg(test)]
mod tests {
    use super::imp;

    #[test]
    fn the_note_is_there_until_it_is_taken_away() {
        let name = format!("pass-agent-test-{}.quit", std::process::id());
        assert!(!imp::left(&name));
        imp::clear(&name);
        imp::leave(&name).unwrap();
        imp::leave(&name).unwrap();
        assert!(imp::left(&name));
        #[cfg(windows)]
        assert!(
            is_volatile(&name),
            "it must not outlive the sign-in to Windows"
        );
        imp::clear(&name);
        assert!(!imp::left(&name));
    }

    /// Windows refuses a lasting key below a volatile one.
    #[cfg(windows)]
    fn is_volatile(name: &str) -> bool {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE;
        use windows_sys::Win32::System::Registry::{
            RegCreateKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_OPTION_NON_VOLATILE,
        };
        let path: Vec<u16> = format!("Software\\{name}\\lasting")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut key: HKEY = null_mut();
        // SAFETY: as in `imp::leave`.
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ,
                null(),
                &mut key,
                null_mut(),
            )
        };
        code == ERROR_CHILD_MUST_BE_VOLATILE
    }
}
