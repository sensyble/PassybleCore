//! Debug builds check that a host never does slow work while it holds a lock its window waits for.
//!
//! The desktop agent has one lock every request and the window thread take. Held during a merge, a
//! save, an upload or an Argon2id run, it freezes the whole app for as long as that takes, which no
//! ordinary test notices. So the host says when its thread has the lock ([`HostLock`]), and
//! everything that can take long calls [`slow_work`], which panics then. Release builds do nothing.

#[cfg(debug_assertions)]
thread_local! {
    static HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Exists while this thread holds the host's lock. Keep it beside the lock's guard.
#[derive(Debug)]
pub struct HostLock {
    /// Like a lock's guard, it stays on its thread.
    _here: std::marker::PhantomData<*const ()>,
}

impl HostLock {
    #[allow(clippy::new_without_default)]
    pub fn new() -> HostLock {
        #[cfg(debug_assertions)]
        HELD.with(|h| h.set(h.get() + 1));
        HostLock {
            _here: std::marker::PhantomData,
        }
    }
}

impl Drop for HostLock {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        HELD.with(|h| h.set(h.get() - 1));
    }
}

/// Called before work that can take long: the disk, the network, a key derivation, or anything
/// that waits for a vault's own lock (which a merge of thousands of items holds to its end).
#[track_caller]
#[inline]
pub fn slow_work() {
    #[cfg(debug_assertions)]
    if HELD.with(|h| h.get()) > 0 && !std::thread::panicking() {
        panic!("slow work while this thread holds the host's lock (see pass_core::host_lock)");
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use crate::Vault;

    fn caught(work: impl FnOnce() + std::panic::UnwindSafe) -> bool {
        std::panic::catch_unwind(work).is_err()
    }

    #[test]
    fn slow_work_is_refused_only_while_this_thread_holds_the_lock() {
        slow_work();
        let held = HostLock::new();
        let inner = HostLock::new();
        assert!(caught(slow_work));
        std::thread::spawn(slow_work).join().unwrap();
        drop(inner);
        assert!(caught(slow_work));
        drop(held);
        slow_work();
    }

    #[test]
    fn vaults_and_key_derivation_count_as_slow() {
        let vault = Vault::create("pw".into(), "d".into()).unwrap();
        let bytes = vault.serialize().unwrap();
        let _held = HostLock::new();
        let vault = std::panic::AssertUnwindSafe(vault);
        assert!(caught(|| {
            let _ = vault.serialize();
        }));
        assert!(caught(|| {
            vault.items();
        }));
        let other = bytes.clone();
        assert!(caught(|| {
            let _ = vault.merge_remote(other);
        }));
        assert!(caught(|| {
            let _ = Vault::unlock(bytes, "pw".into(), "d".into());
        }));
    }

    #[cfg(feature = "webdav")]
    #[test]
    fn requests_count_as_slow() {
        let _held = HostLock::new();
        assert!(caught(|| {
            let _ = crate::webdav_download(crate::WebDavConfig {
                url: "http://127.0.0.1:9/v".into(),
                username: "me".into(),
                password: "secret".into(),
                pins: Vec::new(),
            });
        }));
    }
}
