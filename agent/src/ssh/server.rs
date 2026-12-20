//! The SSH agent's listener on the desktop: a named pipe on Windows that only the current user
//! (and SYSTEM) may open, or a 0600 unix socket in a 0700 folder elsewhere. Each connection gets
//! its own thread, and the program at the other end is found from its process id for the
//! approval prompt. Which pipe or socket to use is the app's choice (`ssh_agent.rs`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use interprocess::local_socket::traits::{ListenerExt as _, Stream as _};
use interprocess::local_socket::{ListenerOptions, Name, Stream};

use super::{serve, SshClient};
use crate::Agent;

/// Connections served at once; more are closed right away.
pub const MAX_CONNECTIONS: usize = 32;

/// Where the SSH agent listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshAddress {
    /// A named pipe `\\.\pipe\<name>` (Windows).
    Pipe(String),
    /// A unix socket file.
    Socket(PathBuf),
}

impl SshAddress {
    /// What `SSH_AUTH_SOCK` is set to for it.
    pub fn display(&self) -> String {
        match self {
            SshAddress::Pipe(name) => format!(r"\\.\pipe\{name}"),
            SshAddress::Socket(path) => path.to_string_lossy().into_owned(),
        }
    }

    fn name(&self) -> io::Result<Name<'static>> {
        match self {
            SshAddress::Pipe(name) => {
                use interprocess::local_socket::{GenericNamespaced, ToNsName};
                name.clone().to_ns_name::<GenericNamespaced>()
            }
            SshAddress::Socket(path) => {
                use interprocess::local_socket::{GenericFilePath, ToFsName};
                path.clone().to_fs_name::<GenericFilePath>()
            }
        }
    }
}

/// The open connections, so a stop can cut them (their threads block in a read otherwise, and on
/// Windows an open instance keeps the pipe name taken).
#[derive(Default)]
struct Live {
    next: u64,
    conns: Vec<(u64, RawConn)>,
    /// Connection threads that haven't closed their stream yet.
    open: usize,
}

#[cfg(windows)]
type RawConn = isize;
#[cfg(unix)]
type RawConn = i32;
#[cfg(not(any(windows, unix)))]
type RawConn = ();

/// A running SSH agent listener. Dropping it (or [`SshServer::stop`]) stops accepting, closes the
/// open connections and frees the pipe name or removes the socket file before it returns.
pub struct SshServer {
    address: SshAddress,
    stop: Arc<AtomicBool>,
    live: Arc<Mutex<Live>>,
    /// Disconnects when the accepting thread has dropped the listener.
    accept_done: mpsc::Receiver<()>,
}

impl SshServer {
    pub fn address(&self) -> &SshAddress {
        &self.address
    }

    /// Stops listening; see [`SshServer`].
    pub fn stop(self) {}

    fn shut_down(&self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wakes the accepting thread, which sees `stop` and drops the listener.
        if let Ok(name) = self.address.name() {
            let _ = Stream::connect(name);
        }
        let _ = self.accept_done.recv_timeout(Duration::from_secs(2));
        for (_, raw) in lock(&self.live).conns.drain(..) {
            cut(raw);
        }
        // Their threads close the streams; until then a Windows pipe name stays taken.
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while lock(&self.live).open > 0 && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
        if let SshAddress::Socket(path) = &self.address {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for SshServer {
    fn drop(&mut self) {
        self.shut_down();
    }
}

fn lock(live: &Mutex<Live>) -> std::sync::MutexGuard<'_, Live> {
    live.lock().unwrap_or_else(|p| p.into_inner())
}

/// Starts listening at `address`. On Windows this fails when the pipe exists already (another
/// agent, such as Windows' "OpenSSH Authentication Agent" service, holds it). On unix a socket
/// file nobody answers on is replaced; one in use is not.
pub fn listen(agent: Arc<Agent>, address: SshAddress) -> io::Result<SshServer> {
    let listener = create(&address)?;
    let stop = Arc::new(AtomicBool::new(false));
    let live: Arc<Mutex<Live>> = Arc::default();
    let (done, accept_done) = mpsc::channel::<()>();
    let accept_stop = stop.clone();
    let accept_live = live.clone();
    thread::Builder::new()
        .name("pass-ssh-accept".into())
        .spawn(move || {
            let _done = done;
            for conn in listener.incoming() {
                if accept_stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(conn) = conn else { continue };
                let id = {
                    let mut live = lock(&accept_live);
                    if live.conns.len() >= MAX_CONNECTIONS {
                        continue;
                    }
                    live.next += 1;
                    let id = live.next;
                    live.conns.push((id, raw(&conn)));
                    live.open += 1;
                    id
                };
                let agent = agent.clone();
                let stop = accept_stop.clone();
                let conn_live = accept_live.clone();
                let spawned = thread::Builder::new()
                    .name("pass-ssh-conn".into())
                    .spawn(move || {
                        let client = peer(&conn);
                        serve(&agent, &conn, client, &|| stop.load(Ordering::SeqCst));
                        // Off the list before the stream closes, so a stop never cuts a closed handle.
                        let mut live = lock(&conn_live);
                        live.conns.retain(|(i, _)| *i != id);
                        drop(conn);
                        live.open -= 1;
                    });
                if spawned.is_err() {
                    let mut live = lock(&accept_live);
                    live.conns.retain(|(i, _)| *i != id);
                    live.open -= 1;
                }
            }
        })?;
    Ok(SshServer {
        address,
        stop,
        live,
        accept_done,
    })
}

#[cfg(windows)]
fn raw(conn: &Stream) -> RawConn {
    use std::os::windows::io::{AsHandle, AsRawHandle};
    match conn {
        Stream::NamedPipe(pipe) => pipe.as_handle().as_raw_handle() as isize,
        #[allow(unreachable_patterns)]
        _ => 0,
    }
}

/// Ends a connection from the server's side: its blocked read fails and its thread ends.
#[cfg(windows)]
fn cut(raw: RawConn) {
    if raw != 0 {
        // SAFETY: the handle is open: a connection's thread takes it off the list (under the lock
        // the caller holds) before closing it.
        unsafe {
            windows_sys::Win32::System::Pipes::DisconnectNamedPipe(raw as _);
        }
    }
}

#[cfg(unix)]
fn raw(conn: &Stream) -> RawConn {
    use std::os::fd::{AsFd, AsRawFd};
    let Stream::UdSocket(socket) = conn;
    socket.as_fd().as_raw_fd()
}

#[cfg(unix)]
fn cut(raw: RawConn) {
    // SAFETY: the descriptor is open (see the Windows `cut`); shutdown doesn't close it.
    unsafe {
        libc::shutdown(raw, libc::SHUT_RDWR);
    }
}

#[cfg(not(any(windows, unix)))]
fn raw(_conn: &Stream) -> RawConn {}

#[cfg(not(any(windows, unix)))]
fn cut(_raw: RawConn) {}

#[cfg(windows)]
fn create(address: &SshAddress) -> io::Result<interprocess::local_socket::Listener> {
    use interprocess::os::windows::local_socket::ListenerOptionsExt as _;
    let options = ListenerOptions::new()
        .name(address.name()?)
        .security_descriptor(win::user_only()?);
    options.create_sync()
}

#[cfg(unix)]
fn create(address: &SshAddress) -> io::Result<interprocess::local_socket::Listener> {
    use std::os::unix::fs::PermissionsExt;
    let SshAddress::Socket(path) = address else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a unix socket path is needed here",
        ));
    };
    prepare_socket_dir(path)?;
    // A socket file left over from a crash blocks binding; it goes only if nobody answers on it.
    if path.exists() {
        let name = address.name()?;
        if Stream::connect(name).is_ok() {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let _ = std::fs::remove_file(path);
    }
    // The file is removed by `SshServer::shut_down` once the listener is gone, never by the
    // listener's drop, which could remove a newer listener's file.
    let listener = ListenerOptions::new()
        .name(address.name()?)
        .reclaim_name(false)
        .create_sync()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(not(any(windows, unix)))]
fn create(_address: &SshAddress) -> io::Result<interprocess::local_socket::Listener> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Makes the socket's folder (0700, owned by this user) if needed, and refuses one that other
/// users could write to or that belongs to someone else.
#[cfg(unix)]
pub fn prepare_socket_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let Some(dir) = path.parent() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let meta = std::fs::symlink_metadata(dir)?;
    // SAFETY: plain system call without arguments.
    let uid = unsafe { libc::getuid() };
    if !meta.is_dir() || meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the SSH agent's socket folder belongs to someone else",
        ));
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub fn prepare_socket_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// The program at the other end of `conn`.
fn peer(conn: &Stream) -> SshClient {
    #[cfg(windows)]
    let pid = crate::ipc::win::pipe_process_id(conn, crate::ipc::win::PipeEnd::Client);
    #[cfg(windows)]
    let program = pid.and_then(crate::ipc::win::process_image);
    #[cfg(target_os = "macos")]
    let pid = crate::ipc::mac::peer_pid(conn);
    #[cfg(target_os = "macos")]
    let program = pid.and_then(crate::ipc::mac::process_path);
    #[cfg(target_os = "linux")]
    let pid = crate::ipc::linux::peer_pid(conn);
    #[cfg(target_os = "linux")]
    let program = pid.and_then(crate::ipc::linux::process_path);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    let (pid, program): (Option<u32>, Option<PathBuf>) = {
        let _ = conn;
        (None, None)
    };
    SshClient {
        pid,
        program: program
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    }
}

#[cfg(windows)]
mod win {
    use std::io;

    use interprocess::os::windows::security_descriptor::{
        AsSecurityDescriptorExt as _, BorrowedSecurityDescriptor, SecurityDescriptor,
    };
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

    /// The pipe's DACL: full access for this user and SYSTEM, nobody else (no `Everyone` read
    /// access, which a default pipe DACL grants).
    pub fn sddl(user_sid: &str) -> String {
        format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)")
    }

    pub fn user_only() -> io::Result<SecurityDescriptor> {
        let sid = crate::harden::current_user_sid()
            .ok_or_else(|| io::Error::other("the current user's SID could not be read"))?;
        let text: Vec<u16> = sddl(&sid).encode_utf16().chain(Some(0)).collect();
        let mut raw: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: NUL-terminated SDDL; the returned self-relative descriptor is copied into an
        // owned one and then freed with LocalFree.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let owned = BorrowedSecurityDescriptor::from_ptr(raw.cast_const()).to_owned_sd();
            LocalFree(raw);
            owned
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn the_pipe_is_for_this_user_only() {
            assert_eq!(
                super::sddl("S-1-5-21-1-2-3-1001"),
                "D:P(A;;GA;;;S-1-5-21-1-2-3-1001)(A;;GA;;;SY)"
            );
            assert!(super::user_only().is_ok());
        }
    }
}
