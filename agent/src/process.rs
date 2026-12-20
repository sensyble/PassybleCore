//! Processes, read from the OS by their id: a process's parent, its program's name and when it
//! started. The `passyble` command-line tool's approvals are bound to the terminal session it runs
//! in ([`terminal_session`]: the shell that started it, by process id and start time, so a reused
//! id is another session), and the connector for AI tools names the program that started it
//! ([`client_program`]).
//!
//! Nothing here is a security boundary against programs of the same user: such a program can start
//! the tool under any shell of its own choosing. It keeps an approval from outliving its terminal.

/// Shells and launchers between a program and what the user sees, skipped when naming the program
/// that started a tool (`cmd /c passyble-mcp.exe` still names Claude Code's `claude.exe`) or the
/// terminal a shell runs in.
pub const WRAPPERS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "openconsole.exe",
    "bash.exe",
    "sh.exe",
    "zsh.exe",
    "fish.exe",
    "nu.exe",
    "wsl.exe",
    "wslhost.exe",
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "nu",
    "pwsh",
    "env",
    "sudo",
    "login",
    "tmux",
    "screen",
];

/// Whether the program `name` is one of [`WRAPPERS`] (case ignored).
pub fn is_wrapper(name: &str) -> bool {
    WRAPPERS.iter().any(|w| w.eq_ignore_ascii_case(name))
}

/// The file name of the first program up the parent chain of this process that isn't a shell
/// ([`WRAPPERS`]), at most four levels up; `""` if unknown.
pub fn client_program() -> String {
    client_program_of(std::process::id())
}

/// [`client_program`] for process `pid`.
pub fn client_program_of(pid: u32) -> String {
    let mut pid = pid;
    for _ in 0..4 {
        let Some((parent, name)) = parent_of(pid) else {
            return String::new();
        };
        if !is_wrapper(&name) {
            return name;
        }
        pid = parent;
    }
    String::new()
}

/// The terminal session a process runs in, as the command-line tool's approvals see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerminalSession {
    /// `<shell pid>:<shell start time>`: what a grant is bound to. `""` when the shell or its
    /// start time is unknown; nothing is remembered for such a session.
    pub key: String,
    /// The shell's id, when known.
    pub shell_pid: Option<u32>,
    /// The program that started the process (`pwsh.exe`, `zsh`); `""` if unknown.
    pub program: String,
    /// The first program above that shell that isn't a shell or launcher (`WindowsTerminal.exe`,
    /// `Code.exe`, `iTerm2`); `""` if none was found.
    pub terminal: String,
}

/// The session of process `pid` (the command-line tool at the other end of the agent's pipe): its
/// parent, that parent's start time, and the terminal program above it.
pub fn terminal_session(pid: u32) -> TerminalSession {
    let Some((shell, program)) = parent_of(pid) else {
        return TerminalSession::default();
    };
    let key = start_time(shell)
        .map(|start| format!("{shell}:{start}"))
        .unwrap_or_default();
    let mut terminal = String::new();
    let mut at = shell;
    for _ in 0..6 {
        let Some((parent, name)) = parent_of(at) else {
            break;
        };
        if !is_wrapper(&name) {
            terminal = name;
            break;
        }
        at = parent;
    }
    TerminalSession {
        key,
        shell_pid: Some(shell),
        program,
        terminal,
    }
}

/// The parent of process `pid`: its id and executable file name. `None` for a process without a
/// parent that still runs.
#[cfg(windows)]
pub fn parent_of(pid: u32) -> Option<(u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: plain Win32 calls on a snapshot handle that is closed before returning; `entry`
    // has its size set as the API requires.
    let entries = unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entries: Vec<(u32, u32, String)> = Vec::new();
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            entries.push((
                entry.th32ProcessID,
                entry.th32ParentProcessID,
                String::from_utf16_lossy(&entry.szExeFile[..len]),
            ));
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
        entries
    };
    let parent = entries.iter().find(|e| e.0 == pid)?.1;
    if parent == 0 || parent == pid {
        return None;
    }
    // A parent id reused by a process started later is not the parent.
    if let (Some(child), Some(older)) = (start_time(pid), start_time(parent)) {
        if older > child {
            return None;
        }
    }
    let name = entries.iter().find(|e| e.0 == parent)?.2.clone();
    Some((parent, name))
}

/// Linux: `/proc/<pid>/stat` names the parent, `/proc/<parent>/exe` (or `comm`) its program.
#[cfg(target_os = "linux")]
pub fn parent_of(pid: u32) -> Option<(u32, String)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parent: u32 = stat_fields(&stat)?.get(1)?.parse().ok()?;
    if parent == 0 || parent == pid {
        return None;
    }
    let name = std::fs::read_link(format!("/proc/{parent}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            std::fs::read_to_string(format!("/proc/{parent}/comm"))
                .ok()
                .map(|c| c.trim().to_string())
        })?;
    Some((parent, name))
}

/// macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` names the parent, `proc_pidpath` its program.
#[cfg(target_os = "macos")]
pub fn parent_of(pid: u32) -> Option<(u32, String)> {
    let parent = mac::bsd_info(pid)?.pbi_ppid;
    if parent == 0 || parent == pid {
        return None;
    }
    let name = crate::ipc::mac::process_path(parent)?
        .file_name()?
        .to_string_lossy()
        .into_owned();
    Some((parent, name))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn parent_of(_pid: u32) -> Option<(u32, String)> {
    None
}

/// When process `pid` started, in a unit of the OS's own (Windows: FILETIME, Linux: clock ticks
/// since boot, macOS: microseconds since 1970). Only compared with itself.
#[cfg(windows)]
pub fn start_time(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: plain Win32 calls; the handle is closed before returning and the times are written
    // into locals of the right type.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        let ok = GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user);
        CloseHandle(process);
        if ok == 0 {
            return None;
        }
        let time = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (time != 0).then_some(time)
    }
}

#[cfg(target_os = "linux")]
pub fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 22 of proc(5), the 20th after `pid (comm)`.
    stat_fields(&stat)?.get(19)?.parse().ok()
}

#[cfg(target_os = "macos")]
pub fn start_time(pid: u32) -> Option<u64> {
    let info = mac::bsd_info(pid)?;
    Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn start_time(_pid: u32) -> Option<u64> {
    None
}

/// The fields of `/proc/<pid>/stat` after `pid (comm)` (state, ppid, ...); `comm` may hold spaces
/// and parentheses, so they start after the last `)`.
#[cfg(any(target_os = "linux", test))]
fn stat_fields(stat: &str) -> Option<Vec<&str>> {
    Some(stat[stat.rfind(')')? + 1..].split_whitespace().collect())
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{c_int, c_void};

    pub fn bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let pid = i32::try_from(pid).ok()?;
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
        // SAFETY: `info` has room for one proc_bsdinfo, which is what PROC_PIDTBSDINFO writes.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast::<c_void>(),
                size,
            )
        };
        if got != size {
            return None;
        }
        // SAFETY: proc_pidinfo filled the whole struct.
        Some(unsafe { info.assume_init() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_parent() {
        // The test runner has a parent; whatever it is, it has a name or the lookup says "".
        let _ = client_program();
        #[cfg(any(windows, target_os = "linux"))]
        assert!(parent_of(std::process::id()).is_some());
    }

    #[test]
    fn wrappers_ignore_case() {
        assert!(is_wrapper("PWSH.EXE"));
        assert!(is_wrapper("zsh"));
        assert!(!is_wrapper("WindowsTerminal.exe"));
        assert!(!is_wrapper("claude.exe"));
    }

    #[test]
    fn stat_fields_skip_a_name_with_parentheses() {
        let stat =
            "4242 (my (odd) name) S 17 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 987654 0";
        let fields = stat_fields(stat).unwrap();
        assert_eq!(fields[0], "S");
        assert_eq!(fields[1], "17");
        assert_eq!(fields[19], "987654");
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_session_is_the_parent_with_its_start_time() {
        let me = std::process::id();
        let session = terminal_session(me);
        let (parent, name) = parent_of(me).unwrap();
        assert_eq!(session.shell_pid, Some(parent));
        assert_eq!(session.program, name);
        let start = start_time(parent).unwrap();
        assert_eq!(session.key, format!("{parent}:{start}"));
        // Stable while the parent runs.
        assert_eq!(terminal_session(me), session);
        // This process started after its parent.
        assert!(start_time(me).unwrap() >= start);
        assert_eq!(terminal_session(0).key, "");
    }
}
