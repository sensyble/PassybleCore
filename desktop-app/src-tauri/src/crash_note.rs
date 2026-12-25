//! A crash leaves one line in pass.log: the exception code, and the module and offset it happened in.
//!
//! Windows Error Reporting is off for this process (`pass_agent::harden`: a dump would hold the vault's keys), so
//! without this a crash leaves no trace at all. The line holds no memory contents, no registers and no paths, only
//! numbers and the file name of a DLL or of Pass.exe. A fail-fast (`__fastfail`, `abort`) can't be seen from inside
//! the process: for those the log's last step line has to do.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    flags: u32,
    next: *const ExceptionRecord,
    address: *const c_void,
}

#[repr(C)]
struct ExceptionPointers {
    record: *const ExceptionRecord,
    context: *const c_void,
}

type Filter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;

const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const FILE_APPEND_DATA: u32 = 4;
const SHARE_ALL: u32 = 7;
const OPEN_ALWAYS: u32 = 4;
/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`
const MODULE_OF_ADDRESS: u32 = 4 | 2;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetUnhandledExceptionFilter(filter: Option<Filter>) -> *const c_void;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        creation: u32,
        flags: u32,
        template: *const c_void,
    ) -> isize;
    fn WriteFile(
        file: isize,
        data: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *const c_void,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetModuleHandleExW(flags: u32, address: *const c_void, module: *mut *const c_void) -> i32;
    fn GetModuleFileNameW(module: *const c_void, name: *mut u16, len: u32) -> u32;
    fn GetCurrentThreadId() -> u32;
}

/// The log file's path, NUL-terminated, made before anything goes wrong.
static FILE: OnceLock<Vec<u16>> = OnceLock::new();

/// From now on a crash appends its line to `file`.
pub fn install(file: &Path) {
    let path = file.as_os_str().encode_wide().chain([0]).collect();
    if FILE.set(path).is_ok() {
        // SAFETY: `note` has the signature Windows calls and stays loaded as long as the process.
        unsafe { SetUnhandledExceptionFilter(Some(note)) };
    }
}

/// A line on the stack: the heap may be what broke, so nothing here allocates or takes a lock.
struct Line {
    text: [u8; 256],
    len: usize,
}

impl Line {
    fn push(&mut self, bytes: &[u8]) {
        for b in bytes {
            if self.len < self.text.len() {
                self.text[self.len] = *b;
                self.len += 1;
            }
        }
    }

    fn hex(&mut self, value: u64, digits: u32) {
        self.push(b"0x");
        for i in (0..digits).rev() {
            let digit = (value >> (i * 4)) as usize & 0xF;
            self.push(&b"0123456789ABCDEF"[digit..=digit]);
        }
    }
}

fn line(code: u32, module: &[u16], offset: u64, thread: u32) -> Line {
    let mut line = Line {
        text: [0; 256],
        len: 0,
    };
    line.push(b"crash: exception ");
    line.hex(code.into(), 8);
    line.push(b" in ");
    // The file name only: the folder can hold the user's name.
    let start = module
        .iter()
        .rposition(|c| *c == u16::from(b'\\'))
        .map_or(0, |i| i + 1);
    let name = &module[start..];
    if name.is_empty() {
        line.push(b"unknown code");
    }
    for c in name.iter().take(64) {
        let printable = u8::try_from(*c).ok().filter(|b| b.is_ascii_graphic());
        line.push(&[printable.unwrap_or(b'?')]);
    }
    line.push(b"+");
    line.hex(offset, 8);
    line.push(b", thread ");
    line.hex(thread.into(), 8);
    line.push(b"\n");
    line
}

unsafe extern "system" fn note(info: *const ExceptionPointers) -> i32 {
    unsafe {
        let (Some(file), false) = (FILE.get(), info.is_null() || (*info).record.is_null()) else {
            return EXCEPTION_CONTINUE_SEARCH;
        };
        let record = &*(*info).record;
        let mut module = std::ptr::null();
        let mut name = [0u16; 260];
        let mut len = 0;
        if GetModuleHandleExW(MODULE_OF_ADDRESS, record.address, &mut module) != 0 {
            len = GetModuleFileNameW(module, name.as_mut_ptr(), name.len() as u32) as usize;
        }
        let offset = (record.address as u64).wrapping_sub(module as u64);
        let line = line(
            record.code,
            &name[..len.min(name.len())],
            offset,
            GetCurrentThreadId(),
        );
        let handle = CreateFileW(
            file.as_ptr(),
            FILE_APPEND_DATA,
            SHARE_ALL,
            std::ptr::null(),
            OPEN_ALWAYS,
            0,
            std::ptr::null(),
        );
        if handle != -1 {
            let mut written = 0;
            WriteFile(
                handle,
                line.text.as_ptr(),
                line.len as u32,
                &mut written,
                std::ptr::null(),
            );
            CloseHandle(handle);
        }
    }
    EXCEPTION_CONTINUE_SEARCH
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHILD: &str = "PASSYBLE_TEST_CRASH_FILE";

    #[test]
    fn the_line_names_the_code_and_the_file_but_no_folder() {
        let module: Vec<u16> = r"C:\Users\someone\Programs\Pass.exe"
            .encode_utf16()
            .collect();
        let l = line(0xC000_0005, &module, 0x1A2B, 7);
        assert_eq!(
            std::str::from_utf8(&l.text[..l.len]).unwrap(),
            "crash: exception 0xC0000005 in Pass.exe+0x00001A2B, thread 0x00000007\n"
        );
        let l = line(1, &[], 0, 7);
        assert!(l
            .text
            .starts_with(b"crash: exception 0x00000001 in unknown code+"));
        let long = vec![u16::from(b'a'); 400];
        assert!(line(1, &long, 0, 7).len < 256);
    }

    /// The other half of the next test: crashes on purpose, only when that test starts it.
    #[test]
    fn crash_child() {
        let Some(file) = std::env::var_os(CHILD) else {
            return;
        };
        pass_agent::harden::harden_process();
        install(Path::new(&file));
        // SAFETY: none, that is the point: an access violation in a process made for it.
        unsafe {
            std::ptr::null_mut::<u8>()
                .wrapping_add(16)
                .write_volatile(1)
        };
    }

    #[test]
    fn a_crash_of_the_hardened_process_leaves_its_line() {
        let dir = std::env::temp_dir().join(format!("pass-crash-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pass.log");
        std::fs::write(&file, "before\n").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_note::tests::crash_child", "--nocapture"])
            .env(CHILD, &file)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let log = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            log.starts_with("before\ncrash: exception 0xC0000005 in "),
            "{log}"
        );
        assert_eq!(log.lines().count(), 2, "{log}");
    }
}
