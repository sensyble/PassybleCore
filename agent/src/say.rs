//! Lines on stderr that can never end the program.

/// `eprintln!` for a program that keeps running. `eprintln!` panics when stderr can't be written, and the program that
/// started Passyble (a terminal, an installer) may have closed its end long ago: in the app, whose panic hook logs as
/// well, that second panic ended the process at once and without a trace.
#[macro_export]
macro_rules! say {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
    }};
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const CHILD: &str = "PASSYBLE_TEST_SAY_CHILD";

    /// The other half of the next test: speaks once its stderr is closed, only when that test starts it.
    #[test]
    fn say_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let mut go = String::new();
        std::io::stdin().read_line(&mut go).unwrap();
        for _ in 0..3 {
            crate::say!("nobody reads {}", "this");
        }
    }

    #[test]
    fn a_closed_stderr_ends_nothing() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "say::tests::say_child", "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stderr.take());
        std::thread::sleep(Duration::from_millis(50));
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
}
