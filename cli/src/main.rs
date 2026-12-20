//! `passyble`: the Passyble command-line tool (docs/CLI.md). It asks the running Passyble app for
//! items, 2FA codes and generated passwords; the app asks the user before anything leaves the
//! vault. It never reads a vault file.

use std::io::IsTerminal as _;
use std::process::ExitCode;

use passyble_cli::{run, PipeLink};

fn main() -> ExitCode {
    // Values pass through its memory: no crash dumps, and (Windows, macOS) no other process of
    // the user reading it (pass_agent::harden; release builds).
    pass_agent::harden::harden_process();
    let link = match std::env::current_exe() {
        Ok(exe) => PipeLink::for_exe(&exe),
        Err(_) => {
            eprintln!("passyble: can't find its own location");
            return ExitCode::FAILURE;
        }
    };
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    let code = run(
        std::env::args_os().collect(),
        &link,
        &mut stdin.lock(),
        interactive,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    ExitCode::from(code)
}
