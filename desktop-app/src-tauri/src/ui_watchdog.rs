//! Notes in the app log when the UI thread stops answering, and what it was doing then, so a frozen
//! Passyble can be traced afterwards (its memory is closed to debuggers, `pass_agent::harden`).
//!
//! A helper thread asks the UI thread for a beat every [`EVERY`]. Missed beats are counted in checks,
//! not wall time, so a computer that slept between two checks never counts as frozen.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use tauri::AppHandle;

const EVERY: Duration = Duration::from_secs(2);
/// Missed checks before the UI thread counts as stuck (about 12 s).
const STUCK_AFTER: u32 = 6;
/// A window's command (a save, a lock) that runs longer than this is named in the log.
const COMMAND_STUCK: Duration = Duration::from_secs(20);

static WAITING: AtomicBool = AtomicBool::new(false);
static STUCK: AtomicBool = AtomicBool::new(false);
static STEP: Mutex<&'static str> = Mutex::new("");

/// Names what the UI thread is doing until the returned guard drops; the log shows it if the thread
/// freezes there.
#[must_use]
pub fn step(name: &'static str) -> Step {
    let before = std::mem::replace(&mut *STEP.lock().unwrap_or_else(|p| p.into_inner()), name);
    Step(before)
}

pub struct Step(&'static str);

impl Drop for Step {
    fn drop(&mut self) {
        *STEP.lock().unwrap_or_else(|p| p.into_inner()) = self.0;
    }
}

/// Names a part of the start-up, which runs on the UI thread before it answers anything; `""` at its end.
pub fn stage(name: &'static str) {
    *STEP.lock().unwrap_or_else(|p| p.into_inner()) = name;
}

fn last_step() -> &'static str {
    *STEP.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether the UI thread has not answered for about 12 s: no window can open or change until it does.
/// Windows Hello over another program's window, the vault and the browser's requests still work.
pub fn stuck() -> bool {
    STUCK.load(Ordering::Relaxed)
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Stuck,
    Answered { missed: u32 },
}

#[derive(Debug, Default)]
struct Beats {
    missed: u32,
}

impl Beats {
    /// One check: `answered` is whether the last beat came back. `Some` when the log should say something.
    fn check(&mut self, answered: bool) -> Option<Event> {
        if answered {
            let missed = std::mem::take(&mut self.missed);
            return (missed >= STUCK_AFTER).then_some(Event::Answered { missed });
        }
        self.missed = self.missed.saturating_add(1);
        (self.missed == STUCK_AFTER).then_some(Event::Stuck)
    }

    fn stuck(&self) -> bool {
        self.missed >= STUCK_AFTER
    }
}

pub fn start(app: &AppHandle) {
    let app = app.clone();
    let spawned = thread::Builder::new()
        .name("pass-ui-watchdog".into())
        .spawn(move || {
            let mut beats = Beats::default();
            loop {
                let answered = !WAITING.load(Ordering::Relaxed);
                let event = beats.check(answered);
                STUCK.store(beats.stuck(), Ordering::Relaxed);
                match event {
                    Some(Event::Stuck) => crate::applog::plog!(
                        "window thread: no answer for {} s (last step: {})",
                        STUCK_AFTER * EVERY.as_secs() as u32,
                        match last_step() {
                            "" => "none noted",
                            s => s,
                        }
                    ),
                    Some(Event::Answered { missed }) => crate::applog::plog!(
                        "window thread: answers again after about {} s",
                        missed * EVERY.as_secs() as u32
                    ),
                    None => {}
                }
                if let Some(command) = crate::command_threads::stuck(COMMAND_STUCK) {
                    crate::applog::plog!(
                        "commands: {command} has not ended for {} s",
                        COMMAND_STUCK.as_secs()
                    );
                }
                if answered {
                    WAITING.store(true, Ordering::Relaxed);
                    if app
                        .run_on_main_thread(|| WAITING.store(false, Ordering::Relaxed))
                        .is_err()
                    {
                        return;
                    }
                }
                thread::sleep(EVERY);
            }
        });
    if spawned.is_err() {
        crate::applog::plog!("window thread: no watchdog thread");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_once_when_stuck_and_once_when_back() {
        let mut beats = Beats::default();
        assert_eq!(beats.check(true), None);
        for _ in 1..STUCK_AFTER {
            assert_eq!(beats.check(false), None);
        }
        assert!(!beats.stuck());
        assert_eq!(beats.check(false), Some(Event::Stuck));
        assert_eq!(beats.check(false), None, "said once");
        assert!(beats.stuck());
        assert_eq!(
            beats.check(true),
            Some(Event::Answered {
                missed: STUCK_AFTER + 1
            })
        );
        assert!(!beats.stuck());
        assert_eq!(beats.check(true), None);
    }

    #[test]
    fn a_short_pause_like_sleep_is_not_reported() {
        let mut beats = Beats::default();
        for _ in 1..STUCK_AFTER {
            assert_eq!(beats.check(false), None);
        }
        assert_eq!(beats.check(true), None);
        assert_eq!(beats.check(false), None);
    }

    #[test]
    fn steps_are_kept() {
        {
            let _outer = step("show main window");
            {
                let _inner = step("bring to front");
                assert_eq!(last_step(), "bring to front");
            }
            assert_eq!(last_step(), "show main window");
        }
        assert_eq!(last_step(), "");
    }
}
