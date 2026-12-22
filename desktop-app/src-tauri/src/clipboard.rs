//! Copying secrets: cleared after 45 s (only if the clipboard still holds our value), and on
//! Windows flagged so clipboard history, cloud clipboard and clipboard managers skip them
//! (`pass_windows::clipboard`). On macOS a copy stays on this Mac (no Universal Clipboard) and
//! is marked concealed (`pass_macos::clipboard`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

pub const CLEAR_AFTER: Duration = Duration::from_secs(45);
const CLEAR_RETRY: Duration = Duration::from_millis(500);
const CLEAR_TRIES: u32 = 120;

static GENERATION: AtomicU64 = AtomicU64::new(0);
static LAST: Mutex<Option<(u64, Zeroizing<String>)>> = Mutex::new(None);

fn last() -> std::sync::MutexGuard<'static, Option<(u64, Zeroizing<String>)>> {
    LAST.lock().unwrap_or_else(|p| p.into_inner())
}

/// Clears the clipboard now if it still holds the secret Pass copied last (Pass is quitting, so
/// the timer won't run).
pub fn clear_now() {
    let Some((_, copied)) = last().take() else {
        return;
    };
    for _ in 0..5 {
        if cleared(&copied) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Clears the clipboard if it still holds `copied`. `false`: another program has it open, so nothing is known yet.
fn cleared(copied: &str) -> bool {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return false;
    };
    match clipboard.get_text() {
        Ok(text) => text != copied || clipboard.clear().is_ok(),
        Err(e) => holds_no_text(&e),
    }
}

/// An error that means the copy is gone (an image, a file, nothing), not that the clipboard can't be read now.
fn holds_no_text(e: &arboard::Error) -> bool {
    matches!(e, arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure)
}

pub fn copy_secret(text: &str) -> Result<(), String> {
    fn failed(e: impl std::fmt::Display) -> String {
        crate::errors::logged(crate::i18n::tr!("errors.copy_failed"), "clipboard", e)
    }
    #[cfg(windows)]
    {
        let mut clipboard = arboard::Clipboard::new().map_err(failed)?;
        pass_windows::clipboard::set_secret_text(&mut clipboard, text.to_string())
            .map_err(failed)?;
    }
    // This Mac only (no Universal Clipboard), concealed and transient (pass_macos::clipboard).
    #[cfg(target_os = "macos")]
    pass_macos::clipboard::set_secret(text).map_err(failed)?;
    // Linux: marked secret for clipboard managers (`x-kde-passwordManagerHint`), on X11 and on
    // Wayland (pass_linux::clipboard).
    #[cfg(target_os = "linux")]
    pass_linux::clipboard::set_secret(text).map_err(failed)?;
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.set_text(text.to_string()))
        .map_err(failed)?;

    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    *last() = Some((generation, Zeroizing::new(text.to_string())));
    let copied = Zeroizing::new(text.to_string());
    let _ = thread::Builder::new()
        .name("pass-clipboard-clear".into())
        .spawn(move || {
            thread::sleep(CLEAR_AFTER);
            // A newer copy has its own timer.
            if GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            // Another program can have the clipboard open just now (a clipboard manager, a remote desktop): the
            // secret would stay there for good, so it is tried again, for up to a minute.
            for _ in 0..CLEAR_TRIES {
                if cleared(&copied) || GENERATION.load(Ordering::SeqCst) != generation {
                    break;
                }
                thread::sleep(CLEAR_RETRY);
            }
            // Only now: quitting meanwhile still clears it ([`clear_now`]).
            let mut last = last();
            if last.as_ref().is_some_and(|(g, _)| *g == generation) {
                *last = None;
            }
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_clipboard_is_tried_again_and_one_without_text_is_not() {
        assert!(!holds_no_text(&arboard::Error::ClipboardOccupied));
        assert!(holds_no_text(&arboard::Error::ContentNotAvailable));
        assert_eq!(CLEAR_RETRY * CLEAR_TRIES, Duration::from_secs(60));
    }
}
