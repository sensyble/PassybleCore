//! What a start of Passyble says when it can't go on and has no window to say it in: a plain system message, in the
//! language of the system (settings.json, with the chosen language, may be the very thing that can't be read).

#[cfg(windows)]
use std::time::Duration;

use crate::i18n::{self, tr};
use crate::platform;
use crate::settings::{settings_path, Settings};

/// How long a second start waits for the Passyble that is already open. One that is still starting on a slow PC answers
/// late; one whose window thread hangs never does.
#[cfg(windows)]
const FIRST_COPY_ANSWERS: Duration = Duration::from_secs(10);
/// How long the end of a Passyble that hangs may take.
#[cfg(windows)]
const FIRST_COPY_ENDS: Duration = Duration::from_secs(10);

/// The settings. When settings.json is there but can't be read (another program holds it, access denied), after the
/// tries of [`Settings::load`]: says so and tries again as often as the person wants, else quits. The file is never
/// replaced by defaults.
pub fn settings_or_quit() -> Settings {
    load_until(Settings::load, |e| {
        crate::applog::plog!("start: settings could not be read, nothing was changed: {e}");
        i18n::apply_preference(None);
        platform::system_retry(
            &tr!("startup.settings_title"),
            &tr!(
                "startup.settings_text",
                path = settings_path().display()
            ),
        )
    })
    .unwrap_or_else(|| {
        crate::applog::plog!("start: quitting, the settings could not be read");
        std::process::exit(1)
    })
}

fn load_until(
    load: impl Fn() -> Result<(Settings, bool), String>,
    ask: impl Fn(&str) -> bool,
) -> Option<Settings> {
    loop {
        match load() {
            Ok((settings, _existed)) => return Some(settings),
            Err(e) if ask(&e) => {}
            Err(_) => return None,
        }
    }
}

/// Started while another Passyble is open: the single-instance plugin hands this start over to it, and quits without a
/// word when that one no longer answers. Then this offers to restart Passyble: it ends the one that hangs, and this start
/// goes on as the only one. `identifier` is the app's (the plugin names its window after it).
#[cfg(windows)]
pub fn warn_if_first_copy_hangs(identifier: &str) {
    let (class, title) = (format!("{identifier}-sic"), format!("{identifier}-siw"));
    if pass_windows::window::answers(&class, &title, FIRST_COPY_ANSWERS) == Some(false) {
        i18n::apply_preference(None);
        if !platform::system_ask(&tr!("startup.hangs_title"), &tr!("startup.hangs_restart")) {
            return;
        }
        // It may have come back while the question was open: then it only gets this start handed over.
        if pass_windows::window::answers(&class, &title, Duration::from_secs(1)) != Some(false) {
            return;
        }
        if !pass_windows::window::end_owner(&class, &title, FIRST_COPY_ENDS) {
            platform::system_message(&tr!("startup.hangs_title"), &tr!("startup.hangs_text"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn unreadable_settings_are_asked_about_until_they_load_or_the_person_quits() {
        let tries = Cell::new(0);
        let load = || {
            tries.set(tries.get() + 1);
            if tries.get() < 3 {
                return Err("held".to_string());
            }
            Ok((Settings::default(), true))
        };
        let asked = Cell::new(0);
        let again = |e: &str| {
            assert_eq!(e, "held");
            asked.set(asked.get() + 1);
            true
        };
        assert!(load_until(load, again).is_some());
        assert_eq!((tries.get(), asked.get()), (3, 2));

        tries.set(0);
        assert!(load_until(load, |_| false).is_none());
        assert_eq!(tries.get(), 1, "a quit doesn't try again");
    }

    /// The names the plugin gives its window: with others, [`warn_if_first_copy_hangs`] would never find it.
    #[cfg(windows)]
    #[test]
    fn the_single_instance_plugin_is_the_version_checked() {
        let lock = include_str!("../Cargo.lock").replace("\r\n", "\n");
        assert!(
            lock.contains("name = \"tauri-plugin-single-instance\"\nversion = \"2.5.5\""),
            "another version: check that its window is still <identifier>-sic / <identifier>-siw"
        );
    }
}
