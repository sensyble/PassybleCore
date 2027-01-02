//! Plain-language error messages with a next action, for every error that reaches the window.
//! Core errors carry technical detail (`network error: sign in: Connection Failed: …`); the user
//! should read what happened, whose side it is on and what to do. The side comes from what the code knows:
//! a fault of the account service, Passyble Cloud or the update server is ours, the same fault of another server
//! is its own and names it ([`Asked`]). The UI's `friendlyError` (ui/errors.js) applies the same rules to the few
//! texts that don't come through here, and ui/error-sides.js says how each side looks.

use std::cell::RefCell;

use pass_core::PassError;

use crate::i18n::{tr, trn};

fn capitalize(s: &str) -> String {
    let mut chars = s.trim().chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `message` for the user, with the technical `detail` (an OS, library or service error) written to
/// the log only: what the user reads says what happened and what to do, never the raw text.
pub(crate) fn logged(message: String, context: &str, detail: impl std::fmt::Display) -> String {
    crate::applog::plog!("{context}: {detail}");
    message
}

pub(crate) fn file_not_read(detail: impl std::fmt::Display) -> String {
    logged(tr!("errors.file_not_read"), "read file", detail)
}

pub(crate) fn file_not_saved(detail: impl std::fmt::Display) -> String {
    logged(tr!("errors.file_not_saved"), "save file", detail)
}

/// Something that shouldn't fail did: the user reads that it is a problem in Passyble, the detail goes to the log and
/// `context` (this app's own words, never data) to the recent error codes of a problem report.
pub(crate) fn internal(context: &str, detail: impl std::fmt::Display) -> String {
    crate::support::note_error(&format!("internal.{}", context.to_ascii_lowercase().replace(' ', "_")));
    logged(tr!("errors.generic"), context, detail)
}

/// Who runs the server a request went to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// The account service, Passyble Cloud or the update server.
    Ours,
    /// A service people know by its name.
    Named(&'static str),
    /// Somebody's own server, by its host: a Passyble Server, or (`webdav`) another WebDAV server.
    Server { host: String, webdav: bool },
}

/// Hosts of a Sensyble service: `passyble.com` and everything under it.
fn is_ours(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "passyble.com" || host.ends_with(".passyble.com")
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|rest| rest.ends_with('.'))
}

impl Asked {
    /// By a URL or a `host[:port]`. `None`: no host in it.
    pub(crate) fn of(url: &str) -> Option<Asked> {
        let host = crate::settings::WebDavSettings { url: url.trim().to_string(), ..Default::default() }
            .host()
            .to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        Some(if is_ours(&host) {
            Asked::Ours
        } else if under(&host, "googleapis.com") || under(&host, "google.com") {
            Asked::Named("Google")
        } else if under(&host, "pwnedpasswords.com") {
            Asked::Named("Have I Been Pwned")
        } else {
            Asked::Server { host, webdav: false }
        })
    }

    pub(crate) fn problem(&self) -> String {
        match self {
            Asked::Ours => tr!("errors.our_service_problem"),
            Asked::Named(name) => tr!("errors.name_problem", name = name),
            Asked::Server { host, .. } => tr!("errors.server_problem_host", host = host),
        }
    }

    pub(crate) fn unreadable(&self) -> String {
        match self {
            Asked::Ours => tr!("errors.teams_unexpected_answer"),
            Asked::Named(name) => tr!("errors.name_problem", name = name),
            Asked::Server { host, .. } => tr!("errors.server_answer_host", host = host),
        }
    }

    pub(crate) fn refused(&self) -> String {
        match self {
            Asked::Ours => tr!("errors.our_service_refused"),
            Asked::Named(name) => tr!("errors.name_problem", name = name),
            Asked::Server { host, .. } => tr!("errors.server_refused_host", host = host),
        }
    }

    pub(crate) fn busy(&self) -> String {
        match self {
            Asked::Ours => tr!("errors.our_service_busy"),
            Asked::Named(name) => tr!("errors.name_busy", name = name),
            Asked::Server { host, .. } => tr!("errors.server_busy_host", host = host),
        }
    }

    /// `shown`: the host as the error has it, with its port.
    fn unreachable(&self, shown: Option<&str>) -> String {
        match self {
            Asked::Ours => tr!("errors.cant_reach_ours"),
            Asked::Named(name) => tr!("errors.cant_reach_name", name = name),
            Asked::Server { host, .. } => tr!("errors.cant_reach_host", host = shown.unwrap_or(host)),
        }
    }
}

thread_local! {
    static ASKED: RefCell<Option<Asked>> = const { RefCell::new(None) };
}

/// While it lives, the errors this thread words are about that server (the core's texts don't name it).
#[must_use]
pub(crate) struct Asking(Option<Asked>);

impl Drop for Asking {
    fn drop(&mut self) {
        let before = self.0.take();
        ASKED.with(|a| *a.borrow_mut() = before);
    }
}

fn asking_for(asked: Option<Asked>) -> Asking {
    Asking(ASKED.with(|a| std::mem::replace(&mut *a.borrow_mut(), asked)))
}

/// Requests of this thread go to the server at `url` from here on, until the guard is dropped.
pub(crate) fn asking(url: &str) -> Asking {
    asking_for(Asked::of(url))
}

/// [`asking`] for a vault's sync settings: a plain WebDAV server is told apart from a Passyble Server.
pub(crate) fn asking_vault(vault: &crate::settings::WebDavSettings) -> Asking {
    asking_for(match Asked::of(&vault.url) {
        Some(Asked::Server { host, .. }) => Some(Asked::Server { host, webdav: !vault.is_pass_server() }),
        other => other,
    })
}

fn asked() -> Option<Asked> {
    ASKED.with(|a| a.borrow().clone())
}

/// The prefix the desktop agent gives its vault file read and write errors (`pass-agent`
/// `io_err`): the file is missing, locked by another program or on a drive that is gone.
const AGENT_FILE_ERROR: &str = "vault file: ";

pub(crate) fn sentence(s: &str) -> String {
    let s = capitalize(s);
    // Core texts come in the app's language: Chinese, Japanese and Hindi end sentences differently.
    if s.ends_with(['.', '!', '?', '。', '！', '？', '।']) {
        s
    } else {
        format!("{s}.")
    }
}

/// `s` without its final full stop, for a message that puts it in brackets or goes on after it.
pub(crate) fn inline(s: impl AsRef<str>) -> String {
    let s = s.as_ref().trim();
    s.strip_suffix(['.', '。', '।']).unwrap_or(s).to_string()
}

/// The host in a network error text (`https://h:8443/…`), for "Can't reach h:8443".
fn host_in(message: &str) -> Option<String> {
    let start = message.find("://")? + 3;
    let rest = &message[start..];
    let host: String = rest
        .chars()
        .take_while(|c| !matches!(c, '/' | ' ' | '\'' | '"' | ')' | ','))
        .collect();
    (!host.is_empty()).then_some(host)
}

/// Whether `message` is pass-core's text `key`, in whatever language the core wrote it: core messages are
/// translated (`pass_core::set_language`), so their English words can't be matched. A key ending in `*` stands for
/// every key it starts.
pub(crate) fn core_says(message: &str, key: &str) -> bool {
    pass_core::core_message_is(message.to_string(), key.to_string())
}

fn core_arg(message: &str, key: &str, name: &str) -> Option<String> {
    pass_core::core_message_arg(message.to_string(), key.to_string(), name.to_string())
}

/// The server or WebDAV refused this device's token: pass-core's "authentication failed" (Passyble Server's 401
/// "…signed out"; WebDAV 401/403), or a server's own text with those words.
pub(crate) fn is_auth_failure(message: &str) -> bool {
    core_says(message, "server.auth_failed")
        || core_says(message, "webdav.auth_failed")
        || message
            .to_ascii_lowercase()
            .contains("authentication failed")
}

/// Passyble Server's `password_change_required` (a device signed in with an admin-set password
/// may only change it), as pass-core words it (`server.password_change_required`, any language).
/// Older servers send no code: their English sentence after the core's action prefix.
pub(crate) fn password_change_required(message: &str) -> Option<String> {
    if !core_says(message, "server.password_change_required") {
        return None;
    }
    let at = message.find("choose a new password").unwrap_or(0);
    Some(sentence(&message[at..]))
}

fn minutes_in(message: &str) -> Option<u64> {
    let tail = &message[message.find("try again in ")? + "try again in ".len()..];
    tail.split_whitespace().next()?.parse().ok()
}

/// The certificate isn't publicly trusted (self-signed Passyble Server without a pin yet).
pub fn is_untrusted_certificate(message: &str) -> bool {
    if core_says(message, "net.untrusted_certificate") {
        return true;
    }
    // Texts of this app's own HTTPS calls (Google sign-in) and of older cores.
    let m = message.to_ascii_lowercase();
    m.contains("invalid peer certificate")
        || m.contains("unknownissuer")
        || m.contains("unknown issuer")
        || m.contains("self-signed")
        || m.contains("self signed")
        || m.contains("certificate not valid")
        || m.contains("notvalidforname")
}

pub fn network(message: &str) -> String {
    let m = message.to_ascii_lowercase();
    // pass-core's texts by their catalog key (any language), see `core_says`.
    // E-mail alias services (Core/core/src/alias.rs): already a sentence naming the service.
    if core_says(message, "alias.*") {
        return sentence(message);
    }
    let asked = asked();
    if core_says(message, "server.too_many_attempts") {
        let minutes = core_arg(message, "server.too_many_attempts", "count")
            .and_then(|n| n.trim().parse().ok())
            .or_else(|| minutes_in(message));
        return match minutes {
            Some(1) => tr!("errors.too_many_attempts_minute"),
            Some(n) => trn!("errors.too_many_attempts_minutes", n),
            None => tr!("errors.too_many_attempts"),
        };
    }
    if core_says(message, "server.unsupported.sign_in") {
        return tr!("errors.server_too_old");
    }
    if is_auth_failure(message) {
        return match asked {
            Some(Asked::Server { host, webdav: true }) => tr!("errors.webdav_refused", host = host),
            // Our own hosting keeps the vaults of the Passyble account.
            Some(Asked::Ours) => tr!("errors.account_signed_out"),
            _ => tr!("errors.device_signed_out"),
        };
    }
    if is_untrusted_certificate(message) {
        return tr!("errors.certificate_untrusted");
    }
    if core_says(message, "webdav.quota_reached") && asked == Some(Asked::Ours) {
        return tr!("errors.our_storage_full");
    }
    // Passyble Server's per-account quota (`<action>: storage quota reached[: <server message>]`).
    if let Some(detail) = core_arg(message, "webdav.quota_reached_detail", "detail") {
        let detail = detail.trim();
        if !detail.is_empty() {
            return tr!(
                "errors.storage_full_detail",
                detail = detail.trim_end_matches('.')
            );
        }
    }
    if core_says(message, "webdav.quota_reached") {
        return tr!("errors.storage_full");
    }
    // Google Drive (Core/core/src/gdrive.rs `fail`).
    if core_says(message, "gdrive.storage_full") {
        return tr!("errors.google_storage_full");
    }
    if core_says(message, "gdrive.busy") {
        return tr!("errors.google_busy");
    }
    if core_says(message, "gdrive.api_disabled") {
        return tr!("errors.google_api_disabled");
    }
    if core_says(message, "gdrive.refused") {
        return tr!("errors.google_refused");
    }
    // The server's own trouble, by its name. (Google Drive's texts name it already.)
    if let Some(asked) = &asked {
        if core_says(message, "net.server_error") {
            return asked.problem();
        }
        if core_says(message, "net.busy") {
            return asked.busy();
        }
        if ["net.unexpected_answer", "server.unexpected_answer", "webdav.unexpected_304"].iter().any(|k| core_says(message, k)) {
            return asked.unreadable();
        }
        if core_says(message, "net.refused") {
            return asked.refused();
        }
    }
    if m.contains("expired") && m.contains("certificate") && !core_says(message, "net.*") {
        return tr!("errors.certificate_expired");
    }
    let unreachable = [
        "dns failed",
        "no such host",
        "failed to lookup",
        "connection failed",
        "connection refused",
        "actively refused",
        "timed out",
        "timeout",
        "unreachable",
        "can't connect",
        "connection reset",
        "network is",
    ];
    // `fetch_server_pin` couldn't connect (Core/core/src/pinning.rs).
    if let Some(host) = core_arg(message, "pinning.cant_connect", "host") {
        return unreachable_host(&host);
    }
    // The core's other network texts are already plain and in the app's language: shown without
    // their action label ("upload: ").
    if let Some(text) = core_plain(message) {
        return text;
    }
    if unreachable.iter().any(|p| m.contains(p)) {
        return match (host_in(message), asked) {
            (Some(host), _) => unreachable_host(&host),
            (None, Some(asked)) => asked.unreachable(None),
            (None, None) => tr!("errors.cant_reach_server"),
        };
    }
    logged(tr!("errors.server_problem"), "network", message.trim())
}

fn unreachable_host(host: &str) -> String {
    match Asked::of(host) {
        Some(asked) => asked.unreachable(Some(host)),
        None => tr!("errors.cant_reach_server"),
    }
}

/// Families of pass-core texts that are plain sentences already (Core/core/locales/en.json).
const CORE_PLAIN: &[&str] = &["net.*", "gdrive.*", "webdav.*", "server.*", "pinning.*"];

/// Whether `message` is one of the core's own network texts, not a server's own sentence.
pub(crate) fn is_core_network(message: &str) -> bool {
    CORE_PLAIN.iter().any(|f| core_says(message, f))
}

/// A pass-core network text as a sentence without its `{action}: ` label, or `None` if `message`
/// isn't one of the core's plain texts.
fn core_plain(message: &str) -> Option<String> {
    let family = CORE_PLAIN.iter().find(|f| core_says(message, f))?;
    let message = message.trim();
    let text = core_arg(message, family, "action")
        .and_then(|action| message.strip_prefix(action.as_str()))
        .and_then(|rest| rest.strip_prefix(':'))
        .unwrap_or(message);
    Some(sentence(text))
}

/// Passyble Server's two-factor answers (`pass_core::TWO_FACTOR_REQUIRED` / `TWO_FACTOR_INVALID` at the start of an
/// `InvalidInput` message) in plain words. The sign-in flows turn these into a code field first (`signin.rs`); this
/// covers the rest (turning two-factor sign-in on or off with a wrong code).
pub fn two_factor(message: &str) -> Option<String> {
    let m = message.trim_start();
    if m.starts_with("2fa_required") {
        Some(tr!("errors.two_factor_required"))
    } else if m.starts_with("2fa_invalid") {
        Some(tr!("errors.two_factor_invalid"))
    } else {
        None
    }
}

/// The core's own faults (its texts for what can't happen, and a failed encryption): ours to say so.
fn core_fault(e: &PassError) -> Option<&str> {
    let m = match e {
        PassError::Corrupt(m) | PassError::Crypto(m) | PassError::InvalidInput(m) | PassError::NotFound(m)
        | PassError::Network(m) | PassError::Conflict(m) => m,
        _ => return None,
    };
    (core_says(m, "error.internal") || core_says(m, "crypto.encryption_failed")).then_some(m)
}

pub fn friendly(e: PassError) -> String {
    if let Some(m) = core_fault(&e) {
        return internal("core", m);
    }
    match e {
        PassError::InvalidPassword => tr!("errors.wrong_master_password"),
        PassError::Network(m) => network(&m),
        PassError::CertificateChanged(_) => tr!("errors.certificate_changed"),
        PassError::InvalidInput(m) => two_factor(&m).unwrap_or_else(|| sentence(&m)),
        PassError::NotFound(m) => sentence(&m),
        PassError::Conflict(m) if m == pass_agent::FILE_KEPT_CHANGING => tr!("errors.vault_file_busy"),
        PassError::Conflict(m) => sentence(&m),
        PassError::Corrupt(m) => match m.strip_prefix(AGENT_FILE_ERROR) {
            Some(detail) => logged(tr!("errors.vault_file_unavailable"), "vault file", detail),
            None => sentence(&m),
        },
        // A sync of a vault whose password was changed on another device: that change gave it a new key;
        // unlocking with the new password takes the synced copy.
        PassError::Crypto(m) if core_says(&m, "vault.different_key") => {
            tr!("errors.password_changed_elsewhere")
        }
        PassError::Crypto(m) => sentence(&m),
        PassError::AuthRequired(_) => tr!("errors.sign_in_expired"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_rekeyed_on_another_device_says_to_unlock_with_the_new_password() {
        let synced = PassError::Crypto(
            "the synced copy of this vault uses a different key. Its password was probably changed on another device".into(),
        );
        assert_eq!(friendly(synced), tr!("errors.password_changed_elsewhere"));
    }

    #[test]
    fn a_reason_inside_a_message_has_no_stop_of_its_own() {
        assert_eq!(inline("The server is busy. Try again."), "The server is busy. Try again");
        assert_eq!(inline("サーバーが混み合っています。"), "サーバーが混み合っています");
        assert_eq!(inline("No stop"), "No stop");
    }

    #[test]
    fn plain_messages() {
        assert_eq!(
            friendly(PassError::InvalidPassword),
            "The password you entered doesn't open this vault. Check Caps Lock and look for a typo."
        );
        assert_eq!(
            friendly(PassError::Network(
                "sign in: too many tries in a short time. Wait 15 minutes, then try again".into()
            )),
            "Too many tries in a short time. Wait 15 minutes, then try again."
        );
        assert_eq!(
            friendly(PassError::Network(
                "sign in: https://pass.example.com:8443/api/v1/login: Dns Failed: resolve dns name 'pass.example.com:8443': No such host is known.".into()
            )),
            tr!("errors.cant_reach_host", host = "pass.example.com:8443")
        );
        let untrusted = "sign in: https://h/api/v1/login: Connection Failed: tls connection init failed: invalid peer certificate: UnknownIssuer";
        assert!(is_untrusted_certificate(untrusted));
        assert!(network(untrusted).contains("isn't trusted"));
        assert!(friendly(PassError::Network(
            "sign in: this server doesn't support password sign-in (update Passyble Server, or use a pairing link)".into()
        ))
        .contains("too old"));
        assert!(friendly(PassError::CertificateChanged("x".into())).contains("changed"));
        assert_eq!(
            friendly(PassError::InvalidInput("enter the server address".into())),
            "Enter the server address."
        );
        assert_eq!(friendly(PassError::Network("sync: HTTP 500".into())), tr!("errors.server_problem"));
        assert!(friendly(PassError::InvalidInput(
            "2fa_required: two-factor sign-in is on; enter the code".into()
        ))
        .starts_with("Enter the 6-digit code"));
        let wrong = friendly(PassError::InvalidInput(
            "2fa_invalid: wrong or already used code".into(),
        ));
        assert!(wrong.contains("wrong or was already used"), "{wrong}");
        assert!(!wrong.contains("2fa_"));
        assert_eq!(
            friendly(PassError::Network("upload: your storage on the server is full".into())),
            tr!("errors.storage_full")
        );
        assert_eq!(
            friendly(PassError::Network(
                "upload: your storage on the server is full: 80 MB of 100 MB used.".into()
            )),
            tr!("errors.storage_full_detail", detail = "80 MB of 100 MB used")
        );
        assert!(friendly(PassError::Network(
            "upload: your Google storage is full; free up space and try again".into()
        ))
        .starts_with("Your Google storage is full"));
        assert_eq!(
            friendly(PassError::Network(
                "check: Passyble's access to Google Drive isn't working right now. The problem is on our side. Try again later".into()
            )),
            tr!("errors.google_api_disabled")
        );
        assert_eq!(
            friendly(PassError::Network(
                "check: https://www.googleapis.com/drive/v3/files/x: Dns Failed: no such host"
                    .into()
            )),
            tr!("errors.cant_reach_name", name = "Google")
        );
    }

    /// Words that only a developer understands, which no message for the user may contain.
    const TECHNICAL: &[&str] = &[
        "HTTP",
        "os error",
        "0x8",
        "ureq",
        "serde",
        "Connection Failed",
        "UnknownIssuer",
        "docs/",
        "this build",
        "OAuth",
        "pass-server",
        "Access is denied",
    ];

    fn assert_plain(text: &str) {
        for word in TECHNICAL {
            assert!(!text.contains(word), "{text:?} contains {word:?}");
        }
    }

    #[test]
    fn unknown_network_errors_never_show_their_text() {
        for raw in [
            "sync: https://h/x: Status code 418: I'm a teapot",
            "upload: unexpected serde error at line 1 column 2",
            "sign in: Access is denied. (os error 5)",
        ] {
            let text = friendly(PassError::Network(raw.into()));
            assert_plain(&text);
            assert!(!text.contains("teapot"), "{text}");
        }
    }

    #[test]
    fn core_network_texts_lose_their_action_label() {
        assert_eq!(
            friendly(PassError::Network(
                "upload: the server is busy. Try again in a few minutes".into()
            )),
            "The server is busy. Try again in a few minutes."
        );
        let untrusted =
            "sign-in: this device doesn't trust the server's certificate (it may be self-signed)";
        assert!(is_untrusted_certificate(untrusted));
        assert!(network(untrusted).contains("isn't trusted"));
        assert_eq!(
            friendly(PassError::Network(
                "connect: Passyble can't reach h.example:8443. Check that this device is online. If other sites work, the server may be down or its address wrong".into()
            )),
            tr!("errors.cant_reach_host", host = "h.example:8443")
        );
    }

    /// The core's text for a server's trouble doesn't say whose server it is; who was asked decides.
    #[test]
    fn a_servers_trouble_is_said_by_whose_server_it_is() {
        let say = |text: &str| friendly(PassError::Network(text.into()));
        let down = "sync: the server has a problem right now. Try again later";
        let odd = "sync: the server's answer isn't what Passyble expects. Check the server address";
        let busy = "sync: the server is busy. Try again in a few minutes";
        let no = "sync: the server didn't accept this. Try again later, or ask the server admin";
        assert_eq!(say(down), "The server has a problem right now. Try again later.");
        {
            let _asked = asking("https://cloud.passyble.com/dav/u-abc/personal.vault");
            assert_eq!(say(down), tr!("errors.our_service_problem"));
            assert_eq!(say(odd), tr!("errors.teams_unexpected_answer"));
            assert_eq!(say(busy), tr!("errors.our_service_busy"));
            assert_eq!(say(no), tr!("errors.our_service_refused"));
            assert_eq!(say("upload: your storage on the server is full: 1 GB"), tr!("errors.our_storage_full"));
            {
                let _asked = asking("https://nas.home:8443/dav/alice/personal.vault");
                assert_eq!(say(down), tr!("errors.server_problem_host", host = "nas.home"));
                assert_eq!(say(odd), tr!("errors.server_answer_host", host = "nas.home"));
                assert_eq!(say(busy), tr!("errors.server_busy_host", host = "nas.home"));
                assert_eq!(say(no), tr!("errors.server_refused_host", host = "nas.home"));
            }
            assert_eq!(say(down), tr!("errors.our_service_problem"), "the guard gives back what it replaced");
        }
        assert_eq!(say(down), "The server has a problem right now. Try again later.");
        let _asked = asking("https://api.pwnedpasswords.com");
        assert_eq!(say(down), tr!("errors.name_problem", name = "Have I Been Pwned"));
    }

    #[test]
    fn only_our_own_hosts_are_ours() {
        for url in ["https://account.passyble.com/v1/orgs", "cloud.passyble.com:443", "https://PASSYBLE.com"] {
            assert_eq!(Asked::of(url), Some(Asked::Ours), "{url}");
        }
        for url in ["https://passyble.com.evil.example", "https://notpassyble.com", "https://pass.example.com/passyble.com"] {
            assert!(matches!(Asked::of(url), Some(Asked::Server { .. })), "{url}");
        }
        assert!(matches!(Asked::of("https://notgoogle.com"), Some(Asked::Server { .. })));
        assert_eq!(Asked::of("https://www.googleapis.com/x"), Some(Asked::Named("Google")));
        assert_eq!(Asked::of(""), None);
    }

    #[test]
    fn unreachable_says_which_check_tells_the_sides_apart() {
        let ours = network("teams: https://account.passyble.com/v1/orgs: Dns Failed: no such host");
        assert_eq!(ours, tr!("errors.cant_reach_ours"));
        let _asked = asking("https://nas.home");
        assert_eq!(network("timed out"), tr!("errors.cant_reach_host", host = "nas.home"));
    }

    /// A WebDAV server has users and passwords of its own: nobody signed this device out there.
    #[test]
    fn a_webdav_servers_no_isnt_a_signed_out_device() {
        let no = "upload: the server didn't accept this sign-in. The username or password is wrong, or this device was signed out";
        let mut vault = crate::settings::WebDavSettings { url: "https://cloud.example.org/p.vault".into(), ..Default::default() };
        {
            let _asked = asking_vault(&vault);
            assert_eq!(network(no), tr!("errors.webdav_refused", host = "cloud.example.org"));
        }
        vault.server_device = Some("PC".into());
        let _asked = asking_vault(&vault);
        assert_eq!(network(no), tr!("errors.device_signed_out"));
    }

    #[test]
    fn our_own_hostings_no_is_signed_out_of_the_account() {
        let no = "sync: the server didn't accept this sign-in. The username or password is wrong, or this device was signed out";
        let _asked = asking("https://cloud.passyble.com/dav/u-abc/personal.vault");
        assert_eq!(network(no), tr!("errors.account_signed_out"));
    }

    #[test]
    fn the_cores_own_faults_are_ours() {
        for m in [
            "this is a problem in Passyble, not something you did. Try again. If it happens again, report it to us",
            "Passyble couldn't encrypt this. It's a problem in Passyble, not something you did. Try again, and restart Passyble if it keeps happening",
        ] {
            assert_eq!(friendly(PassError::Crypto(m.into())), tr!("errors.generic"));
        }
        assert!(crate::support::recent_errors().contains(&"internal.core".to_string()));
    }

    #[test]
    fn a_vault_file_another_program_keeps_changing() {
        let e = PassError::Conflict(pass_agent::FILE_KEPT_CHANGING.into());
        assert_eq!(friendly(e), tr!("errors.vault_file_busy"));
    }

    #[test]
    fn vault_file_errors_say_what_to_check() {
        let text = friendly(PassError::Corrupt(
            "vault file: The process cannot access the file because it is being used by another process. (os error 32)".into(),
        ));
        assert_plain(&text);
        assert!(text.contains("no other program is using it"), "{text}");
        assert_eq!(
            friendly(PassError::Corrupt(
                "this vault was made by a newer version of Passyble. Update Passyble to open it"
                    .into()
            )),
            "This vault was made by a newer version of Passyble. Update Passyble to open it."
        );
    }
}
