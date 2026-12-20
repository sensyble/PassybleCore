//! `cli.*` requests from the `passyble` command-line tool (docs/CLI.md). Only that tool may send
//! them (`ipc::Server` checks its executable), and the agent works out the terminal session from
//! the pipe's client process ([`CliCaller`]).
//!
//! The first request of a terminal session that reads the vault asks the user
//! ([`crate::Ui::confirm_cli`]: Deny or "Allow this terminal until locked", Windows Hello or Touch
//! ID on the first yes since the unlock); `cli.add` asks every time. None of these requests counts
//! as activity for the auto-lock, and none keeps the vault unlocked. The rules of AI tools apply:
//! no vault opened through emergency access, no secret of a fill-only member's vault, nor of a
//! shared vault whose organization keeps its data in Passyble (`export_allowed: false`), and
//! nothing but lists in read-only mode.

use std::sync::Arc;
use std::time::Duration;

use pass_core::{
    generate_password, generate_pin, totp_generate, Item, ItemKind, PasswordOptions, PinOptions,
    Vault,
};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::ai::{find_field, item_fields};
use super::{vault_json, ErrorCode, RpcError};
use crate::{Agent, CliAction, CliCaller, CliDecision, CliRequest, VaultKind, VaultRef, VERSION};

/// `cli.*` requests per minute, all of them together; more answer `rate_limited`.
pub const CLI_REQUESTS_PER_MINUTE: usize = 60;
const MINUTE: Duration = Duration::from_secs(60);

/// Longest item reference (id or title), field name, query or vault name.
const MAX_REF: usize = 512;
const MAX_FIELDS: usize = 32;
const MAX_TITLE: usize = 256;
const MAX_URL: usize = 2048;
const MAX_PASSWORD: usize = 4096;
const MAX_NOTES: usize = 64 * 1024;
/// Most candidates an ambiguous name lists.
const MAX_CANDIDATES: usize = 20;

/// An error of a `cli.*` request: its code (an [`ErrorCode`] name, or `ambiguous`), a message for
/// the user and, for `ambiguous`, the candidates.
#[derive(Debug, Clone, PartialEq)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    pub data: Option<Value>,
}

impl CliError {
    fn new(code: ErrorCode, message: impl Into<String>) -> CliError {
        CliError {
            code: code.as_str(),
            message: message.into(),
            data: None,
        }
    }
}

impl From<RpcError> for CliError {
    fn from(e: RpcError) -> CliError {
        CliError {
            code: e.code.as_str(),
            message: e.message,
            data: None,
        }
    }
}

impl From<pass_core::PassError> for CliError {
    fn from(e: pass_core::PassError) -> CliError {
        RpcError::from(e).into()
    }
}

type CliResult = Result<Value, CliError>;

fn invalid(message: impl Into<String>) -> CliError {
    CliError::new(ErrorCode::InvalidParams, message)
}

fn parse<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, CliError> {
    serde_json::from_value(params).map_err(|e| invalid(e.to_string()))
}

fn password_field() -> Vec<String> {
    vec!["password".into()]
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ListParams {
    /// Words the title, username, website or public line must hold (any order, case ignored).
    query: Option<String>,
    /// One kind (`login`, `note`, `card`, `wifi`...).
    kind: Option<String>,
    /// A vault's name or id.
    vault: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetParams {
    item: String,
    #[serde(default = "password_field")]
    fields: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpParams {
    item: String,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct GenerateParams {
    /// `password` (default) or `pin`.
    mode: Option<String>,
    /// `password`: 8..=128 (default 20). `pin`: 4..=12 (default 6).
    length: Option<u32>,
    /// `password`: `false` for letters and digits only.
    symbols: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewItem {
    /// Only `login` for now.
    kind: String,
    title: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    url: String,
    /// Read by the tool from its standard input, never from its arguments.
    #[serde(default)]
    password: Option<String>,
    /// Generate the password here instead (`{"length": 24, "symbols": true}`).
    #[serde(default)]
    generate: Option<GenerateParams>,
    #[serde(default)]
    notes: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddParams {
    item: NewItem,
    /// A vault's name or id; the default save vault when missing.
    #[serde(default)]
    vault: Option<String>,
}

/// An open vault the command-line tool may use, and whether its secrets may leave Passyble.
#[derive(Clone)]
struct CliVault {
    vref: VaultRef,
    vault: Arc<Vault>,
    /// Not a fill-only member's vault.
    can_reveal: bool,
    /// The organization lets this vault's data leave Passyble ([`crate::Ui::ai_allows_vault`]).
    policy_allows: bool,
}

impl CliVault {
    /// The name the tool shows: `""` for the home vault.
    fn label(&self) -> String {
        if self.vref.home {
            String::new()
        } else {
            self.vref.name.clone()
        }
    }

    /// Whether `reference` (a name or id) names this vault. The home vault also answers to
    /// `home` and `personal`.
    fn named(&self, reference: &str) -> bool {
        let r = reference.trim();
        self.vref.id == r
            || self.vref.name.trim().eq_ignore_ascii_case(r)
            || (self.vref.home
                && (r.eq_ignore_ascii_case("home") || r.eq_ignore_ascii_case("personal")))
    }
}

/// An item and the vault holding it.
struct Found {
    item: Item,
    vault: CliVault,
}

fn check_ref(what: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{what} is empty")));
    }
    if value.len() > MAX_REF || value.contains('\0') {
        return Err(invalid(format!("{what} is too long")));
    }
    Ok(())
}

/// One line of text: trimmed, at most `max` bytes, no control characters.
fn line(what: &str, value: &str, max: usize) -> Result<String, CliError> {
    let value = value.trim();
    if value.len() > max {
        return Err(invalid(format!("{what} is too long")));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(format!("{what} must be one line")));
    }
    Ok(value.to_string())
}

/// The website as stored: `https://` added to a bare host name.
fn website(url: &str) -> Result<String, CliError> {
    let url = line("The website", url, MAX_URL)?;
    if url.is_empty() {
        return Ok(url);
    }
    let full = if url.contains("://") {
        url
    } else {
        format!("https://{url}")
    };
    url::Url::parse(&full).map_err(|_| invalid(format!("\"{full}\" is not a website address")))?;
    Ok(full)
}

fn generate(p: &GenerateParams) -> Result<Zeroizing<String>, CliError> {
    let value = match p.mode.as_deref().unwrap_or("password") {
        "password" => generate_password(PasswordOptions {
            length: p.length.unwrap_or(20).clamp(8, 128),
            symbols: p.symbols.unwrap_or(true),
            ..Default::default()
        })?,
        "pin" => {
            let d = PinOptions::default();
            generate_pin(PinOptions {
                length: p.length.unwrap_or(d.length),
                avoid_weak: d.avoid_weak,
            })?
        }
        other => {
            return Err(invalid(format!(
                "Unknown kind \"{other}\". Use password or pin"
            )))
        }
    };
    Ok(Zeroizing::new(value))
}

/// Whether `item` holds every word of `query` in its title, username, websites or public line.
fn matches(item: &Item, words: &[String]) -> bool {
    if words.is_empty() {
        return true;
    }
    let text = format!(
        "{} {} {} {}",
        item.title,
        item.username,
        item.urls.join(" "),
        pass_core::item_detail(item)
    )
    .to_lowercase();
    words.iter().all(|w| text.contains(w.as_str()))
}

fn summary(found: &Found) -> Value {
    let item = &found.item;
    json!({
        "id": item.id,
        "title": item.title,
        "kind": item.kind.as_str(),
        "username": item.username,
        "website": item.urls.first().cloned().unwrap_or_default(),
        "detail": pass_core::item_detail(item),
        "vault": found.vault.label(),
    })
}

impl Agent {
    /// Handles one JSON request line from the command-line tool and returns the response line.
    /// Only `cli.*` methods; anything else is an unknown method. Errors carry `data` when there is
    /// more to say (`ambiguous`: the candidates).
    pub fn handle_cli_line(&self, line: &str, caller: &CliCaller) -> String {
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return json!({ "id": null, "error": { "code": "invalid_params", "message": e.to_string() } }).to_string()
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
        match self.handle_cli(&method, params, caller) {
            Ok(result) => json!({ "id": id, "result": result }),
            Err(e) => {
                let mut error = json!({ "code": e.code, "message": e.message });
                if let Some(data) = e.data {
                    error["data"] = data;
                }
                json!({ "id": id, "error": error })
            }
        }
        .to_string()
    }

    /// One `cli.*` request from `caller`. Never activity for the auto-lock.
    pub fn handle_cli(&self, method: &str, params: Value, caller: &CliCaller) -> CliResult {
        if !method.starts_with("cli.") {
            return Err(invalid(format!("unknown method {method}")));
        }
        if !self.within_rate("cli", CLI_REQUESTS_PER_MINUTE, MINUTE) {
            return Err(CliError::new(
                ErrorCode::RateLimited,
                "Too many requests from the command line. Wait a minute and try again",
            ));
        }
        // A sync client may have replaced the file since the last request.
        let _ = self.reload_if_changed();
        match method {
            "cli.status" => Ok(json!({
                "locked": self.is_locked(),
                "version": VERSION,
                "update_required": self.update_required(),
                "allowed": !self.is_locked() && self.cli_has_grant(caller),
            })),
            "cli.lock" => self.cli_lock(),
            "cli.generate" => {
                let p: GenerateParams = parse(params)?;
                let value = generate(&p)?;
                Ok(json!({ "value": value.as_str() }))
            }
            "cli.list" => self.cli_list(parse(params)?, caller),
            "cli.get" => self.cli_get(parse(params)?, caller),
            "cli.totp" => self.cli_totp(parse(params)?, caller),
            "cli.add" => self.cli_add(parse(params)?, caller),
            other => Err(invalid(format!("unknown method {other}"))),
        }
    }

    /// Whether `caller`'s terminal has a grant now (without using it).
    fn cli_has_grant(&self, caller: &CliCaller) -> bool {
        !caller.session.is_empty()
            && self
                .cli_grants()
                .iter()
                .any(|g| g.session == caller.session)
    }

    fn cli_lock(&self) -> CliResult {
        if self.is_locked() {
            return Ok(json!({ "locked": true }));
        }
        self.save_and_lock().map_err(|e| {
            eprintln!("pass-agent: locked, but the vault could not be saved: {e}");
            CliError::new(
                ErrorCode::Internal,
                "Passyble is locked, but your latest changes could not be saved",
            )
        })?;
        Ok(json!({ "locked": true }))
    }

    fn cli_check_writable(&self) -> Result<(), CliError> {
        if self.update_required() {
            Err(CliError::new(
                ErrorCode::UpdateRequired,
                "Passyble needs an update before the command line can use your items again. Update the Passyble app",
            ))
        } else {
            Ok(())
        }
    }

    /// The open vaults the tool may use, the home vault first (none opened through emergency
    /// access). While locked, asks the user to unlock first (the app's unlock prompt).
    fn cli_vaults(&self) -> Result<Vec<CliVault>, CliError> {
        let opened = match self.opened() {
            Some(opened) => opened,
            None if self.ui.request_unlock() => self.opened().ok_or_else(locked)?,
            None => return Err(locked()),
        };
        Ok(opened
            .0
            .into_iter()
            .filter(|(r, _)| r.kind != VaultKind::Emergency)
            .map(|(vref, vault)| CliVault {
                can_reveal: vref.can_reveal,
                policy_allows: vref.home || self.ui.ai_allows_vault(&vref),
                vref,
                vault,
            })
            .collect())
    }

    /// Asks the user unless `caller`'s terminal has a grant (`always` asks anyway: `cli.add`).
    fn cli_approve(
        &self,
        caller: &CliCaller,
        action: CliAction,
        item: Option<&str>,
        always: bool,
    ) -> Result<(), CliError> {
        if !always && self.cli_granted(&caller.session) {
            return Ok(());
        }
        if self.cli_denied_recently(&caller.session) {
            return Err(CliError::new(
                ErrorCode::Cancelled,
                "You denied this terminal several times. Wait two minutes before trying again",
            ));
        }
        let epoch = self.cli_state().epoch;
        let Some(_slot) = self.cli_prompts.enter() else {
            return Err(CliError::new(
                ErrorCode::RateLimited,
                "Other requests are waiting for your answer in Passyble. Try again in a moment",
            ));
        };
        // A grant may have come while this request waited for the prompt.
        if !always && self.cli_granted(&caller.session) {
            return Ok(());
        }
        let request = CliRequest {
            program: caller.program.clone(),
            terminal: caller.terminal.clone(),
            action,
            item: item.map(|i| i.trim().chars().take(MAX_TITLE).collect()),
            verify: !self.cli_verified(),
            can_remember: !always && !caller.session.is_empty(),
        };
        let Some(decision) = self.ui.confirm_cli(&request) else {
            return Err(CliError::new(
                ErrorCode::NotSupported,
                "This Passyble app can't ask for your approval. Update Passyble",
            ));
        };
        let remember = match decision {
            CliDecision::Deny => {
                self.cli_note_denial(&caller.session);
                return Err(CliError::new(
                    ErrorCode::Cancelled,
                    "Denied in Passyble (or not answered within 2 minutes)",
                ));
            }
            CliDecision::AllowOnce => false,
            CliDecision::AllowTerminalUntilLock => request.can_remember,
        };
        if !self.cli_approved(epoch, caller, remember) {
            return Err(locked());
        }
        Ok(())
    }

    /// The item `reference` names: its id, or a title (case ignored) that only one item has.
    fn cli_find(&self, vaults: &[CliVault], reference: &str) -> Result<Found, CliError> {
        check_ref("The item", reference)?;
        let reference = reference.trim();
        let all = || {
            vaults.iter().flat_map(|v| {
                v.vault.usable_items().into_iter().map(move |item| Found {
                    item,
                    vault: v.clone(),
                })
            })
        };
        if let Some(found) = all().find(|f| f.item.id == reference) {
            return Ok(found);
        }
        let wanted = reference.to_lowercase();
        let mut same: Vec<Found> = all()
            .filter(|f| f.item.title.trim().to_lowercase() == wanted)
            .collect();
        match same.len() {
            0 => Err(CliError::new(
                ErrorCode::NotFound,
                format!("No item is called \"{reference}\". Run passyble list {reference} to look for it"),
            )),
            1 => Ok(same.remove(0)),
            n => Err(CliError {
                code: "ambiguous",
                message: format!(
                    "{n} items are called \"{reference}\". Use the id of the one you mean"
                ),
                data: Some(json!({
                    "candidates": same.iter().take(MAX_CANDIDATES).map(summary).collect::<Vec<_>>(),
                })),
            }),
        }
    }

    fn cli_list(&self, p: ListParams, caller: &CliCaller) -> CliResult {
        let query = p.query.unwrap_or_default();
        if query.len() > MAX_REF {
            return Err(invalid("The search is too long"));
        }
        let kind = match p.kind.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(k) => {
                let kind = ItemKind::parse(k);
                if kind.as_str() != k.to_ascii_lowercase() {
                    return Err(invalid(format!(
                        "Unknown kind \"{k}\". Kinds: {}",
                        ItemKind::ALL.map(ItemKind::as_str).join(", ")
                    )));
                }
                Some(kind)
            }
            None => None,
        };
        let vaults = self.cli_vaults()?;
        let vaults: Vec<CliVault> = match p.vault.as_deref().filter(|v| !v.trim().is_empty()) {
            Some(name) => {
                check_ref("The vault", name)?;
                let picked: Vec<CliVault> = vaults.into_iter().filter(|v| v.named(name)).collect();
                if picked.is_empty() {
                    return Err(CliError::new(
                        ErrorCode::NotFound,
                        format!("No open vault is called \"{}\"", name.trim()),
                    ));
                }
                picked
            }
            None => vaults,
        };
        self.cli_approve(caller, CliAction::List, None, false)?;
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let items: Vec<Value> = vaults
            .iter()
            .flat_map(|v| {
                v.vault.usable_items().into_iter().map(move |item| Found {
                    item,
                    vault: v.clone(),
                })
            })
            .filter(|f| kind.is_none_or(|k| f.item.kind == k) && matches(&f.item, &words))
            .map(|f| summary(&f))
            .collect();
        Ok(json!({ "items": items }))
    }

    fn cli_get(&self, p: GetParams, caller: &CliCaller) -> CliResult {
        check_ref("The item", &p.item)?;
        let fields: Vec<String> = if p.fields.is_empty() {
            password_field()
        } else {
            p.fields
        };
        if fields.len() > MAX_FIELDS {
            return Err(invalid("Too many fields"));
        }
        for field in &fields {
            check_ref("The field", field)?;
        }
        self.cli_check_writable()?;
        let vaults = self.cli_vaults()?;
        self.cli_approve(caller, CliAction::Get, Some(&p.item), false)?;
        let found = self.cli_find(&vaults, &p.item)?;
        let now = self.now_secs();
        let mut values = Vec::new();
        for name in &fields {
            let value = self.cli_field(&found, name, now)?;
            values.push(json!({ "name": value.name, "value": value.value.as_str() }));
        }
        let mut answer = summary(&found);
        answer["fields"] = Value::Array(values);
        Ok(answer)
    }

    /// Field `name` of `found`'s item, if the vault lets it out.
    fn cli_field(
        &self,
        found: &Found,
        name: &str,
        now: i64,
    ) -> Result<super::ai::FieldValue, CliError> {
        let item = &found.item;
        let may = found.vault.can_reveal && found.vault.policy_allows;
        if let Some(value) = find_field(item_fields(item, now, may), name) {
            return Ok(value);
        }
        let all = item_fields(item, now, true);
        let names: Vec<String> = all.iter().map(|f| f.name.clone()).collect();
        if find_field(all, name).is_some() {
            return Err(if !found.vault.can_reveal {
                CliError::new(
                    ErrorCode::FillOnly,
                    format!(
                        "\"{}\" is in {}, where you can fill logins but not see their secrets",
                        item.title, found.vault.vref.name
                    ),
                )
            } else {
                CliError::new(
                    ErrorCode::ReadOnly,
                    format!(
                        "The organization that shares {} keeps its secrets in Passyble, so \"{}\" can't be shown here",
                        found.vault.vref.name,
                        name.trim()
                    ),
                )
            });
        }
        Err(CliError {
            code: ErrorCode::NotFound.as_str(),
            message: if names.is_empty() {
                format!("\"{}\" has no field with a value", item.title)
            } else {
                format!(
                    "\"{}\" has no field \"{}\" with a value. Its fields: {}",
                    item.title,
                    name.trim(),
                    names.join(", ")
                )
            },
            data: Some(json!({ "fields": names })),
        })
    }

    fn cli_totp(&self, p: TotpParams, caller: &CliCaller) -> CliResult {
        check_ref("The item", &p.item)?;
        self.cli_check_writable()?;
        let vaults = self.cli_vaults()?;
        self.cli_approve(caller, CliAction::Totp, Some(&p.item), false)?;
        let found = self.cli_find(&vaults, &p.item)?;
        let Some(secret) = found.item.totp.clone().filter(|t| !t.trim().is_empty()) else {
            return Err(CliError::new(
                ErrorCode::NotFound,
                format!("\"{}\" has no 2FA code", found.item.title),
            ));
        };
        // The same rule as `cli.get --field totp`.
        self.cli_field(&found, "totp", self.now_secs())?;
        let code = totp_generate(secret, self.now_secs())?;
        let mut answer = summary(&found);
        answer["code"] = json!(code.code);
        answer["period"] = json!(code.period);
        answer["remaining"] = json!(code.remaining_secs);
        Ok(answer)
    }

    fn cli_add(&self, p: AddParams, caller: &CliCaller) -> CliResult {
        let AddParams { item: new, vault } = p;
        let password = new.password.map(Zeroizing::new);
        if !new.kind.trim().eq_ignore_ascii_case("login") {
            return Err(invalid(
                "Only logins can be added from the command line for now",
            ));
        }
        let title = line("The title", &new.title, MAX_TITLE)?;
        if title.is_empty() {
            return Err(invalid("A login needs a title"));
        }
        let username = line("The username", &new.username, MAX_TITLE)?;
        let url = website(&new.url)?;
        if new.notes.len() > MAX_NOTES {
            return Err(invalid("The notes are too long"));
        }
        let password = match (password, &new.generate) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "Give a password or ask for a generated one, not both",
                ))
            }
            (Some(p), None) => {
                if p.len() > MAX_PASSWORD || p.contains('\0') {
                    return Err(invalid("The password is too long"));
                }
                p
            }
            (None, Some(g)) => generate(g)?,
            (None, None) => Zeroizing::new(String::new()),
        };
        self.cli_check_writable()?;
        let vaults = self.cli_vaults()?;
        let opened = self.opened().ok_or_else(locked)?;
        let wanted = match vault.as_deref().filter(|v| !v.trim().is_empty()) {
            Some(name) => {
                check_ref("The vault", name)?;
                let Some(v) = vaults.iter().find(|v| v.named(name)) else {
                    return Err(CliError::new(
                        ErrorCode::NotFound,
                        format!("No open vault is called \"{}\"", name.trim()),
                    ));
                };
                Some(v.vref.id.clone())
            }
            None => None,
        };
        let (vref, vault) = super::new_item_vault(&opened, wanted.as_deref())?;
        if vref.kind == VaultKind::Emergency {
            return Err(CliError::new(
                ErrorCode::ReadOnly,
                "That vault is read-only",
            ));
        }
        self.cli_approve(caller, CliAction::Add, Some(&title), true)?;
        // The vault the user approved this for must still be the one open.
        let still_open = self.opened().is_some_and(|o| {
            o.by_id(&vref.id)
                .is_some_and(|(_, v)| Arc::ptr_eq(v, &vault))
        });
        if !still_open {
            return Err(locked());
        }
        let saved = vault.upsert(Item {
            kind: ItemKind::Login,
            title,
            username,
            password: password.to_string(),
            urls: if url.is_empty() {
                Vec::new()
            } else {
                vec![url]
            },
            notes: new.notes,
            ..Default::default()
        })?;
        self.save()?;
        self.ui.vault_changed();
        Ok(json!({
            "id": saved.id,
            "title": saved.title,
            "kind": saved.kind.as_str(),
            "vault": if vref.home { String::new() } else { vref.name.clone() },
            "vault_ref": vault_json(&vref),
            "generated": new.generate.is_some(),
        }))
    }
}

fn locked() -> CliError {
    CliError::new(
        ErrorCode::Locked,
        "Passyble is locked. Unlock it, then try again",
    )
}
