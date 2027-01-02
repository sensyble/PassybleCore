//! Service APIs behind Teams and Family (docs/PROTOCOL.md §4): [`ServerApi`] for a Passyble Server
//! (HTTP Basic device credentials, certificate pins that replace CA validation when set) and
//! [`AccountApi`] for the account service (bearer access token).
//!
//! Requests go through a [`Transport`], so every request and answer is handled without a network.
//! No token, password or private key is ever logged; errors carry the service's code and message.

#[cfg(feature = "webdav")]
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::errors::Asked;

/// Answers are small JSON documents; a vault file never comes through here.
const MAX_ANSWER: u64 = 4 * 1024 * 1024;

/// One request. `auth` holds the `Authorization` header value (a secret: never logged).
#[derive(Clone)]
pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub auth: Option<Zeroizing<String>>,
    pub body: Option<(&'static str, Vec<u8>)>,
    pub pins: Vec<String>,
    /// Extra headers: key-change signature (`X-Pass-Key-Nonce`, `X-Pass-Key-Sig`) and a new device's
    /// poll token (`X-Pass-Request-Token`, a secret: never logged).
    pub headers: Vec<(&'static str, Zeroizing<String>)>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Request {
    #[cfg(test)]
    pub fn json(&self) -> Value {
        self.body
            .as_ref()
            .and_then(|(_, b)| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub error_code: Option<String>,
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    Network(String),
    /// The service refused: its code (`X-Pass-Error` or JSON `error`) and its message (translated
    /// by the service; may be empty).
    Refused {
        status: u16,
        code: String,
        message: String,
        /// The `limit` of a `vault_limit` refusal (how many vaults the plan hosts), when sent.
        limit: Option<u64>,
    },
    Unexpected(String),
}

impl ApiError {
    pub fn code(&self) -> &str {
        match self {
            ApiError::Refused { code, .. } => code,
            ApiError::Network(_) => "network",
            ApiError::Unexpected(_) => "internal",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            ApiError::Refused { status, .. } => *status,
            _ => 0,
        }
    }

    pub fn is_auth(&self) -> bool {
        matches!(self, ApiError::Refused { status: 401, .. })
    }

    pub fn message(&self) -> String {
        use crate::i18n::tr;
        match self {
            ApiError::Network(m) => m.clone(),
            ApiError::Unexpected(m) => m.clone(),
            ApiError::Refused { code, limit, .. } if code == "vault_limit" => match limit {
                Some(n) => tr!("errors.teams_vault_limit_n", limit = n),
                None => tr!("errors.teams_vault_limit"),
            },
            ApiError::Refused { code, message, status, .. } => match known_code_text(code) {
                Some(text) => text,
                None => {
                    let line: String = message
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(300)
                        .collect();
                    if line.trim().is_empty() {
                        crate::applog::plog!("teams api: refused: {status} {code}");
                        whose_words(&Asked::Ours, *status)
                    } else {
                        line.trim().to_string()
                    }
                }
            },
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

fn known_code_text(code: &str) -> Option<String> {
    use crate::i18n::tr;
    Some(match code {
        "read_only_member" => tr!("errors.teams_read_only_member"),
        "members_manager_only" => tr!("teams.error_members_manager_only"),
        "subscription_inactive" => tr!("errors.teams_subscription_inactive"),
        "account_suspended" => tr!("errors.teams_account_suspended"),
        "cloud_managed" => tr!("errors.teams_cloud_managed"),
        "sign_in_policy" => tr!("errors.teams_sign_in_policy"),
        "reauth_required" => tr!("errors.teams_reauth_required"),
        "fingerprint_mismatch" => tr!("errors.teams_fingerprint_mismatch"),
        "seats_needed" => tr!("errors.teams_seats_needed"),
        "transfer_required" => tr!("errors.teams_transfer_required"),
        "access_changed" => tr!("errors.teams_access_changed"),
        "no_cloud_plan" => tr!("errors.teams_no_cloud_plan"),
        "not_vault_manager" | "not_allowed" | "not_admin" => tr!("errors.teams_not_allowed"),
        "outside_sharing" => tr!("errors.teams_outside_sharing"),
        "no_manager" => tr!("errors.teams_no_manager"),
        "keys_missing" | "no_keys" => tr!("errors.teams_keys_missing"),
        "invalid_token" | "sign_in_required" | "unauthorized" => {
            tr!("errors.teams_sign_in_again")
        }
        "too_many_requests" => tr!("errors.too_many_attempts"),
        _ => return None,
    })
}

/// A refusal without words of its own, by who runs the service: its trouble (5xx), too many requests, or a no.
fn whose_words(asked: &Asked, status: u16) -> String {
    match status {
        500..=599 => asked.problem(),
        408 | 429 => asked.busy(),
        _ => asked.refused(),
    }
}

/// An answer of the account service.
pub fn parse_answer(answer: &Answer) -> Result<Value, ApiError> {
    parse_answer_of(answer, &Asked::Ours)
}

/// The words of a refusal the service explains itself. Its own trouble (5xx) counts only with a code that says what it
/// is (read-only maintenance, no e-mail): anything else is a crash or a proxy's page.
fn own_words(status: u16, code: &str, message: String) -> Option<String> {
    let message = message.trim();
    // A refusal without a code isn't worded for people ("Failed to deserialize the JSON body into the target type").
    let crash = code.is_empty() || status >= 500 && matches!(code, "internal" | "internal_error" | "server_error");
    (!crash && !message.is_empty() && !message.starts_with(['<', '{'])).then(|| message.to_string())
}

/// An answer of the service `asked`.
pub(crate) fn parse_answer_of(answer: &Answer, asked: &Asked) -> Result<Value, ApiError> {
    if (200..300).contains(&answer.status) {
        if answer.body.trim().is_empty() {
            return Ok(Value::Null);
        }
        return serde_json::from_str(&answer.body).map_err(|_| ApiError::Unexpected(asked.unreadable()));
    }
    let json: Option<Value> = serde_json::from_str(&answer.body).ok();
    let field = |name: &str| {
        json.as_ref()
            .and_then(|j| j.get(name))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let code = answer
        .error_code
        .clone()
        .filter(|c| !c.trim().is_empty())
        .or_else(|| field("error"))
        .unwrap_or_default();
    // JSON `{error, message}` (account service, cloud internal codes), else the server's
    // text/plain sentence.
    let message = field("message")
        .or_else(|| field("error_description"))
        .unwrap_or_else(|| {
            if json.is_none() {
                answer.body.clone()
            } else {
                String::new()
            }
        });
    let limit = json
        .as_ref()
        .and_then(|j| j.get("limit"))
        .and_then(Value::as_u64);
    let code = safe_code(&code);
    // For the support diagnostics: the code only, never the message.
    crate::support::note_error(&if code.is_empty() {
        format!("api.http_{}", answer.status)
    } else {
        format!("api.{code}")
    });
    let message = own_words(answer.status, &code, message).unwrap_or_else(|| {
        crate::applog::plog!("teams api: refused: {} {code}", answer.status);
        whose_words(asked, answer.status)
    });
    Err(ApiError::Refused {
        status: answer.status,
        code,
        message,
        limit,
    })
}

/// A service error code as it may be shown or matched: lower-case letters, digits and `_` only.
fn safe_code(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// One path segment, percent-encoded (ids, vault names and e-mail addresses go into paths).
pub fn segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn trim_base(base: &str) -> String {
    base.trim().trim_end_matches('/').to_string()
}

pub trait Transport: Send + Sync {
    fn send(&self, request: &Request) -> Result<Answer, ApiError>;
}

/// ureq 2 + rustls. With pins only the pinned server keys are accepted (`pass_core::spki_pin` of the
/// leaf certificate; the handshake signature is still verified against it).
#[cfg(feature = "webdav")]
pub struct UreqTransport;

#[cfg(feature = "webdav")]
mod pinned {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    pub struct PinVerifier {
        pins: Vec<String>,
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for PinVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let pin = pass_core::spki_pin(end_entity)
                .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
            if self.pins.iter().any(|p| p.trim() == pin) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    pub fn config(pins: &[String]) -> Option<Arc<rustls::ClientConfig>> {
        let provider = pass_core::tls_provider();
        let verifier = Arc::new(PinVerifier {
            pins: pins.to_vec(),
            provider: provider.clone(),
        });
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Some(Arc::new(config))
    }
}

/// A request with a bigger body carries a file (one to send is 13 MB of JSON): it may take as long as the link needs.
#[cfg(feature = "webdav")]
const FILE_BODY: usize = 64 * 1024;

/// How long requests may take, as in pass-core.
#[cfg(feature = "webdav")]
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    /// A request with a small body and answer, from start to end.
    pub answer: Duration,
    /// A file on its way: this long without any data ends it.
    pub no_data: Duration,
}

#[cfg(all(test, feature = "webdav"))]
thread_local! {
    static TEST_LIMITS: std::cell::Cell<Option<Limits>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with other limits for the requests this thread makes.
#[cfg(all(test, feature = "webdav"))]
pub(crate) fn with_limits<R>(limits: Limits, f: impl FnOnce() -> R) -> R {
    let before = TEST_LIMITS.replace(Some(limits));
    let result = f();
    TEST_LIMITS.set(before);
    result
}

#[cfg(feature = "webdav")]
fn agent_builder(file: bool) -> ureq::AgentBuilder {
    pass_core::host_lock::slow_work();
    let limits = Limits {
        answer: Duration::from_secs(30),
        no_data: pass_core::NO_DATA,
    };
    #[cfg(test)]
    let limits = TEST_LIMITS.get().unwrap_or(limits);
    let builder = ureq::AgentBuilder::new()
        .tls_connector(pass_core::ureq_tls(pass_core::tls_client_config()));
    if file {
        pass_core::transfers(builder, limits.no_data)
    } else {
        builder
            .timeout_connect(Duration::from_secs(10))
            .timeout(limits.answer)
    }
}

/// For a vault file, up or down, from a server that shows one of `pins` (none: the public CAs vouch for it).
#[cfg(feature = "webdav")]
pub(crate) fn file_agent(pins: &[String]) -> Result<ureq::Agent, ApiError> {
    let pins: Vec<String> = pins.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    let mut builder = agent_builder(true);
    if !pins.is_empty() {
        let config = pinned::config(&pins).ok_or_else(|| ApiError::Network(crate::i18n::tr!("errors.teams_tls_setup")))?;
        builder = builder.tls_connector(pass_core::ureq_tls(config));
    }
    Ok(builder.build())
}

#[cfg(feature = "webdav")]
impl Transport for UreqTransport {
    fn send(&self, request: &Request) -> Result<Answer, ApiError> {
        use std::io::Read;
        let _asked = crate::errors::asking(&request.url);
        let file = request.body.as_ref().is_some_and(|(_, b)| b.len() > FILE_BODY);
        let mut builder = agent_builder(file);
        let pins: Vec<String> = request
            .pins
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if !pins.is_empty() {
            let config = pinned::config(&pins)
                .ok_or_else(|| ApiError::Network(crate::i18n::tr!("errors.teams_tls_setup")))?;
            builder = builder.tls_connector(pass_core::ureq_tls(config));
        }
        let agent = builder.build();
        let mut call = agent
            .request(request.method, &request.url)
            .set("Accept", "application/json")
            // The service words its errors (and support e-mails) in the app's language.
            .set("Accept-Language", crate::i18n::locale());
        if let Some(auth) = &request.auth {
            call = call.set("Authorization", auth);
        }
        for (name, value) in &request.headers {
            call = call.set(name, value);
        }
        let result = match &request.body {
            Some((content_type, body)) => {
                let call = call.set("Content-Type", content_type);
                if file {
                    pass_core::send_paced(call, body)
                } else {
                    call.send_bytes(body)
                }
            }
            None => call.call(),
        };
        let response = match result {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                // The host only, never the query (the paths carry no secrets either).
                let host = request
                    .url
                    .split("://")
                    .nth(1)
                    .and_then(|r| r.split('/').next())
                    .unwrap_or_default()
                    .to_string();
                crate::applog::plog!("teams api: {} {host}: {t}", request.method);
                crate::support::note_error("api.network");
                return Err(ApiError::Network(crate::errors::network(&format!(
                    "{host}: {t}"
                ))));
            }
        };
        let status = response.status();
        let error_code = response.header("X-Pass-Error").map(str::to_string);
        let mut body = String::new();
        let read = response
            .into_reader()
            .take(MAX_ANSWER)
            .read_to_string(&mut body);
        // Half an answer would read as one the app doesn't understand.
        if let Some(e) = read.err().filter(|e| e.kind() == std::io::ErrorKind::TimedOut) {
            return Err(ApiError::Network(crate::errors::network(&e.to_string())));
        }
        Ok(Answer {
            status,
            error_code,
            body,
        })
    }
}

pub fn transport() -> &'static dyn Transport {
    #[cfg(feature = "webdav")]
    {
        &UreqTransport
    }
    #[cfg(not(feature = "webdav"))]
    {
        struct NoNetwork;
        impl Transport for NoNetwork {
            fn send(&self, _: &Request) -> Result<Answer, ApiError> {
                Err(ApiError::Network(crate::i18n::tr!(
                    "errors.teams_no_network"
                )))
            }
        }
        &NoNetwork
    }
}

fn json_body(v: &Value) -> Option<(&'static str, Vec<u8>)> {
    Some(("application/json", v.to_string().into_bytes()))
}

fn manages_unless_told() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct WhoamiVault {
    pub vault: String,
    pub path: String,
    pub owner: String,
    /// `owner`, `manage`, `edit`, `view`, `fill`.
    pub role: String,
    pub shared: bool,
    pub kind: Option<String>,
    pub writable: bool,
    /// The server lets this account change who has access. An older server doesn't say: `true`.
    #[serde(default = "manages_unless_told")]
    pub manage: bool,
    pub group: Option<String>,
    pub waiting_for_confirmation: bool,
    pub to_confirm: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct CloudState {
    pub state: String,
    pub quota_bytes: u64,
    pub org: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct PolicyHint {
    pub org: String,
    pub policy: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Whoami {
    pub user: String,
    /// The account's first vault, and whether a file was ever put there (`None`: an older server doesn't say).
    pub vault_path: Option<String>,
    pub vault_exists: Option<bool>,
    pub device_id: String,
    pub vaults: Vec<WhoamiVault>,
    pub cloud: Option<CloudState>,
    pub policies: Vec<PolicyHint>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerNotifications {
    pub now: i64,
    pub keys: Option<Value>,
    pub shared_with_you: Vec<Value>,
    pub removed: Vec<Value>,
    pub waiting_for_confirmation: Vec<Value>,
    pub confirm: Vec<Value>,
}

/// A stored key directory entry (`GET .../keys`); both services' shapes have `keys` and `fingerprint`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct StoredKeys {
    pub keys: pass_core::PublicKeys,
    #[serde(default)]
    pub fingerprint: String,
}

/// What a service says about itself (`GET .../info`): its `features`, `null` for one from before them. Anything else with
/// a 200 (a sign-in page, a proxy's own answer) is no answer of the service, and says nothing about its version.
fn info_features(info: Value) -> Result<Value, ApiError> {
    match info.get("features") {
        Some(f) if f.is_object() => Ok(f.clone()),
        None if info.get("version").is_some_and(Value::is_string) => Ok(Value::Null),
        _ => Err(unexpected()),
    }
}

/// Publishes this account's sharing keys with `put`. A service from before 0.2 refuses the quantum-resistant part, so
/// it gets the classic keys alone, once (`classic_there`: it has them). `Ok(true)`: everything is published; `false`:
/// ask again later, the service may have been updated by then.
///
/// `features` decides only what is sent there. What this app wraps keys with never depends on it: other people's keys
/// go through [`crate::known_keys::strongest`], this account's own are its own.
fn publish(
    keys: &pass_core::PublicKeys,
    classic_there: bool,
    features: impl FnOnce() -> Result<Value, ApiError>,
    put: impl FnOnce(&pass_core::PublicKeys) -> Result<Value, ApiError>,
) -> Result<bool, ApiError> {
    if keys.kem_pub.is_some() {
        let ready = match features() {
            Ok(f) => f.get("kem_keys").and_then(Value::as_bool) == Some(true),
            // From before `info`. An answer that isn't the service's says nothing: send nothing.
            Err(ApiError::Refused { status: 404, .. }) => false,
            Err(e) => return Err(e),
        };
        if !ready {
            if !classic_there {
                put(&pass_core::PublicKeys {
                    kem_pub: None,
                    sig2: None,
                    ..keys.clone()
                })?;
            }
            return Ok(false);
        }
    }
    put(keys).map(|_| true)
}

#[derive(Clone)]
pub struct ServerApi<'a> {
    base: String,
    user: String,
    token: Zeroizing<String>,
    pins: Vec<String>,
    transport: &'a dyn Transport,
}

impl<'a> ServerApi<'a> {
    /// `base`: the server's base URL (`https://pass.example.com:8443`, before `/dav/`).
    pub fn new(
        base: &str,
        user: &str,
        token: &str,
        pins: &[String],
        transport: &'a dyn Transport,
    ) -> Self {
        Self {
            base: trim_base(base),
            user: user.to_string(),
            token: Zeroizing::new(token.to_string()),
            pins: pins.to_vec(),
            transport,
        }
    }

    fn request(&self, method: &'static str, path: &str, body: Option<Value>) -> Request {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.user,
            self.token.as_str()
        ));
        Request {
            method,
            url: format!("{}{path}", self.base),
            auth: Some(Zeroizing::new(format!("Basic {basic}"))),
            body: body.as_ref().and_then(json_body),
            pins: self.pins.clone(),
            headers: Vec::new(),
        }
    }

    fn asked(&self) -> Asked {
        Asked::of(&self.base).unwrap_or(Asked::Ours)
    }

    fn call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        parse_answer_of(&self.transport.send(&self.request(method, path, body))?, &self.asked())
    }

    /// `answer` read by [`typed`] or [`info_features`]: one that can't be read is this server's, not ours.
    fn read<T>(&self, answer: Result<T, ApiError>) -> Result<T, ApiError> {
        answer.map_err(|e| match e {
            ApiError::Unexpected(_) => ApiError::Unexpected(self.asked().unreadable()),
            e => e,
        })
    }

    fn vault_path(owner_vault: &str) -> String {
        let (owner, vault) = owner_vault.split_once('/').unwrap_or((owner_vault, ""));
        format!("/api/v1/vaults/{}/{}", segment(owner), segment(vault))
    }

    pub fn whoami(&self) -> Result<Whoami, ApiError> {
        self.read(typed(self.call("GET", "/api/v1/whoami", None)?))
    }

    /// `GET /api/v1/info` `features` (`create_vault`, `max_owned_vaults`, ...).
    pub fn features(&self) -> Result<Value, ApiError> {
        self.read(info_features(self.call("GET", "/api/v1/info", None)?))
    }

    /// A new vault owned by this account, `<user>/<name>`: `kind` `department` or
    /// `direct`, `members` `[{ user, role }]` (each waits for key confirmation).
    pub fn create_vault(
        &self,
        name: &str,
        kind: &str,
        members: &[Value],
    ) -> Result<Value, ApiError> {
        self.call(
            "POST",
            "/api/v1/vaults",
            Some(json!({ "name": name, "kind": kind, "members": members })),
        )
    }

    /// Passyble Cloud: another vault of this account's own, `<user>/<name>` (`403 vault_limit` once the
    /// plan's vaults are used up).
    pub fn create_personal_vault(&self, name: &str) -> Result<Value, ApiError> {
        self.call("POST", "/api/v1/vaults", Some(json!({ "name": name })))
    }

    pub fn delete_vault(&self, owner_vault: &str) -> Result<Value, ApiError> {
        self.call("DELETE", &Self::vault_path(owner_vault), None)
    }

    pub fn notifications(&self, since: i64) -> Result<ServerNotifications, ApiError> {
        self.read(typed(self.call(
            "GET",
            &format!("/api/v1/notifications?since={}", since.max(0)),
            None,
        )?))
    }

    pub fn user_keys(&self, user: &str) -> Result<StoredKeys, ApiError> {
        self.read(typed(self.call(
            "GET",
            &format!("/api/v1/users/{}/keys", segment(user)),
            None,
        )?))
    }

    /// [`publish`] for this account (`account` must be the server user name).
    pub fn publish(&self, keys: &pass_core::PublicKeys, classic_there: bool) -> Result<bool, ApiError> {
        publish(keys, classic_there, || self.features(), |k| self.put_keys(k))
    }

    fn put_keys(&self, keys: &pass_core::PublicKeys) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("/api/v1/users/{}/keys", segment(&self.user)),
            Some(serde_json::to_value(keys).unwrap_or_default()),
        )
    }

    pub fn confirmations(&self, owner_vault: &str) -> Result<Value, ApiError> {
        self.call(
            "GET",
            &format!("{}/confirmations", Self::vault_path(owner_vault)),
            None,
        )
    }

    /// Who may use a shared vault (self-hosted): `{ owner, your_role, members: [{ user, role }] }`.
    pub fn members(&self, owner_vault: &str) -> Result<Value, ApiError> {
        self.call("GET", &format!("{}/members", Self::vault_path(owner_vault)), None)
    }

    pub fn remove_member(&self, owner_vault: &str, user: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!(
                "{}/members/{}",
                Self::vault_path(owner_vault),
                segment(user)
            ),
            None,
        )
    }
}

/// `#[serde(default)]` is for a field that is missing; this is for one that is `null`.
fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct OrgSummary {
    pub id: String,
    pub kind: String,
    /// Empty for a Team nobody named, and for a Family: the service sends `null`.
    #[serde(deserialize_with = "null_as_default")]
    pub name: String,
    pub role: String,
    /// The caller's view: `password_mode` is their own (an override, else the team's).
    pub policy: Value,
    pub sign_in_ok: bool,
    pub keys: String,
    /// A Team that refuses this account's shares (second_password mode, or one of its app sessions
    /// reported a second password).
    pub sharing_blocked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Orgs {
    pub organisations: Vec<OrgSummary>,
    pub sharing_keys: Option<Value>,
}

/// `POST /v1/cloud/devices` (the token is a secret: kept in Credential Manager only).
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct CloudDevice {
    pub server_url: String,
    pub user: String,
    pub token: String,
    pub device_id: String,
    pub vault_path: Option<String>,
    pub shared: Vec<CloudShared>,
}

impl std::fmt::Debug for CloudDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudDevice")
            .field("server_url", &self.server_url)
            .field("user", &self.user)
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct CloudShared {
    pub org: Option<String>,
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub kind: Option<String>,
    pub role: Option<String>,
    pub owner: Option<String>,
    pub vault_path: Option<String>,
    /// Left out of the access lists until this device meets the organisation's sign-in rules
    /// (`hold_reason` `sign_in_policy` or `sso_required`).
    pub held: bool,
    pub hold_reason: Option<String>,
}

/// `GET /orgs/<g>/me/handover`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct MyHandover {
    /// `not_chosen`, `allow`, `refuse`, or `not_applicable` (the owner, not a Team).
    pub state: String,
    #[serde(default)]
    pub revision: Option<String>,
    pub owner: HandoverOwner,
    #[serde(default)]
    pub account_recovery: bool,
    pub vaults: Vec<MyHandoverVault>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct HandoverOwner {
    pub account_id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct MyHandoverVault {
    pub id: String,
    pub vault_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub handover: Option<Prepared>,
}

/// A handover as the service keeps it: enough to tell whether it is the one this app made.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Prepared {
    pub id: String,
    pub base_digest: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Reported {
    pub epoch: u64,
    #[serde(default)]
    pub managers: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Departure {
    pub vaults: Vec<String>,
    pub to_owner: Vec<String>,
    pub unmanaged: Vec<String>,
}

/// A handover released to this account. The secret opens it: never logged, shown or kept.
#[derive(Clone)]
pub struct ReleasedHandover {
    pub id: String,
    /// The vault's entry at the service (`shv_...`).
    pub vault: String,
    pub vault_id: String,
    pub label: String,
    pub vault_path: String,
    pub from_email: String,
    pub handover: pass_core::VaultHandover,
    pub release_secret: Zeroizing<String>,
}

impl std::fmt::Debug for ReleasedHandover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedHandover")
            .field("id", &self.id)
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

/// A handover nobody can open any more: only ending it is left.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct UnreadableHandover {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub from_email: String,
}

#[derive(Clone, Debug, Default)]
pub struct Released {
    pub handovers: Vec<ReleasedHandover>,
    pub unreadable: Vec<UnreadableHandover>,
}

fn released(answer: Value) -> Result<Released, ApiError> {
    #[derive(Deserialize)]
    struct One {
        id: String,
        vault: String,
        vault_id: String,
        #[serde(default)]
        label: String,
        vault_path: String,
        #[serde(default)]
        from_email: String,
        handover: pass_core::VaultHandover,
        release_secret: String,
    }
    let list = |name: &str| answer.get(name).and_then(Value::as_array).cloned();
    let mut out = Released {
        handovers: Vec::new(),
        unreadable: list("unreadable")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| serde_json::from_value::<UnreadableHandover>(v).ok())
            .filter(|u| !u.id.is_empty())
            .collect(),
    };
    for v in list("handovers").ok_or_else(unexpected)? {
        // One this app can't read (from a later version, say) doesn't hide the others, and isn't ended.
        let Ok(one) = serde_json::from_value::<One>(v) else {
            crate::applog::plog!("teams: a handover in a form this app doesn't know");
            continue;
        };
        if one.handover.handover_id != one.id || one.handover.vault_id != one.vault_id {
            continue;
        }
        out.handovers.push(ReleasedHandover {
            id: one.id,
            vault: one.vault,
            vault_id: one.vault_id,
            label: one.label,
            vault_path: one.vault_path,
            from_email: one.from_email,
            handover: one.handover,
            release_secret: Zeroizing::new(one.release_secret),
        });
    }
    Ok(out)
}

#[derive(Clone)]
pub struct AccountApi<'a> {
    base: String,
    token: Zeroizing<String>,
    transport: &'a dyn Transport,
}

impl<'a> AccountApi<'a> {
    pub fn new(base: &str, token: &str, transport: &'a dyn Transport) -> Self {
        Self {
            base: trim_base(base),
            token: Zeroizing::new(token.to_string()),
            transport,
        }
    }

    fn request(&self, method: &'static str, path: &str, body: Option<Value>) -> Request {
        Request {
            method,
            url: format!("{}/v1{path}", self.base),
            auth: Some(Zeroizing::new(format!("Bearer {}", self.token.as_str()))),
            body: body.as_ref().and_then(json_body),
            pins: Vec::new(),
            headers: Vec::new(),
        }
    }

    /// A JSON request whose body goes exactly as given (`body` bytes), with extra headers: the
    /// key changes signed with the account key sign these very bytes (account_keys.rs).
    pub fn call_bytes(
        &self,
        method: &'static str,
        path: &str,
        body: Option<Vec<u8>>,
        headers: Vec<(&'static str, Zeroizing<String>)>,
    ) -> Result<Value, ApiError> {
        let mut request = self.request(method, path, None);
        request.body = body.map(|b| ("application/json", b));
        request.headers = headers;
        parse_answer(&self.transport.send(&request)?)
    }

    /// A `GET` whose answer is text, not JSON (the Pwned Passwords range, `GET /v1/pwned/<prefix>`).
    pub fn get_text(&self, path: &str) -> Result<String, ApiError> {
        let answer = self.transport.send(&self.request("GET", path, None))?;
        if (200..300).contains(&answer.status) {
            Ok(answer.body)
        } else {
            parse_answer(&answer).map(|_| String::new())
        }
    }

    pub fn call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        parse_answer(&self.transport.send(&self.request(method, path, body))?)
    }

    fn org(g: &str) -> String {
        format!("/orgs/{}", segment(g))
    }

    pub fn orgs(&self) -> Result<Orgs, ApiError> {
        typed(self.call("GET", "/orgs", None)?)
    }

    /// `GET /v1/info` `features` (`kem_keys`), `null` before 0.2.
    fn features(&self) -> Result<Value, ApiError> {
        info_features(self.call("GET", "/info", None)?)
    }

    /// [`publish`] for this account.
    pub fn publish(&self, keys: &pass_core::PublicKeys, classic_there: bool) -> Result<bool, ApiError> {
        publish(keys, classic_there, || self.features(), |k| self.put_keys(k))
    }

    fn put_keys(&self, keys: &pass_core::PublicKeys) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            "/keys",
            Some(serde_json::to_value(keys).unwrap_or_default()),
        )
    }

    /// The overview in the app's names ([`answers::overview`]).
    pub fn overview(&self, g: &str) -> Result<Value, ApiError> {
        answers::overview(self.call("GET", &Self::org(g), None)?)
    }

    /// `{ members, invites }` ([`answers::members`]).
    pub fn members(&self, g: &str) -> Result<Value, ApiError> {
        answers::members(self.call("GET", &format!("{}/members", Self::org(g)), None)?)
    }

    pub fn keys_of(&self, g: &str, account: &str) -> Result<StoredKeys, ApiError> {
        typed(self.call(
            "GET",
            &format!("{}/keys/{}", Self::org(g), segment(account)),
            None,
        )?)
    }

    pub fn confirm(&self, g: &str, account: &str, fingerprint: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/confirmations", Self::org(g)),
            Some(json!({ "account_id": account, "fingerprint": fingerprint })),
        )
    }

    /// The departments as a list ([`answers::departments`]).
    pub fn departments(&self, g: &str) -> Result<Value, ApiError> {
        answers::departments(self.call("GET", &format!("{}/departments", Self::org(g)), None)?)
    }

    pub fn create_department(&self, g: &str, name: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/departments", Self::org(g)),
            Some(json!({ "name": name })),
        )
    }

    pub fn rename_department(&self, g: &str, d: &str, name: &str) -> Result<Value, ApiError> {
        self.call(
            "PATCH",
            &format!("{}/departments/{}", Self::org(g), segment(d)),
            Some(json!({ "name": name })),
        )
    }

    pub fn delete_department(&self, g: &str, d: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!("{}/departments/{}", Self::org(g), segment(d)),
            None,
        )
    }

    pub fn department_member(
        &self,
        g: &str,
        d: &str,
        account: &str,
        add: bool,
    ) -> Result<Value, ApiError> {
        if add {
            self.call(
                "POST",
                &format!("{}/departments/{}/members", Self::org(g), segment(d)),
                Some(json!({ "account_id": account })),
            )
        } else {
            self.call(
                "DELETE",
                &format!(
                    "{}/departments/{}/members/{}",
                    Self::org(g),
                    segment(d),
                    segment(account)
                ),
                None,
            )
        }
    }

    /// The registered shared vaults ([`answers::vaults`]). In the routes below `v` is an entry's `id`
    /// (`shv_...`), not the vault file's `vault_id`.
    pub fn vaults(&self, g: &str) -> Result<Vec<Value>, ApiError> {
        answers::vaults(self.call("GET", &format!("{}/vaults", Self::org(g)), None)?)
    }

    pub fn register_vault(
        &self,
        g: &str,
        vault_id: &str,
        label: &str,
        kind: &str,
        access: &[Value],
    ) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/vaults", Self::org(g)),
            Some(json!({ "vault_id": vault_id, "label": label, "kind": kind, "access": access })),
        )
    }

    pub fn rename_vault(&self, g: &str, v: &str, label: &str) -> Result<Value, ApiError> {
        self.call(
            "PATCH",
            &format!("{}/vaults/{}", Self::org(g), segment(v)),
            Some(json!({ "label": label })),
        )
    }

    pub fn delete_vault(&self, g: &str, v: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!("{}/vaults/{}", Self::org(g), segment(v)),
            None,
        )
    }

    /// Replaces the whole access list. `version`: the `access_version` of the list the change was made
    /// from; when the list changed since, the service saves nothing (`409 access_changed`). An older
    /// service gives no version, and then nothing is checked.
    pub fn set_access(
        &self,
        g: &str,
        v: &str,
        access: &[Value],
        version: Option<&str>,
    ) -> Result<Value, ApiError> {
        let mut body = json!({ "access": access });
        if let Some(version) = version.filter(|v| !v.is_empty()) {
            body["access_version"] = json!(version);
        }
        self.call(
            "PUT",
            &format!("{}/vaults/{}/access", Self::org(g), segment(v)),
            Some(body),
        )
    }

    pub fn rotated(&self, g: &str, v: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/vaults/{}/rotated", Self::org(g), segment(v)),
            None,
        )
    }

    pub fn policies(&self, g: &str) -> Result<Value, ApiError> {
        self.call("GET", &format!("{}/policies", Self::org(g)), None)
    }

    pub fn set_policies(&self, g: &str, change: &Value) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("{}/policies", Self::org(g)),
            Some(change.clone()),
        )
    }

    /// A member's own password mode in a Team (`mode`: `choice`, `second_password`,
    /// `one_password`; `None` follows the team's): `{ mode, effective }`.
    pub fn set_member_password_mode(
        &self,
        g: &str,
        member: &str,
        mode: Option<&str>,
    ) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("{}/members/{}/password-mode", Self::org(g), segment(member)),
            Some(json!({ "mode": mode })),
        )
    }

    pub fn report_second_password(&self, second_password: bool) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            "/me/second-password",
            Some(json!({ "second_password": second_password })),
        )
    }

    pub fn activity(&self, g: &str, limit: u32, before: Option<i64>) -> Result<Value, ApiError> {
        let mut path = format!("{}/activity?limit={}", Self::org(g), limit.clamp(1, 1000));
        if let Some(before) = before {
            path.push_str(&format!("&before={before}"));
        }
        answers::activity(self.call("GET", &path, None)?, limit)
    }

    /// The rows read by the service ([`answers::bulk_invite`]).
    pub fn bulk_invite(&self, g: &str, csv: &str, dry_run: bool) -> Result<Value, ApiError> {
        let answer = self.call(
            "POST",
            &format!("{}/invites/bulk", Self::org(g)),
            Some(json!({ "csv": csv, "dry_run": dry_run })),
        )?;
        Ok(answers::bulk_invite(answer))
    }

    /// One invitation (owners and admins): `POST /orgs/<g>/invites { email }`. A Team's role other
    /// than member, or departments, go through the bulk route with one line (the service's only
    /// way to set them on an invitation).
    pub fn invite(
        &self,
        g: &str,
        email: &str,
        role: &str,
        departments: &[String],
        team: bool,
    ) -> Result<Value, ApiError> {
        if team && (role != "member" || !departments.is_empty()) {
            return self.bulk_invite(g, &invite_csv_line(email, role, departments), false);
        }
        self.call(
            "POST",
            &format!("{}/invites", Self::org(g)),
            Some(json!({ "email": email })),
        )
    }

    pub fn resend_invite(&self, g: &str, member: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/invites/{}/resend", Self::org(g), segment(member)),
            None,
        )
    }

    pub fn cancel_invite(&self, g: &str, member: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!("{}/invites/{}", Self::org(g), segment(member)),
            None,
        )
    }

    pub fn set_role(&self, g: &str, member: &str, role: &str) -> Result<Value, ApiError> {
        self.call(
            "PATCH",
            &format!("{}/members/{}", Self::org(g), segment(member)),
            Some(json!({ "role": role })),
        )
    }

    pub fn leave_org(&self, g: &str) -> Result<Value, ApiError> {
        self.call("POST", &format!("{}/leave", Self::org(g)), None)
    }

    /// Leaves with what the member was shown: these handovers go to the owner, and vaults may stay without a manager
    /// only with `accept_unmanaged`. Otherwise `409 handover_changed` or `409 vaults_unmanaged`, and nothing happened.
    pub fn leave_org_with(&self, g: &str, handovers: &[String], accept_unmanaged: bool) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/leave", Self::org(g)),
            Some(json!({ "handovers": handovers, "accept_unmanaged": accept_unmanaged })),
        )
    }

    /// The caller's own choice about the vaults only they manage in a Team, and what is prepared.
    pub fn my_handover(&self, g: &str) -> Result<MyHandover, ApiError> {
        typed(self.call("GET", &format!("{}/me/handover", Self::org(g)), None)?)
    }

    /// Allows it: `owner` is who the member was shown, `replaces` the revision they were shown.
    pub fn handover_allow(&self, g: &str, owner: &str, replaces: Option<&str>) -> Result<MyHandover, ApiError> {
        typed(self.call(
            "PUT",
            &format!("{}/me/handover", Self::org(g)),
            Some(json!({ "choice": "allow", "owner_id": owner, "replaces": replaces })),
        )?)
    }

    /// Refuses it, whatever was chosen before.
    pub fn handover_refuse(&self, g: &str) -> Result<MyHandover, ApiError> {
        typed(self.call("PUT", &format!("{}/me/handover", Self::org(g)), Some(json!({ "choice": "refuse" })))?)
    }

    fn vault_route(g: &str, v: &str, what: &str) -> String {
        format!("{}/vaults/{}/{what}", Self::org(g), segment(v))
    }

    pub fn put_handover(&self, g: &str, v: &str, made: &pass_core::VaultHandoverCreated) -> Result<Prepared, ApiError> {
        typed(self.call(
            "PUT",
            &Self::vault_route(g, v, "handover"),
            Some(json!({ "handover": made.handover(), "release_secret": made.release_secret() })),
        )?)
    }

    pub fn delete_handover(&self, g: &str, v: &str) -> Result<Value, ApiError> {
        self.call("DELETE", &Self::vault_route(g, v, "handover"), None)
    }

    /// Reports who manages a vault, from its signed list. The answer is what the service has now. `replaces` puts a
    /// report right that has a higher epoch than the list.
    pub fn put_managers(&self, g: &str, v: &str, epoch: u64, managers: &[String], replaces: Option<u64>) -> Result<Reported, ApiError> {
        let mut body = json!({ "epoch": epoch, "managers": managers });
        if let Some(stored) = replaces {
            body["replaces"] = json!(stored);
        }
        typed(self.call("PUT", &Self::vault_route(g, v, "managers"), Some(body))?)
    }

    /// The handovers released to the caller, and the ones the service can't read any more.
    pub fn handovers(&self, g: &str) -> Result<Released, ApiError> {
        released(self.call("GET", &format!("{}/handovers", Self::org(g)), None)?)
    }

    /// Ends a released handover: `ok`, `stale`, `invalid`, or `dismissed` (fresh sign-in).
    pub fn handover_result(&self, g: &str, id: &str, result: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/handovers/{}/result", Self::org(g), segment(id)),
            Some(json!({ "result": result })),
        )
    }

    /// What would happen to a member's vaults on their removal, by name: `{ vaults, to_owner, unmanaged }` (admins,
    /// fresh sign-in like the removal).
    pub fn departure(&self, g: &str, member: &str) -> Result<Departure, ApiError> {
        typed(self.call(
            "GET",
            &format!("{}/members/{}/departure", Self::org(g), segment(member)),
            None,
        )?)
    }

    /// The caller leaves one shared vault given to them directly (`409 bad_state` through a
    /// department or everyone, `400 no_manager` for the last manager).
    pub fn leave_vault(&self, g: &str, v: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/vaults/{}/leave", Self::org(g), segment(v)),
            None,
        )
    }

    pub fn transfer_owner(&self, g: &str, account: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/owner", Self::org(g)),
            Some(json!({ "account_id": account })),
        )
    }

    pub fn my_invites(&self) -> Result<Value, ApiError> {
        answers::invites(self.call("GET", "/invites", None)?)
    }

    pub fn answer_invite(&self, invite: &str, accept: bool) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!(
                "/invites/{}/{}",
                segment(invite),
                if accept { "accept" } else { "decline" }
            ),
            None,
        )
    }

    pub fn offboard(
        &self,
        g: &str,
        member: &str,
        transfer_to: Option<&str>,
        accept_unmanaged: bool,
    ) -> Result<Value, ApiError> {
        let mut body = json!({});
        if accept_unmanaged {
            body["accept_unmanaged"] = json!(true);
        }
        if let Some(t) = transfer_to.filter(|t| !t.trim().is_empty()) {
            body["transfer_to"] = json!(t);
        }
        self.call(
            "POST",
            &format!("{}/members/{}/offboard", Self::org(g), segment(member)),
            Some(body),
        )
    }

    /// `POST /cloud/devices`: this app session's Passyble Cloud device, with a device approval that is still waiting as
    /// `Err(Ok(approval))` (the waiting card shows it), any other refusal as `Err(Err(_))`.
    pub fn cloud_device_or_approval(
        &self,
        device_name: &str,
    ) -> Result<CloudDevice, Result<Value, ApiError>> {
        let answer = self
            .transport
            .send(&self.request(
                "POST",
                "/cloud/devices",
                Some(json!({ "device_name": device_name })),
            ))
            .map_err(Err)?;
        match parse_answer(&answer) {
            Ok(v) => typed(v).map_err(Err),
            Err(e) if e.code() == "device_approval_required" => {
                let body: Value = serde_json::from_str(&answer.body).unwrap_or(Value::Null);
                Err(Ok(body.get("approval").cloned().unwrap_or(Value::Null)))
            }
            Err(e) => Err(Err(e)),
        }
    }

    pub fn device_approvals(&self) -> Result<Value, ApiError> {
        self.call("GET", "/device-approvals", None)
    }

    pub fn device_approve(&self, id: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("/device-approvals/{}/approve", segment(id)),
            None,
        )
    }

    pub fn device_deny(&self, id: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("/device-approvals/{}/deny", segment(id)),
            None,
        )
    }

    pub fn device_approval_email(&self) -> Result<Value, ApiError> {
        self.call("POST", "/device-approvals/email", None)
    }

    /// `POST /sends { meta, ciphertext (base64), password_auth? }` → `{ id, link_base, expires_at,
    /// max_views }`. `meta` is the core's metadata exactly as it made it (a JSON string).
    pub fn send_create(&self, sealed: &pass_core::SealedSend) -> Result<Value, ApiError> {
        let mut body = json!({
            "meta": sealed.meta,
            "ciphertext": base64::engine::general_purpose::STANDARD.encode(&sealed.ciphertext),
        });
        if let Some(auth) = &sealed.password_auth {
            body["password_auth"] = json!(auth);
        }
        self.call("POST", "/sends", Some(body))
    }

    pub fn send_list(&self) -> Result<Value, ApiError> {
        self.call("GET", "/sends", None)
    }

    pub fn send_revoke(&self, id: &str) -> Result<Value, ApiError> {
        self.call("DELETE", &format!("/sends/{}", segment(id)), None)
    }

    pub fn emergency(&self) -> Result<Value, ApiError> {
        self.call("GET", "/emergency", None)
    }

    pub fn emergency_invite(
        &self,
        email: &str,
        access: &str,
        wait_hours: u32,
    ) -> Result<Value, ApiError> {
        self.call(
            "POST",
            "/emergency/contacts",
            Some(json!({ "email": email, "access": access, "wait_hours": wait_hours })),
        )
    }

    pub fn emergency_accept(&self, token: &str) -> Result<Value, ApiError> {
        self.call("POST", "/emergency/accept", Some(json!({ "token": token })))
    }

    pub fn emergency_keys(&self, id: &str) -> Result<StoredKeys, ApiError> {
        typed(self.call("GET", &format!("/emergency/{}/keys", segment(id)), None)?)
    }

    /// Adds or renews one vault's grant (core's grant plus release secret, kept apart by the service) and
    /// keeps the record's others. `cloud_vault`: the Passyble Cloud name, `None` for a vault kept elsewhere.
    pub fn emergency_grant(
        &self,
        id: &str,
        created: &pass_core::EmergencyGrantCreated,
        cloud_vault: Option<&str>,
    ) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("/emergency/{}/grant", segment(id)),
            Some(json!({
                "grant": serde_json::to_value(&created.grant).unwrap_or_default(),
                "release_secret": created.release_secret,
                "vault_id": created.grant.vault_id,
                "cloud_vault": cloud_vault,
            })),
        )
    }

    pub fn emergency_grant_remove(&self, id: &str, vault_id: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!("/emergency/{}/grants/{}", segment(id), segment(vault_id)),
            None,
        )
    }

    pub fn emergency_vault_of(&self, id: &str, vault_id: &str) -> Result<Vec<u8>, ApiError> {
        self.download(&format!(
            "/emergency/{}/vault?vault_id={}",
            segment(id),
            segment(vault_id)
        ))
    }

    pub fn emergency_remove(&self, id: &str) -> Result<Value, ApiError> {
        self.call("DELETE", &format!("/emergency/{}", segment(id)), None)
    }

    pub fn emergency_request(&self, id: &str) -> Result<Value, ApiError> {
        self.call("POST", &format!("/emergency/{}/request", segment(id)), None)
    }

    pub fn emergency_answer(&self, id: &str, approve: bool) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!(
                "/emergency/{}/{}",
                segment(id),
                if approve { "approve" } else { "refuse" }
            ),
            None,
        )
    }

    pub fn emergency_release(&self, id: &str) -> Result<Value, ApiError> {
        self.call("GET", &format!("/emergency/{}/release", segment(id)), None)
    }

    pub fn emergency_vault(&self, id: &str) -> Result<Vec<u8>, ApiError> {
        self.download(&format!("/emergency/{}/vault", segment(id)))
    }

    /// A binary answer of the service (at most 64 MiB), with the bearer token.
    #[cfg(feature = "webdav")]
    fn download(&self, path: &str) -> Result<Vec<u8>, ApiError> {
        use std::io::Read;
        let url = format!("{}/v1{path}", self.base);
        let _asked = crate::errors::asking(&url);
        let response = agent_builder(true)
            .build()
            .get(&url)
            .set("Authorization", &format!("Bearer {}", self.token.as_str()))
            .call();
        match response {
            Ok(r) => {
                let mut bytes = Vec::new();
                pass_core::Paced::new(r.into_reader())
                    .take(64 * 1024 * 1024)
                    .read_to_end(&mut bytes)
                    .map_err(|e| ApiError::Network(crate::errors::network(&e.to_string())))?;
                Ok(bytes)
            }
            Err(ureq::Error::Status(status, r)) => {
                // Shown in texts like every other answer's code: letters, digits and `_` only.
                let code = safe_code(r.header("X-Pass-Error").unwrap_or_default());
                Err(ApiError::Refused {
                    status,
                    code,
                    message: String::new(),
                    limit: None,
                })
            }
            Err(ureq::Error::Transport(t)) => {
                Err(ApiError::Network(crate::errors::network(&t.to_string())))
            }
        }
    }

    #[cfg(not(feature = "webdav"))]
    fn download(&self, _path: &str) -> Result<Vec<u8>, ApiError> {
        Err(ApiError::Network(crate::i18n::tr!(
            "errors.teams_no_network"
        )))
    }

    pub fn recovery(&self, g: &str) -> Result<Value, ApiError> {
        self.call("GET", &format!("{}/recovery", Self::org(g)), None)
    }

    pub fn recovery_enroll(
        &self,
        g: &str,
        enrollment: &pass_core::RecoveryEnrollment,
    ) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("{}/recovery/enrollment", Self::org(g)),
            Some(json!({ "enrollment": serde_json::to_value(enrollment).unwrap_or_default() })),
        )
    }

    /// `PUT /orgs/{g}/recovery/key { key }` (an admin, fresh sign-in): a new recovery key, or new
    /// wraps of the current one.
    pub fn recovery_put_key(&self, g: &str, key: &pass_core::OrgRecoveryKey) -> Result<Value, ApiError> {
        self.call(
            "PUT",
            &format!("{}/recovery/key", Self::org(g)),
            Some(json!({ "key": serde_json::to_value(key).unwrap_or_default() })),
        )
    }

    pub fn recovery_withdraw(&self, g: &str) -> Result<Value, ApiError> {
        self.call(
            "DELETE",
            &format!("{}/recovery/enrollment", Self::org(g)),
            None,
        )
    }

    /// `DELETE .../recovery/enrollment?vault_id=`: one enrolment (a locked one), or without
    /// `vault_id` all of the member's.
    pub fn recovery_withdraw_one(&self, g: &str, vault_id: Option<&str>) -> Result<Value, ApiError> {
        let query = vault_id
            .map(|v| format!("?vault_id={}", segment(v)))
            .unwrap_or_default();
        self.call(
            "DELETE",
            &format!("{}/recovery/enrollment{query}", Self::org(g)),
            None,
        )
    }

    pub fn recovery_request(
        &self,
        g: &str,
        request: &pass_core::RecoveryRequestPublic,
    ) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/recovery/requests", Self::org(g)),
            Some(json!({ "request": serde_json::to_value(request).unwrap_or_default() })),
        )
    }

    pub fn recovery_request_status(&self, g: &str, id: &str) -> Result<Value, ApiError> {
        self.call(
            "GET",
            &format!("{}/recovery/requests/{}", Self::org(g), segment(id)),
            None,
        )
    }

    pub fn recovery_approve(
        &self,
        g: &str,
        id: &str,
        approval: &pass_core::RecoveryApproval,
    ) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/recovery/requests/{}/approve", Self::org(g), segment(id)),
            Some(json!({ "approval": serde_json::to_value(approval).unwrap_or_default() })),
        )
    }

    pub fn recovery_deny(&self, g: &str, id: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!("{}/recovery/requests/{}/deny", Self::org(g), segment(id)),
            None,
        )
    }

    pub fn recovery_complete(&self, g: &str, id: &str) -> Result<Value, ApiError> {
        self.call(
            "POST",
            &format!(
                "{}/recovery/requests/{}/complete",
                Self::org(g),
                segment(id)
            ),
            None,
        )
    }
}

/// One line of the bulk invitation CSV (`email,role,departments` with `;` between departments).
/// Commas, semicolons, quotes and line breaks are dropped from the parts so one invitation can't
/// become several.
pub fn invite_csv_line(email: &str, role: &str, departments: &[String]) -> String {
    let clean = |s: &str| {
        s.chars()
            .filter(|c| !matches!(c, ',' | ';' | '|' | '"' | '\r' | '\n'))
            .collect::<String>()
            .trim()
            .to_string()
    };
    let deps: Vec<String> = departments
        .iter()
        .map(|d| clean(d))
        .filter(|d| !d.is_empty())
        .collect();
    format!("{},{},{}", clean(email), clean(role), deps.join(";"))
}

fn typed<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value).map_err(|_| unexpected())
}

fn unexpected() -> ApiError {
    ApiError::Unexpected(crate::i18n::tr!("errors.teams_unexpected_answer"))
}

/// The account service's Team and Family answers in the names the app uses, in one place. The
/// service's own fields stay beside them. An answer without its list is an error, never an empty
/// list: "nobody has access" would take people out of their vaults.
pub mod answers {
    use super::{unexpected, ApiError};
    use serde_json::{json, Value};

    fn text<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
        v.get(name).and_then(Value::as_str).filter(|s| !s.is_empty())
    }

    fn list(v: &mut Value, name: &str) -> Result<Vec<Value>, ApiError> {
        match v.get_mut(name).map(Value::take) {
            Some(Value::Array(a)) => Ok(a),
            _ => Err(unexpected()),
        }
    }

    pub fn known_role(role: Option<&str>) -> bool {
        matches!(role, Some("manage" | "edit" | "view" | "fill"))
    }

    /// Whether `g` names one person, one department or everyone, with a role this app knows.
    fn is_grant(g: &Value) -> bool {
        let subjects = [
            text(g, "account").is_some(),
            text(g, "department").is_some(),
            g.get("everyone").and_then(Value::as_bool) == Some(true),
        ];
        subjects.iter().filter(|s| **s).count() == 1 && known_role(text(g, "role"))
    }

    /// The whole list when every entry is readable, else `null`: half a list must not look complete.
    fn whole(v: Option<&Value>, ok: impl Fn(&Value) -> bool) -> Value {
        match v.and_then(Value::as_array) {
            Some(a) if a.iter().all(ok) => json!(a),
            _ => Value::Null,
        }
    }

    /// One registered vault: `access` holds its `grants` and `people` everyone with their effective
    /// role. Both are `null` when the service left them out (this account doesn't manage the vault) or
    /// sent something unreadable.
    fn vault(mut v: Value) -> Result<Value, ApiError> {
        if text(&v, "id").is_none() || text(&v, "vault_id").is_none() {
            return Err(unexpected());
        }
        v["access"] = whole(v.get("grants"), is_grant);
        v["people"] = whole(v.get("people"), |p| {
            text(p, "account_id").is_some() && known_role(text(p, "role"))
        });
        Ok(v)
    }

    pub fn vaults(mut answer: Value) -> Result<Vec<Value>, ApiError> {
        list(&mut answer, "vaults")?.into_iter().map(vault).collect()
    }

    /// `vaults` as [`vaults`], suggested vaults with `access`, transfers with `title` and `from`.
    pub fn overview(mut answer: Value) -> Result<Value, ApiError> {
        let vaults: Vec<Value> = list(&mut answer, "vaults")?
            .into_iter()
            .map(vault)
            .collect::<Result<_, _>>()?;
        answer["vaults"] = json!(vaults);
        for s in items(&mut answer, "suggested_vaults") {
            let access = whole(s.get("grants"), is_grant);
            if !access.is_null() {
                s["access"] = access;
            }
        }
        for t in items(&mut answer, "transfers") {
            for (name, from) in [("title", "label"), ("from", "from_email")] {
                if let Some(value) = text(t, from).map(str::to_string) {
                    t[name] = json!(value);
                }
            }
        }
        Ok(answer)
    }

    fn items<'a>(v: &'a mut Value, name: &str) -> impl Iterator<Item = &'a mut Value> {
        v.get_mut(name)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .filter(|x| x.is_object())
    }

    /// `members`: the active members, `keys` as `{ state, published, confirmed, fingerprint }`.
    /// `invites`: the invited ones with their `invite_id`.
    pub fn members(mut answer: Value) -> Result<Value, ApiError> {
        let mut members = Vec::new();
        let mut invites = Vec::new();
        for mut m in list(&mut answer, "members")? {
            match text(&m, "status").unwrap_or("active") {
                "active" if text(&m, "account_id").is_some() => {
                    if let Some(state) = text(&m, "keys").map(str::to_string) {
                        m["keys"] = json!({
                            "state": state,
                            "published": state != "none",
                            "confirmed": state == "confirmed",
                            "fingerprint": text(&m, "fingerprint"),
                        });
                    }
                    members.push(m);
                }
                "invited" => {
                    m["invite_id"] = m.get("member_id").cloned().unwrap_or_default();
                    invites.push(m);
                }
                // An active member without an account can't be shown or given access.
                "active" => return Err(unexpected()),
                _ => {}
            }
        }
        answer["members"] = json!(members);
        answer["invites"] = json!(invites);
        Ok(answer)
    }

    /// The caller's own invitations: `org`, `org_name` and `invite_id` beside the service's `group`, `name` (`null` for
    /// a Team without a name, and a Family) and `member_id`.
    pub fn invites(mut answer: Value) -> Result<Value, ApiError> {
        let mut all = list(&mut answer, "invites")?;
        for i in &mut all {
            let name = match (text(i, "name"), text(i, "kind")) {
                (Some(name), _) => name.to_string(),
                (None, Some("family")) => crate::i18n::tr!("teams.kind_family"),
                (None, _) => crate::i18n::tr!("teams.kind_team"),
            };
            i["org_name"] = json!(name);
            i["org"] = i.get("group").cloned().unwrap_or_default();
            i["invite_id"] = i.get("member_id").cloned().unwrap_or_default();
        }
        answer["invites"] = json!(all);
        Ok(answer)
    }

    pub fn departments(mut answer: Value) -> Result<Value, ApiError> {
        let all = list(&mut answer, "departments")?;
        let readable = |d: &Value| text(d, "id").is_some() && d.get("members").is_some_and(Value::is_array);
        if all.iter().all(readable) {
            Ok(json!(all))
        } else {
            Err(unexpected())
        }
    }

    /// The app's name of an activity event; the others keep the service's name.
    fn action(event: &str) -> &str {
        match event {
            "group_invite_sent" => "member.invited",
            "group_joined" | "org_auto_joined" | "org_sso_joined" => "member.joined",
            "org_key_confirmed" => "member.confirmed",
            "group_member_removed" => "member.removed",
            "group_left" => "member.left",
            "group_role_changed" => "member.role_changed",
            "org_vault_created" | "org_share_created" => "vault.created",
            "org_vault_deleted" => "vault.deleted",
            "org_access_changed" => "vault.access_changed",
            "org_vault_rotated" => "vault.rotated",
            "org_policy_changed" => "policy.changed",
            "org_department_created" => "department.created",
            "org_department_deleted" => "department.deleted",
            "org_recovery_approved" => "recovery.approved",
            "org_handover_released" => "vault.handed_over",
            "org_vault_unmanaged" => "vault.unmanaged",
            other => other,
        }
    }

    /// Events as `{ at, action, actor, target, vault, data }`: `data` is the service's `detail`
    /// object, `target` the vault's or department's name for events about one. `next`: pass it as
    /// `before` for older events.
    pub fn activity(mut answer: Value, limit: u32) -> Result<Value, ApiError> {
        let mut events = list(&mut answer, "events")?;
        for e in &mut events {
            let Some(event) = text(e, "event").map(str::to_string) else {
                return Err(unexpected());
            };
            let detail = e
                .as_object_mut()
                .and_then(|o| o.remove("detail"))
                .unwrap_or_default();
            let action = action(&event);
            if action.starts_with("vault.") || action.starts_with("department.") {
                e["target"] = json!(text(&detail, "label").or(text(&detail, "name")));
            }
            e["at"] = e.get("ts").cloned().unwrap_or_default();
            e["action"] = json!(action);
            e["data"] = detail;
        }
        // The service leaves out events of kinds it doesn't show after reading a page, so a page that
        // is a little short can still have older ones behind it.
        let next = events
            .last()
            .filter(|_| events.len() * 2 >= limit.clamp(1, 1000) as usize)
            .and_then(|e| e["at"].as_i64());
        answer["events"] = json!(events);
        answer["next"] = json!(next);
        Ok(answer)
    }

    /// Fills the names of the vaults that events name by id only (`(id, label)` pairs).
    pub fn name_vaults(activity: &mut Value, labels: &[(String, String)]) {
        for e in items(activity, "events") {
            let about = text(e, "action").is_some_and(|a| a.starts_with("vault."));
            if !about || text(e, "target").is_some() {
                continue;
            }
            let label = text(e, "vault")
                .and_then(|v| labels.iter().find(|(id, _)| id == v))
                .map(|(_, label)| label.clone());
            e["target"] = json!(label);
        }
    }

    /// The rows of a dry run (`rows`) or of a sent file (`preview.rows`) with `email` and `state`.
    pub fn bulk_invite(mut answer: Value) -> Value {
        let preview = if answer.get("preview").is_some() {
            &mut answer["preview"]
        } else {
            &mut answer
        };
        for r in items(preview, "rows") {
            let email = r
                .pointer("/invite/email")
                .or_else(|| r.get("input"))
                .cloned()
                .unwrap_or_default();
            let state = match text(r, "problem") {
                None => "invite",
                Some("bad_email") => "invalid_email",
                Some("bad_role") => "invalid",
                Some("already_member") => "exists",
                Some("already_invited") => "invited",
                Some(other) => other,
            }
            .to_string();
            r["email"] = email;
            r["state"] = json!(state);
        }
        answer
    }
}

/// `settings.json` `account_url` overrides it.
pub const DEFAULT_ACCOUNT_URL: &str = "https://account.passyble.com";

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Pinned and unpinned connections offer the post-quantum key exchange first (pass-core's TLS).
    #[cfg(feature = "webdav")]
    #[test]
    fn tls_offers_x25519mlkem768_first() {
        let pin = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        let pinned = pinned::config(&[pin]).unwrap();
        for config in [pinned, pass_core::tls_client_config()] {
            assert_eq!(
                config.crypto_provider().kx_groups[0].name(),
                rustls::NamedGroup::X25519MLKEM768
            );
        }
    }

    /// Answers each request with the next fixed answer and keeps the requests.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub answers: Mutex<Vec<Answer>>,
        pub seen: Mutex<Vec<Request>>,
    }

    impl Fake {
        pub(crate) fn with(answers: Vec<(u16, &str)>) -> Self {
            Self {
                answers: Mutex::new(
                    answers
                        .into_iter()
                        .rev()
                        .map(|(status, body)| Answer {
                            status,
                            error_code: None,
                            body: body.to_string(),
                        })
                        .collect(),
                ),
                seen: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn requests(&self) -> Vec<Request> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Transport for Fake {
        fn send(&self, request: &Request) -> Result<Answer, ApiError> {
            self.seen.lock().unwrap().push(request.clone());
            self.answers
                .lock()
                .unwrap()
                .pop()
                .ok_or_else(|| ApiError::Network("offline".into()))
        }
    }

    #[test]
    fn an_older_service_gets_the_classic_keys_once_and_the_new_part_when_it_is_updated() {
        let keys = pass_core::UserKeyset::generate("bob").unwrap().public_keys();
        const OLD: &str = r#"{ "service": "x", "version": "0.1.4" }"#;
        const NEW: &str = r#"{ "version": "0.2.0", "features": { "kem_keys": true } }"#;
        let sent = |fake: &Fake| -> Vec<pass_core::PublicKeys> {
            fake.requests()
                .iter()
                .filter_map(|r| r.body.as_ref())
                .map(|(_, b)| serde_json::from_slice(b).unwrap())
                .collect()
        };
        type Publish = fn(&Fake, &pass_core::PublicKeys, bool) -> Result<bool, ApiError>;
        let to_server: Publish = |f, k, c| ServerApi::new("https://s", "bob", "t", &[], f).publish(k, c);
        let to_account: Publish = |f, k, c| AccountApi::new("https://a", "t", f).publish(k, c);
        for (publish, info) in [(to_server, "https://s/api/v1/info"), (to_account, "https://a/v1/info")] {
            for (status, old) in [(200, OLD), (200, r#"{ "features": { "roles": true } }"#), (404, "")] {
                let fake = Fake::with(vec![(status, old), (200, "{}"), (status, old), (200, NEW), (200, "{}")]);
                assert!(!publish(&fake, &keys, false).unwrap());
                let classic = sent(&fake);
                assert_eq!(classic.len(), 1);
                assert!(classic[0].verify().is_ok() && classic[0].fingerprint() == keys.fingerprint());
                // An unknown field would be refused.
                let body = fake.requests()[1].body.clone().unwrap().1;
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert!(body.get("kem_pub").is_none() && body.get("sig2").is_none(), "{body}");
                assert!(!publish(&fake, &keys, true).unwrap());
                assert_eq!(sent(&fake).len(), 1, "it has them");
                assert!(publish(&fake, &keys, true).unwrap());
                assert_eq!(sent(&fake)[1], keys);
                assert_eq!(fake.requests()[0].url, info);
            }
            // No answer says nothing about the service: neither set is sent.
            const PORTAL: &str = "<html>Sign in to the network</html>";
            for (status, no_answer) in [(503, ""), (200, PORTAL), (200, ""), (200, "[]"), (200, "\"ok\""), (200, r#"{"ok":true}"#), (200, r#"{"features":1}"#)] {
                let fake = Fake::with(vec![(status, no_answer), (200, "{}")]);
                assert!(publish(&fake, &keys, false).is_err(), "{no_answer}");
                assert!(sent(&fake).is_empty(), "{no_answer}");
            }
        }
    }

    const WHOAMI: &str = r#"{ "user": "bob", "device_id": "d_1", "vaults": [
        { "vault": "bob/personal", "path": "/dav/bob/personal.vault", "owner": "bob",
          "role": "owner", "shared": false, "kind": null, "writable": true, "manage": true },
        { "vault": "o-acme/eng", "path": "/dav/o-acme/eng.vault", "owner": "o-acme",
          "role": "view", "shared": true, "kind": "department", "writable": false, "manage": false,
          "group": "eng", "waiting_for_confirmation": true, "to_confirm": 0, "later_field": 1 } ],
      "vault_path": "/dav/bob/personal.vault", "vault_exists": true,
      "cloud": { "state": "active", "quota_bytes": 1073741824, "org": "o-acme" },
      "policies": [ { "org": "o-acme", "policy": { "min_password_score": 3 } } ] }"#;

    #[test]
    fn whoami_is_read_with_basic_auth_and_pins() {
        let fake = Fake::with(vec![(200, WHOAMI)]);
        let pins = vec!["sha256:abc".to_string()];
        let api = ServerApi::new("https://pass.example.com:8443/", "bob", "tok", &pins, &fake);
        let who = api.whoami().unwrap();
        assert_eq!(who.user, "bob");
        assert_eq!(who.vaults.len(), 2);
        let eng = &who.vaults[1];
        assert!(eng.shared && !eng.writable && eng.waiting_for_confirmation);
        assert_eq!(eng.kind.as_deref(), Some("department"));
        assert_eq!(who.cloud.as_ref().unwrap().org.as_deref(), Some("o-acme"));
        assert_eq!(who.policies[0].policy["min_password_score"], 3);
        let req = &fake.requests()[0];
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://pass.example.com:8443/api/v1/whoami");
        assert_eq!(req.pins, pins);
        // base64("bob:tok")
        assert_eq!(
            req.auth.as_deref().map(String::as_str),
            Some("Basic Ym9iOnRvaw==")
        );
    }

    #[test]
    fn server_requests_are_built_with_encoded_paths() {
        let fake = Fake::with(vec![(204, ""), (200, "{}")]);
        let api = ServerApi::new("https://h", "alice", "t", &[], &fake);
        api.remove_member("alice/family vault", "bob").unwrap();
        api.notifications(-5).unwrap();
        let r = fake.requests();
        assert_eq!(r[0].method, "DELETE");
        assert_eq!(
            r[0].url,
            "https://h/api/v1/vaults/alice/family%20vault/members/bob"
        );
        assert_eq!(r[1].url, "https://h/api/v1/notifications?since=0");
    }

    #[test]
    fn errors_carry_the_code_from_the_header_or_the_body() {
        let text = Answer {
            status: 403,
            error_code: Some("read_only_member".into()),
            body: "Dieses Mitglied darf nicht hochladen".into(),
        };
        let e = parse_answer(&text).unwrap_err();
        assert_eq!(e.code(), "read_only_member");
        assert_eq!(e.status(), 403);
        assert_eq!(
            e.message(),
            crate::i18n::tr!("errors.teams_read_only_member")
        );
        let json = Answer {
            status: 409,
            error_code: None,
            body: r#"{"error":"vault_exists","message":"That vault is already registered."}"#
                .into(),
        };
        let e = parse_answer(&json).unwrap_err();
        assert_eq!(e.code(), "vault_exists");
        assert_eq!(e.message(), "That vault is already registered.");
        let auth = Answer {
            status: 401,
            error_code: Some("invalid_token".into()),
            body: String::new(),
        };
        assert!(parse_answer(&auth).unwrap_err().is_auth());
        assert_eq!(
            parse_answer(&Answer {
                status: 204,
                ..Answer::default()
            }),
            Ok(Value::Null)
        );
        // Its own trouble has whose side it is on, never a proxy's page or a number; a 503 that explains itself is kept.
        let down = |body: &str, code: Option<&str>| Answer { status: 503, error_code: code.map(str::to_string), body: body.into() };
        let ours = parse_answer(&down("<html>503 Service Unavailable</html>", None)).unwrap_err();
        assert_eq!(ours.message(), crate::i18n::tr!("errors.our_service_problem"));
        let nas = Asked::of("https://nas.home/").unwrap();
        let theirs = parse_answer_of(&down("Service Unavailable", Some("internal_error")), &nas).unwrap_err();
        assert_eq!(theirs.message(), crate::i18n::tr!("errors.server_problem_host", host = "nas.home"));
        let said = parse_answer_of(&down("Read-only until 10:00.", Some("maintenance")), &nas).unwrap_err();
        assert_eq!(said.message(), "Read-only until 10:00.");
        let unread = Answer { status: 200, error_code: None, body: "<html>".into() };
        assert_eq!(parse_answer(&unread).unwrap_err().message(), crate::i18n::tr!("errors.teams_unexpected_answer"));
        assert_eq!(
            parse_answer_of(&unread, &nas).unwrap_err().message(),
            crate::i18n::tr!("errors.server_answer_host", host = "nas.home")
        );
        // A strange code can't inject anything into a text.
        let odd = Answer {
            status: 400,
            error_code: Some("Bad<Code> \n".into()),
            body: String::new(),
        };
        assert_eq!(parse_answer(&odd).unwrap_err().code(), "badcode");
        // The plan's vault limit: its number when the service sends it, plain words without.
        let with = Answer {
            status: 403,
            error_code: Some("vault_limit".into()),
            body: r#"{"error":"vault_limit","message":"x","limit":10,"scope":"shared"}"#.into(),
        };
        let e = parse_answer(&with).unwrap_err();
        assert_eq!(e.code(), "vault_limit");
        assert!(e.message().contains("up to 10 shared vaults"), "{}", e.message());
        let without = Answer {
            status: 403,
            error_code: Some("vault_limit".into()),
            body: "Too many vaults".into(),
        };
        let m = parse_answer(&without).unwrap_err().message();
        assert!(m.contains("hosts no more vaults"), "{m}");
        assert!(!m.contains("Too many"), "{m}");
    }

    /// As the service sends it for a Team nobody named, and for every Family. `null` in one field dropped the whole
    /// answer, and the app showed no Team at all.
    #[test]
    fn a_team_without_a_name_is_still_a_team() {
        let orgs = r#"{ "organisations": [ { "id": "grp_1", "kind": "team", "name": null, "role": "owner",
            "policy": {}, "policy_settings": { "max_auto_lock_minutes": null }, "sharing_blocked": false,
            "sign_in_ok": true, "sso": { "protocol": null, "ready": false }, "keys": "none" } ], "sharing_keys": null }"#;
        let invites = r#"{ "invites": [
            { "member_id": "gm_1", "group": "grp_1", "kind": "team", "name": null, "invited_by": "ann@example.com",
              "role": "member", "expires_at": 5, "admin_recovery_required": false },
            { "member_id": "gm_2", "group": "grp_2", "kind": "family", "name": "Home", "role": "member" } ] }"#;
        let fake = Fake::with(vec![(200, orgs), (200, invites), (200, "{}")]);
        let api = AccountApi::new("https://a", "t", &fake);
        let o = api.orgs().unwrap().organisations;
        assert_eq!((o[0].id.as_str(), o[0].name.as_str(), o[0].sign_in_ok), ("grp_1", "", true));
        // The names the window reads beside the service's own.
        let i = api.my_invites().unwrap();
        assert_eq!(i["invites"][0]["org"], "grp_1");
        assert_eq!(i["invites"][0]["invite_id"], "gm_1");
        assert_eq!(i["invites"][0]["org_name"], crate::i18n::tr!("teams.kind_team"));
        assert_eq!(i["invites"][1]["org_name"], "Home");
        assert!(api.my_invites().is_err(), "no list is no answer, not no invitation");
    }

    #[test]
    fn a_refusal_without_a_code_is_not_shown_as_it_came() {
        let raw = "Failed to deserialize the JSON body into the target type: missing field `x`";
        let fake = Fake::with(vec![(422, raw)]);
        let e = AccountApi::new("https://a", "t", &fake).orgs().unwrap_err();
        assert!(!e.message().contains("deserialize"), "{}", e.message());
    }

    #[test]
    fn account_requests_use_the_bearer_token() {
        let orgs = r#"{ "organisations": [ { "id": "g1", "kind": "team", "name": "Acme",
            "role": "admin", "policy": { "min_password_score": 2, "share_outside": false },
            "sign_in_ok": true, "keys": "confirmed" } ], "sharing_keys": null }"#;
        let fake = Fake::with(vec![
            (200, orgs),
            (204, ""),
            (200, r#"{"fingerprint":"F","replaced":false}"#),
        ]);
        let api = AccountApi::new("https://account.example.com/", "pat_x", &fake);
        let o = api.orgs().unwrap();
        assert_eq!(o.organisations[0].kind, "team");
        assert_eq!(o.organisations[0].policy["share_outside"], false);
        api.confirm("g1", "acc_2", "FP").unwrap();
        let keys = pass_core::PublicKeys {
            account: "acc_1".into(),
            enc_pub: "e".into(),
            sig_pub: "s".into(),
            created_at: 5,
            sig: "g".into(),
            kem_pub: None,
            sig2: None,
        };
        api.put_keys(&keys).unwrap();
        let r = fake.requests();
        assert_eq!(r[0].url, "https://account.example.com/v1/orgs");
        assert_eq!(
            r[0].auth.as_deref().map(String::as_str),
            Some("Bearer pat_x")
        );
        assert_eq!(
            r[1].url,
            "https://account.example.com/v1/orgs/g1/confirmations"
        );
        assert_eq!(
            r[1].json(),
            json!({ "account_id": "acc_2", "fingerprint": "FP" })
        );
        assert_eq!(r[2].method, "PUT");
        assert_eq!(r[2].json()["account"], "acc_1");
        assert_eq!(r[2].json()["created_at"], 5);
    }

    #[test]
    fn a_team_invitation_with_a_role_or_departments_goes_through_the_bulk_route() {
        let fake = Fake::with(vec![(200, r#"{"preview":{},"invited":1}"#)]);
        let api = AccountApi::new("https://a", "t", &fake);
        let answer = api
            .invite(
                "g1",
                "dana@example.com",
                "member",
                &["Sales, EU".into()],
                true,
            )
            .unwrap();
        assert_eq!(answer["invited"], 1);
        let r = fake.requests();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].url, "https://a/v1/orgs/g1/invites/bulk");
        assert_eq!(
            r[0].json(),
            json!({ "csv": "dana@example.com,member,Sales EU", "dry_run": false })
        );
        // A plain member (and any Family invitation): `POST .../invites { email }`.
        let fake = Fake::with(vec![(201, r#"{"member_id":"m1"}"#)]);
        let api = AccountApi::new("https://a", "t", &fake);
        api.invite("g2", "x@example.com", "member", &[], false)
            .unwrap();
        let r = fake.requests();
        assert_eq!(r[0].url, "https://a/v1/orgs/g2/invites");
        assert_eq!(r[0].json(), json!({ "email": "x@example.com" }));
    }

    /// Answers as the account service serialises them (its `VaultView`, `MemberView`, `Department`,
    /// `OrgEvent`, `BulkPreview` and `overview`), field for field.
    pub(crate) const VAULTS: &str = r#"{ "vaults": [
        { "id": "shv_eng", "vault_id": "3f1c", "label": "Engineering", "kind": "department",
          "role": "manage", "owner": "o-acme", "server_name": "v-eng",
          "vault_path": "/dav/o-acme/v-eng.vault", "needs_rotation": true,
          "access_version": "qLv0mJ3n2kT8xYcR",
          "grants": [ { "account": "acc_alice", "role": "manage" },
                      { "department": "dep_eng", "role": "edit" },
                      { "everyone": true, "role": "fill" } ],
          "people": [
            { "account_id": "acc_alice", "email": "alice@example.com", "role": "manage", "keys": "confirmed" },
            { "account_id": "acc_bob", "email": "bob@example.com", "role": "edit", "keys": "pending" } ] },
        { "id": "shv_ops", "vault_id": "77aa", "label": "Ops", "kind": "department", "role": "view",
          "owner": "o-acme", "server_name": "v-ops", "vault_path": "/dav/o-acme/v-ops.vault",
          "needs_rotation": false, "grants": null, "people": null } ] }"#;

    pub(crate) const MEMBERS: &str = r#"{ "members": [
        { "member_id": "gm_1", "account_id": "acc_alice", "email": "alice@example.com", "role": "owner",
          "status": "active", "invite_expires_at": null, "joined_at": 1, "keys": "confirmed",
          "fingerprint": "AAAA", "departments": ["dep_eng"], "password_mode": null, "second_password": false },
        { "member_id": "gm_2", "account_id": "acc_bob", "email": "bob@example.com", "role": "member",
          "status": "active", "invite_expires_at": null, "joined_at": 2, "keys": "pending",
          "fingerprint": "BBBB", "departments": [], "password_mode": "one_password", "second_password": false },
        { "member_id": "gm_3", "account_id": "acc_carol", "email": "carol@example.com", "role": "member",
          "status": "active", "invite_expires_at": null, "joined_at": 3, "keys": "none",
          "fingerprint": null, "departments": [], "password_mode": null, "second_password": false },
        { "member_id": "gm_4", "account_id": null, "email": "dan@example.com", "role": "admin",
          "status": "invited", "invite_expires_at": 99, "joined_at": null, "keys": "none",
          "fingerprint": null, "departments": [], "password_mode": null, "second_password": false } ] }"#;

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn the_services_vaults_are_read_with_their_access() {
        let fake = Fake::with(vec![(200, VAULTS)]);
        let vaults = AccountApi::new("https://a", "t", &fake).vaults("g1").unwrap();
        assert_eq!(vaults[0]["access"], vaults[0]["grants"]);
        assert_eq!(vaults[0]["access"].as_array().unwrap().len(), 3);
        assert_eq!(vaults[0]["people"][1]["role"], "edit");
        // A vault this account doesn't manage comes without lists: not known, never "nobody".
        assert_eq!(vaults[1]["access"], Value::Null);
        assert_eq!(vaults[1]["people"], Value::Null);
    }

    /// The version of the list a change was made from goes to the page and back, and a refusal reads
    /// as the text the access dialog knows it by.
    #[test]
    fn an_access_change_names_the_list_it_was_made_from() {
        const CHANGED: &str = r#"{"error":"access_changed","message":"Jemand anderes war schneller."}"#;
        let fake = Fake::with(vec![(200, VAULTS), (409, CHANGED), (204, ""), (204, "")]);
        let api = AccountApi::new("https://a", "t", &fake);
        let vaults = api.vaults("g1").unwrap();
        let version = vaults[0]["access_version"].as_str();
        assert_eq!(version, Some("qLv0mJ3n2kT8xYcR"));
        assert_eq!(vaults[1].get("access_version"), None);
        let access = [json!({ "everyone": true, "role": "view" })];
        let e = api.set_access("g1", "shv_eng", &access, version).unwrap_err();
        assert_eq!((e.status(), e.code()), (409, "access_changed"));
        assert_eq!(e.message(), crate::i18n::tr!("errors.teams_access_changed"));
        // A service without versions: the same request as before.
        api.set_access("g1", "shv_eng", &access, None).unwrap();
        api.set_access("g1", "shv_eng", &access, Some("")).unwrap();
        let r = fake.requests();
        assert_eq!(r[1].method, "PUT");
        assert_eq!(r[1].url, "https://a/v1/orgs/g1/vaults/shv_eng/access");
        assert_eq!(
            r[1].json(),
            json!({ "access": access, "access_version": "qLv0mJ3n2kT8xYcR" })
        );
        assert_eq!(r[2].json(), json!({ "access": access }));
        assert_eq!(r[3].json(), json!({ "access": access }));
    }

    #[test]
    fn half_an_access_list_is_no_access_list() {
        for bad in [
            json!({ "account": "acc_bob", "role": "owner" }),
            json!({ "group": "x", "role": "edit" }),
            json!({ "account": "acc_bob", "everyone": true, "role": "edit" }),
            json!("acc_bob"),
        ] {
            let mut answer = parsed(VAULTS);
            answer["vaults"][0]["grants"][1] = bad;
            assert_eq!(answers::vaults(answer).unwrap()[0]["access"], Value::Null);
        }
        let mut answer = parsed(VAULTS);
        answer["vaults"][0]["people"][1]["role"] = json!("later_role");
        assert_eq!(answers::vaults(answer).unwrap()[0]["people"], Value::Null);
        // Without the list itself, or an id, the whole answer is refused.
        assert!(answers::vaults(json!({})).is_err());
        assert!(answers::vaults(Value::Null).is_err());
        assert!(answers::vaults(json!({ "vaults": [ { "vault_id": "3f1c" } ] })).is_err());
    }

    #[test]
    fn the_services_members_and_invitations_are_told_apart() {
        let fake = Fake::with(vec![(200, MEMBERS)]);
        let m = AccountApi::new("https://a", "t", &fake).members("g1").unwrap();
        let members = m["members"].as_array().unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(
            members[0]["keys"],
            json!({ "state": "confirmed", "published": true, "confirmed": true, "fingerprint": "AAAA" })
        );
        assert_eq!(members[1]["keys"]["confirmed"], false);
        assert_eq!(members[1]["keys"]["published"], true);
        assert_eq!(members[2]["keys"]["published"], false);
        assert_eq!(m["invites"][0]["invite_id"], "gm_4");
        assert_eq!(m["invites"][0]["email"], "dan@example.com");
        assert!(answers::members(json!({ "people": [] })).is_err());
        // The directory other members get has no status and no departments.
        let directory = answers::members(json!({ "members": [
            { "account_id": "acc_bob", "email": "b@example.com", "role": "member",
              "fingerprint": "BBBB", "keys": "confirmed" } ] }))
        .unwrap();
        assert_eq!(directory["members"][0]["keys"]["confirmed"], true);
    }

    #[test]
    fn the_services_departments_are_a_list() {
        let fake = Fake::with(vec![(
            200,
            r#"{ "departments": [ { "id": "dep_eng", "name": "Eng", "members": ["acc_bob"] } ] }"#,
        )]);
        let d = AccountApi::new("https://a", "t", &fake).departments("g1").unwrap();
        assert_eq!(d[0]["name"], "Eng");
        assert!(answers::departments(json!([])).is_err());
    }

    #[test]
    fn the_services_overview_carries_access_and_transfers() {
        let mut answer = parsed(VAULTS);
        answer["suggested_vaults"] = json!([ { "label": "Family", "kind": "department",
            "grants": [ { "everyone": true, "role": "edit" } ] } ]);
        answer["transfers"] = json!([ { "id": "trf_1", "vault": "shv_eng", "label": "Engineering",
            "role": "manage", "from_email": "eve@example.com", "created_at": 1 } ]);
        let o = answers::overview(answer).unwrap();
        assert_eq!(o["vaults"][0]["access"].as_array().unwrap().len(), 3);
        assert_eq!(o["suggested_vaults"][0]["access"][0]["everyone"], true);
        assert_eq!(o["transfers"][0]["title"], "Engineering");
        assert_eq!(o["transfers"][0]["from"], "eve@example.com");
        assert!(answers::overview(json!({ "id": "g1" })).is_err());
    }

    #[test]
    fn the_services_activity_gets_actions_times_and_older_pages() {
        let events = r#"{ "events": [
            { "ts": 30, "event": "org_vault_created", "category": "vaults", "actor": "alice@example.com",
              "target": null, "vault": "shv_eng",
              "detail": { "vault": "shv_eng", "label": "Engineering", "kind": "department" } },
            { "ts": 20, "event": "org_access_changed", "category": "access", "actor": "alice@example.com",
              "target": null, "vault": "shv_eng", "detail": { "vault": "shv_eng", "lost": ["acc_eve"] } },
            { "ts": 10, "event": "group_member_removed", "category": "membership",
              "actor": "alice@example.com", "target": "eve@example.com", "vault": null,
              "detail": { "member": "gm_9" } } ] }"#;
        let fake = Fake::with(vec![(200, events), (200, events)]);
        let api = AccountApi::new("https://a", "t", &fake);
        let mut a = api.activity("g1", 100, None).unwrap();
        answers::name_vaults(&mut a, &[("shv_eng".into(), "Engineering".into())]);
        let row = |i: usize, name: &str| a["events"][i][name].clone();
        assert_eq!((row(0, "at"), row(0, "action")), (json!(30), json!("vault.created")));
        assert_eq!(row(0, "target"), "Engineering");
        assert_eq!(row(1, "action"), "vault.access_changed");
        assert_eq!(row(1, "target"), "Engineering");
        assert_eq!(row(2, "action"), "member.removed");
        assert_eq!(row(2, "target"), "eve@example.com");
        // No object where the window shows a sentence.
        assert!(a["events"][0].get("detail").is_none());
        assert_eq!(a["next"], Value::Null, "a short page is the last one");
        assert_eq!(api.activity("g1", 4, None).unwrap()["next"], 10);
        assert!(answers::activity(json!({}), 100).is_err());
    }

    #[test]
    fn the_services_csv_check_says_what_happens_to_each_line() {
        let rows = r#"{ "rows": [
            { "line": 1, "input": "Kim@example.com",
              "invite": { "line": 1, "email": "kim@example.com", "role": "member", "departments": [] },
              "problem": null },
            { "line": 2, "input": "nobody", "invite": null, "problem": "bad_email" },
            { "line": 3, "input": "bob@example.com", "invite": null, "problem": "already_member" },
            { "line": 4, "input": "dan@example.com", "invite": null, "problem": "already_invited" } ],
            "valid": 1, "used": 3, "cap": 5, "seats_short": 0 }"#;
        let sent = format!(r#"{{ "preview": {rows}, "invited": 1 }}"#);
        let fake = Fake::with(vec![(200, rows), (200, &sent)]);
        let api = AccountApi::new("https://a", "t", &fake);
        let dry = api.bulk_invite("g1", "x", true).unwrap();
        let states: Vec<&str> = (0..4).map(|i| dry["rows"][i]["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["invite", "invalid_email", "exists", "invited"]);
        assert_eq!(dry["rows"][0]["email"], "kim@example.com");
        assert_eq!(dry["rows"][2]["email"], "bob@example.com");
        let done = api.bulk_invite("g1", "x", false).unwrap();
        assert_eq!(done["invited"], 1);
        assert_eq!(done["preview"]["rows"][2]["state"], "exists");
    }

    #[test]
    fn a_csv_line_cannot_smuggle_more_rows() {
        assert_eq!(
            invite_csv_line("a@b.c\n,evil@x.y", "admin", &["Eng".into(), "Ops|x".into()]),
            "a@b.cevil@x.y,admin,Eng;Opsx"
        );
    }

    #[test]
    fn cloud_device_keeps_its_token_out_of_debug_output() {
        let fake = Fake::with(vec![(
            200,
            r#"{ "server_url": "https://cloud.passyble.com", "user": "u-abc", "token": "pst_secret",
                 "device_id": "d_9", "vault_path": "/dav/u-abc/personal.vault",
                 "shared": [ { "org": "g1", "id": "v1", "vault_id": "uuid-1", "label": "Engineering",
                   "kind": "department", "role": "edit", "owner": "o-acme",
                   "vault_path": "/dav/o-acme/v-1.vault" } ] }"#,
        )]);
        let api = AccountApi::new("https://a", "t", &fake);
        let Ok(device) = api.cloud_device_or_approval("Laptop") else {
            panic!("no device");
        };
        assert_eq!(device.token.as_str(), "pst_secret");
        assert_eq!(device.shared[0].label, "Engineering");
        assert!(!format!("{device:?}").contains("pst_secret"));
        assert_eq!(
            fake.requests()[0].json(),
            json!({ "device_name": "Laptop" })
        );
    }

    #[test]
    fn activity_paging_and_the_member_routes() {
        let fake = Fake::with(vec![
            (200, r#"{"events":[]}"#),
            (200, "{}"),
            (204, ""),
            (204, ""),
            (201, r#"{"member_id":"m1"}"#),
            (200, "{}"),
        ]);
        let api = AccountApi::new("https://a", "t", &fake);
        api.activity("g1", 5000, Some(17)).unwrap();
        api.emergency_answer("gr 1", false).unwrap();
        api.leave_vault("g1", "v 1").unwrap();
        api.leave_org("g1").unwrap();
        api.invite("g1", "kim@example.com", "member", &[], true)
            .unwrap();
        api.invite("g1", "ada@example.com", "admin", &[], true)
            .unwrap();
        let r = fake.requests();
        assert_eq!(
            r[0].url,
            "https://a/v1/orgs/g1/activity?limit=1000&before=17"
        );
        assert_eq!(r[1].url, "https://a/v1/emergency/gr%201/refuse");
        assert_eq!(r[2].url, "https://a/v1/orgs/g1/vaults/v%201/leave");
        assert_eq!(r[3].url, "https://a/v1/orgs/g1/leave");
        assert_eq!(r[4].url, "https://a/v1/orgs/g1/invites");
        assert_eq!(r[4].json(), json!({ "email": "kim@example.com" }));
        // An admin invitation (a role the single route can't set) goes through the bulk route.
        assert_eq!(r[5].url, "https://a/v1/orgs/g1/invites/bulk");
    }

    #[test]
    fn role_and_offboard_routes_use_the_member_id() {
        let fake = Fake::with(vec![(204, ""), (200, r#"{"offboarding":"off_1"}"#)]);
        let api = AccountApi::new("https://a", "t", &fake);
        api.set_role("g1", "gm_7", "admin").unwrap();
        api.offboard("g1", "gm_7", Some("acc_2"), false).unwrap();
        let r = fake.requests();
        assert_eq!(r[0].method, "PATCH");
        assert_eq!(r[0].url, "https://a/v1/orgs/g1/members/gm_7");
        assert_eq!(r[0].json(), json!({ "role": "admin" }));
        assert_eq!(r[1].method, "POST");
        assert_eq!(r[1].url, "https://a/v1/orgs/g1/members/gm_7/offboard");
        assert_eq!(r[1].json(), json!({ "transfer_to": "acc_2" }));
    }

    #[test]
    fn admin_changes_that_need_a_fresh_sign_in_say_so() {
        const STALE: &str = r#"{"error":"reauth_required","message":"Sign in again."}"#;
        let fake = Fake::with(vec![(403, STALE); 14]);
        let api = AccountApi::new("https://a", "t", &fake);
        let refused = [
            api.create_department("g1", "Eng"),
            api.rename_department("g1", "d1", "Ops"),
            api.delete_department("g1", "d1"),
            api.department_member("g1", "d1", "acc_1", true),
            api.department_member("g1", "d1", "acc_1", false),
            api.delete_vault("g1", "v1"),
            api.set_access("g1", "v1", &[json!({ "everyone": true, "role": "view" })], None),
            api.set_policies("g1", &json!({ "min_password_score": 3 })),
            api.set_member_password_mode("g1", "gm_1", Some("one_password")),
            api.offboard("g1", "gm_1", None, true),
            api.bulk_invite("g1", "a@example.com", true),
            api.bulk_invite("g1", "a@example.com", false),
            api.invite("g1", "a@example.com", "member", &[], false),
            api.set_role("g1", "gm_1", "admin"),
        ];
        for (i, r) in refused.into_iter().enumerate() {
            let e = r.expect_err("refused");
            assert_eq!(e.code(), "reauth_required", "request {i}");
            assert_eq!(e.status(), 403);
            assert_eq!(
                e.message(),
                crate::i18n::tr!("errors.teams_reauth_required"),
                "request {i} shows the same sign-in-again text as the member routes"
            );
        }
        assert_eq!(fake.requests().len(), 14);
    }

    #[test]
    fn the_password_mode_routes() {
        let fake = Fake::with(vec![
            (200, r#"{"mode":"one_password","effective":"one_password"}"#),
            (200, r#"{"mode":null,"effective":"choice"}"#),
            (204, ""),
        ]);
        let api = AccountApi::new("https://a", "t", &fake);
        let set = api
            .set_member_password_mode("g1", "gm_1", Some("one_password"))
            .unwrap();
        assert_eq!(set["effective"], "one_password");
        api.set_member_password_mode("g1", "gm_1", None).unwrap();
        assert_eq!(api.report_second_password(true).unwrap(), Value::Null);
        let r = fake.requests();
        assert_eq!(r[0].method, "PUT");
        assert_eq!(r[0].url, "https://a/v1/orgs/g1/members/gm_1/password-mode");
        assert_eq!(r[0].json(), json!({ "mode": "one_password" }));
        assert_eq!(r[1].json(), json!({ "mode": null }));
        assert_eq!(r[2].url, "https://a/v1/me/second-password");
        assert_eq!(r[2].json(), json!({ "second_password": true }));
        let orgs: Orgs = serde_json::from_value(json!({ "organisations": [
            { "id": "g1", "kind": "team", "policy": { "password_mode": "second_password" },
              "sharing_blocked": true },
            { "id": "g2", "kind": "family" },
        ] }))
        .unwrap();
        assert!(orgs.organisations[0].sharing_blocked);
        assert!(!orgs.organisations[1].sharing_blocked, "older services leave it out");
    }

    #[test]
    fn a_device_waiting_for_approval_is_told_apart() {
        let fake = Fake {
            answers: Mutex::new(vec![Answer {
                status: 403,
                error_code: Some("device_approval_required".into()),
                body: r#"{"error":"device_approval_required","message":"","approval":{"id":"da_1","status":"pending"}}"#.into(),
            }]),
            ..Default::default()
        };
        let api = AccountApi::new("https://a", "t", &fake);
        match api.cloud_device_or_approval("Laptop") {
            Err(Ok(approval)) => assert_eq!(approval["id"], "da_1"),
            other => panic!("{:?}", other.map(|_| ()).map_err(|e| e.map(|_| ()))),
        }
    }

    #[test]
    fn a_send_carries_the_cores_metadata_as_is() {
        let fake = Fake::with(vec![(
            201,
            r#"{"id":"s1","link_base":"https://account.passyble.com/send/"}"#,
        )]);
        let api = AccountApi::new("https://a", "t", &fake);
        let sealed = pass_core::SealedSend {
            ciphertext: vec![1, 2, 3],
            meta: r#"{"v":1}"#.into(),
            key: "k".into(),
            password_auth: None,
        };
        api.send_create(&sealed).unwrap();
        let body = fake.requests()[0].json();
        assert_eq!(body["meta"], r#"{"v":1}"#);
        assert_eq!(body["ciphertext"], "AQID");
        assert!(body.get("password_auth").is_none());
    }

    #[test]
    fn the_request_debug_output_has_no_credentials() {
        let api_fake = Fake::default();
        let api = ServerApi::new("https://h", "bob", "very-secret", &[], &api_fake);
        let request = api.request("GET", "/api/v1/whoami", None);
        assert!(!format!("{request:?}").contains("very-secret"));
        assert!(!format!("{request:?}").contains("Basic"));
    }
}
