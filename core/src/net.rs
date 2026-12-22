//! The TLS configuration of every HTTPS connection, and network failures in plain words for the
//! user: what went wrong and what to do, never the library's or the server's own text. Unreachable
//! servers use the `pinning.cant_connect` text.

use std::error::Error as StdError;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::CertificateError;

use crate::i18n::tr;
use crate::PassError;

/// The crypto of every TLS connection the core and the desktop app make: aws-lc-rs, offering the
/// hybrid post-quantum key exchange X25519MLKEM768 (ML-KEM-768 together with X25519) first, so a
/// recorded session can't be decrypted later with a quantum computer. Servers that don't know it
/// get plain X25519, P-256 or P-384. The rest is aws-lc-rs' default: TLS 1.3 and 1.2 AEAD suites,
/// and verification of servers' ECDSA, Ed25519 and RSA certificates (verifying only: Passyble keeps
/// no RSA key of its own).
pub fn tls_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
            Arc::new(CryptoProvider {
                kx_groups: vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1],
                ..aws_lc_rs::default_provider()
            })
        })
        .clone()
}

/// The client configuration of HTTPS connections to public servers: [`tls_provider`], TLS 1.3 and
/// 1.2, and the web PKI roots ureq trusted by default (Mozilla's list, `webpki-roots`). Pinned
/// Passyble Server and WebDAV connections use `pinning::PinVerifier::client_config` instead.
pub fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let config = rustls::ClientConfig::builder_with_provider(tls_provider())
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs supports TLS 1.3 and 1.2")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// A ureq agent builder on [`tls_client_config`]. Every agent starts here: ureq is built without
/// its own TLS (whose rustls setup is fixed to ring, without the post-quantum key exchange), so an
/// agent without this connector can't make HTTPS requests at all.
pub(crate) fn agent_builder() -> ureq::AgentBuilder {
    crate::host_lock::slow_work();
    ureq::AgentBuilder::new().tls_connector(ureq_tls(tls_client_config()))
}

/// How long requests may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// A request with a short answer, from start to end.
    pub answer: Duration,
    /// A file or vault on its way, up or down: this long without any data ends it. In all it may
    /// take as long as the link needs ([`Paced`]). Passyble Server waits 45 s for data.
    pub no_data: Duration,
}

/// [`Limits::no_data`], for [`transfers`].
pub const NO_DATA: Duration = Duration::from_secs(60);

const LIMITS: Limits = Limits {
    answer: Duration::from_secs(60),
    no_data: NO_DATA,
};

#[cfg(test)]
thread_local! {
    static TEST_LIMITS: std::cell::Cell<Option<Limits>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with other limits for the requests this thread makes, so a test needn't wait minutes.
#[cfg(test)]
pub(crate) fn with_limits<R>(limits: Limits, f: impl FnOnce() -> R) -> R {
    let before = TEST_LIMITS.replace(Some(limits));
    let result = f();
    TEST_LIMITS.set(before);
    result
}

fn limits() -> Limits {
    #[cfg(test)]
    if let Some(limits) = TEST_LIMITS.get() {
        return limits;
    }
    LIMITS
}

/// `builder` for requests with a short answer: 10 s to connect, a minute in all.
pub(crate) fn for_answers(builder: ureq::AgentBuilder) -> ureq::AgentBuilder {
    builder
        .timeout_connect(Duration::from_secs(10))
        .timeout(limits().answer)
}

/// [`transfers`] with this process' limits.
pub(crate) fn for_transfers(builder: ureq::AgentBuilder) -> ureq::AgentBuilder {
    transfers(builder, limits().no_data)
}

/// `builder` for files and vaults, up and down: 10 s to connect, then as long as data moves: none
/// for `no_data` ([`NO_DATA`]) ends it. Send with [`send_paced`], read through [`Paced`]. A total limit would cut a 10 MB file off on every link below 1.4 Mbit/s.
/// No connection is used twice: ureq 2 takes the read and write timeouts off one it keeps, so the
/// next request on it could wait for ever.
pub fn transfers(builder: ureq::AgentBuilder, no_data: Duration) -> ureq::AgentBuilder {
    builder
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(no_data)
        .timeout_write(no_data)
        .max_idle_connections(0)
}

/// The body of a file or vault on its way: ends one that only trickles, slower than
/// [`Paced::MIN_RATE`] after the first minute (Passyble Server's rule too), so a sync always ends.
pub struct Paced<R> {
    inner: R,
    started: Instant,
    done: u64,
}

impl<R> Paced<R> {
    const BASE: Duration = Duration::from_secs(60);
    /// Bytes a second.
    const MIN_RATE: u64 = 4 * 1024;

    pub fn new(inner: R) -> Paced<R> {
        Paced {
            inner,
            started: Instant::now(),
            done: 0,
        }
    }

    fn too_slow(done: u64, after: Duration) -> bool {
        after > Self::BASE + Duration::from_secs(done / Self::MIN_RATE)
    }
}

impl<R: std::io::Read> std::io::Read for Paced<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Self::too_slow(self.done, self.started.elapsed()) {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let n = self.inner.read(buf)?;
        self.done += n as u64;
        Ok(n)
    }
}

/// Sends `request` (of an agent [`transfers`]) with `bytes` as its body.
#[allow(clippy::result_large_err)] // ureq's error
pub fn send_paced(
    request: ureq::Request,
    bytes: &[u8],
) -> std::result::Result<ureq::Response, ureq::Error> {
    request
        .set("Content-Length", &bytes.len().to_string())
        .send(Paced::new(bytes))
}

/// ureq 2's TLS through `config` (for `AgentBuilder::tls_connector`): what ureq's own rustls
/// adapter does, on a configuration of the caller's.
pub fn ureq_tls(config: Arc<rustls::ClientConfig>) -> Arc<UreqTls> {
    Arc::new(UreqTls(config))
}

/// See [`ureq_tls`].
pub struct UreqTls(Arc<rustls::ClientConfig>);

impl ureq::TlsConnector for UreqTls {
    fn connect(
        &self,
        dns_name: &str,
        mut io: Box<dyn ureq::ReadWrite>,
    ) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        use std::io::{Error, ErrorKind};
        // An IPv6 address comes in brackets.
        let name = dns_name
            .strip_prefix('[')
            .and_then(|n| n.strip_suffix(']'))
            .unwrap_or(dns_name);
        let server_name = rustls::pki_types::ServerName::try_from(name)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?
            .to_owned();
        let mut conn = rustls::ClientConnection::new(self.0.clone(), server_name)
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        // Handshake errors stay `io::Error`s around the `rustls::Error` (see `tls_error`).
        conn.complete_io(&mut io).map_err(|e| match tls_error(&e) {
            Some(_) => e,
            None => Error::new(e.kind(), HandshakeCutOff(e)),
        })?;
        Ok(Box::new(TlsStream(rustls::StreamOwned::new(conn, io))))
    }
}

/// The connection ended (or timed out) before it was secure: nothing was sent over it yet.
#[derive(Debug)]
struct HandshakeCutOff(std::io::Error);

impl std::fmt::Display for HandshakeCutOff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl StdError for HandshakeCutOff {}

struct TlsStream(rustls::StreamOwned<rustls::ClientConnection, Box<dyn ureq::ReadWrite>>);

impl ureq::ReadWrite for TlsStream {
    fn socket(&self) -> Option<&std::net::TcpStream> {
        self.0.get_ref().socket()
    }
}

impl std::io::Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl std::fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsStream")
    }
}

/// Why a request got no HTTP answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The certificate is from no authority this device trusts (a self-signed Passyble Server
    /// reached without a pin).
    Untrusted,
    /// The certificate has expired or isn't valid yet (or this device's clock is wrong).
    Dates,
    /// The certificate is for another name.
    WrongName,
    /// Another certificate problem (revoked, damaged, unsupported).
    Certificate,
    /// The secure connection failed for another reason (not a TLS server, a protocol error).
    Secure,
    /// No connection: the name doesn't resolve, the connection was refused, timed out or reset.
    Unreachable,
    /// The address can't be used (bad URL, unknown scheme).
    BadAddress,
    /// The server answered something that isn't HTTP as expected (bad status line or header,
    /// redirect loop).
    Unexpected,
}

/// The TLS error inside `err`'s chain of sources, if any (rustls' errors come wrapped in an
/// `io::Error`).
fn tls_error<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    let mut current: Option<&'a (dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            return Some(tls);
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if let Some(tls) = io
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                return Some(tls);
            }
        }
        current = e.source();
    }
    None
}

fn tls_failure(e: &rustls::Error) -> Failure {
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            CertificateError::UnknownIssuer => Failure::Untrusted,
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. } => Failure::Dates,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Failure::WrongName
            }
            _ => Failure::Certificate,
        },
        _ => Failure::Secure,
    }
}

/// What kind of failure `t` is.
pub(crate) fn classify(t: &ureq::Transport) -> Failure {
    if let Some(tls) = tls_error(t) {
        return tls_failure(tls);
    }
    use ureq::ErrorKind as K;
    match t.kind() {
        K::InvalidUrl | K::UnknownScheme | K::InsecureRequestHttpsOnly | K::InvalidProxyUrl => {
            Failure::BadAddress
        }
        K::TooManyRedirects | K::BadStatus | K::BadHeader | K::HTTP => Failure::Unexpected,
        K::Dns | K::ConnectionFailed | K::Io | K::ProxyConnect | K::ProxyUnauthorized => {
            Failure::Unreachable
        }
    }
}

/// Whether `t` means that there is no way to the server at all: the name doesn't resolve, nothing
/// answers, or the connection ends before it is secure. The next request would only wait for the
/// same. A connection lost later (an upload the server cut off) is not that.
pub(crate) fn never_connected(t: &ureq::Transport) -> bool {
    use ureq::ErrorKind as K;
    if classify(t) != Failure::Unreachable {
        return false;
    }
    if matches!(t.kind(), K::Dns | K::ConnectionFailed | K::ProxyConnect) {
        return true;
    }
    let mut current = t.source();
    while let Some(e) = current {
        let inner = e
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref());
        if inner.is_some_and(|i| i.is::<HandshakeCutOff>()) {
            return true;
        }
        current = e.source();
    }
    false
}

/// `host` or `host:port` (a port other than the scheme's default) of a URL.
fn host_of(url: &url::Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// The host to name in a message: the failed request's, else the one of `url`, else `url` itself.
fn host_for(t: &ureq::Transport, url: &str) -> String {
    t.url()
        .and_then(host_of)
        .or_else(|| url::Url::parse(url).ok().as_ref().and_then(host_of))
        .unwrap_or_else(|| url.to_string())
}

/// `{action}: ` + `message`, the shape of the core's network errors.
fn with_action(action: &str, message: String) -> String {
    format!("{action}: {message}")
}

/// A request to `url` that got no HTTP answer, as `Network`. `unexpected` words a server that
/// answered something else than expected.
pub(crate) fn transport_error(
    action: &str,
    t: &ureq::Transport,
    url: &str,
    unexpected: impl FnOnce() -> String,
) -> PassError {
    PassError::Network(match classify(t) {
        Failure::Untrusted => tr!("net.untrusted_certificate", action = action),
        Failure::Dates => tr!("net.certificate_dates", action = action),
        Failure::WrongName => tr!("net.certificate_name", action = action),
        Failure::Certificate => tr!("net.certificate_invalid", action = action),
        Failure::Secure => tr!(
            "net.secure_connection",
            action = action,
            host = host_for(t, url)
        ),
        Failure::Unreachable => {
            with_action(action, tr!("pinning.cant_connect", host = host_for(t, url)))
        }
        Failure::BadAddress => with_action(action, tr!("server.invalid_address")),
        Failure::Unexpected => unexpected(),
    })
}

/// An HTTP error status the caller has no better words for, as `Network` (`{action}: …`): never
/// the status code or the answer's body.
pub(crate) fn status_error(action: &str, code: u16) -> PassError {
    PassError::Network(match code {
        404 | 410 => tr!("net.not_found", action = action),
        413 => tr!("net.too_large", action = action),
        408 | 429 => tr!("net.busy", action = action),
        500..=599 => tr!("net.server_error", action = action),
        _ => tr!("net.refused", action = action),
    })
}

/// An error while reading an answer's body, as `Network`.
pub(crate) fn read_error(
    action: &str,
    e: &std::io::Error,
    unexpected: impl FnOnce() -> String,
) -> PassError {
    PassError::Network(match e.kind() {
        std::io::ErrorKind::InvalidData => unexpected(),
        _ => tr!("net.connection_lost", action = action),
    })
}

/// The generic text for an answer the core can't read.
pub(crate) fn unexpected_answer(action: &str) -> String {
    tr!("net.unexpected_answer", action = action)
}

/// Whether a server's error text can be shown as it is: a short line of plain text (Passyble
/// Server's messages), not an error page, JSON or a long dump.
pub(crate) fn plain_message(text: &str) -> Option<String> {
    let text = text.trim();
    let plain = !text.is_empty()
        && text.chars().count() <= 300
        && !text.starts_with(['<', '{', '['])
        && !text.chars().any(|c| c.is_control() && c != '\t');
    plain.then(|| text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_may_be_slow_but_must_not_trickle() {
        let too_slow = Paced::<()>::too_slow;
        let secs = Duration::from_secs;
        assert!(!too_slow(0, secs(59)));
        assert!(too_slow(0, secs(61)));
        // 10 MB at 64 kbit/s take 22 minutes.
        for minutes in 1..=22 {
            assert!(!too_slow(minutes * 60 * 8_000, secs(minutes * 60)));
        }
        // A byte every 30 seconds.
        assert!(too_slow(10, secs(300)));
    }
    use rustls::NamedGroup;

    /// A server with a self-signed P-256 certificate on aws-lc-rs with `kx_groups`, and a client on
    /// the core's pinned configuration for it, after a handshake in memory.
    fn handshake(
        server_groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    ) -> (rustls::ClientConnection, rustls::ServerConnection) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = CertificateDer::from(generated.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            generated.signing_key.serialize_der(),
        ));
        let mut provider = aws_lc_rs::default_provider();
        if let Some(groups) = server_groups {
            provider.kx_groups = groups;
        }
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let pin = crate::pinning::spki_pin(&cert).unwrap();
        let client_config = crate::pinning::PinVerifier::new(vec![pin])
            .client_config()
            .unwrap();
        let mut client = rustls::ClientConnection::new(
            client_config,
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..10 {
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            let mut rest = &flight[..];
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).unwrap();
            }
            let mut rest = &flight[..];
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return (client, server);
            }
        }
        panic!("the handshake didn't finish");
    }

    #[test]
    fn the_post_quantum_key_exchange_comes_first() {
        let names = |p: &CryptoProvider| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>();
        let expected = [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];
        assert_eq!(names(&tls_provider()), expected);
        assert_eq!(names(tls_client_config().crypto_provider()), expected);
        assert!(!tls_client_config().crypto_provider().cipher_suites.is_empty());
    }

    #[test]
    fn x25519mlkem768_is_negotiated() {
        let (client, server) = handshake(None);
        for group in [
            client.negotiated_key_exchange_group(),
            server.negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
        }
        assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn servers_without_ml_kem_get_x25519() {
        let (client, _) = handshake(Some(vec![aws_lc_rs::kx_group::X25519]));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        let (client, _) = handshake(Some(vec![aws_lc_rs::kx_group::SECP256R1]));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp256r1)
        );
    }

    fn message(e: PassError) -> String {
        match e {
            PassError::Network(m) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn statuses_are_words_not_codes() {
        for code in [
            400, 403, 404, 405, 408, 410, 413, 418, 429, 500, 502, 503, 599,
        ] {
            let m = message(status_error("upload", code));
            assert!(m.starts_with("upload: "), "{m}");
            assert!(!m.contains(&code.to_string()), "{code}: {m}");
            assert!(!m.contains("HTTP"), "{code}: {m}");
        }
        assert!(message(status_error("sync", 500)).contains("Try again later"));
    }

    #[test]
    fn unreachable_servers_name_the_host() {
        // Nothing listens on port 9 of localhost (discard): the connection is refused.
        let err = agent_builder()
            .timeout_connect(std::time::Duration::from_secs(5))
            .build()
            .get("http://127.0.0.1:9/x")
            .call()
            .unwrap_err();
        let ureq::Error::Transport(t) = err else {
            panic!("{err:?}")
        };
        assert_eq!(classify(&t), Failure::Unreachable);
        let m = message(transport_error(
            "sign-in",
            &t,
            "http://127.0.0.1:9",
            String::new,
        ));
        assert!(
            crate::core_message_is(m.clone(), "pinning.cant_connect".into()),
            "{m}"
        );
        assert_eq!(
            crate::core_message_arg(m.clone(), "pinning.cant_connect".into(), "host".into())
                .as_deref(),
            Some("127.0.0.1:9"),
            "{m}"
        );
        assert!(!m.to_ascii_lowercase().contains("os error"), "{m}");
    }

    #[test]
    fn certificate_errors_are_told_apart() {
        let wrap = |c: CertificateError| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(c),
            )
        };
        let of = |e: &std::io::Error| tls_error(e).map(tls_failure);
        assert_eq!(
            of(&wrap(CertificateError::UnknownIssuer)),
            Some(Failure::Untrusted)
        );
        assert_eq!(of(&wrap(CertificateError::Expired)), Some(Failure::Dates));
        assert_eq!(
            of(&wrap(CertificateError::NotValidForName)),
            Some(Failure::WrongName)
        );
        assert_eq!(
            of(&wrap(CertificateError::Revoked)),
            Some(Failure::Certificate)
        );
        assert_eq!(of(&std::io::Error::other("reset")), None);
    }

    #[test]
    fn only_plain_server_texts_are_shown() {
        assert_eq!(
            plain_message(" sign-up is closed \n").as_deref(),
            Some("sign-up is closed")
        );
        assert_eq!(
            plain_message("<html><body>502 Bad Gateway</body></html>"),
            None
        );
        assert_eq!(plain_message("{\"error\":\"x\"}"), None);
        assert_eq!(plain_message("line one\nline two"), None);
        assert_eq!(plain_message(&"x".repeat(301)), None);
        assert_eq!(plain_message("  "), None);
    }
}
