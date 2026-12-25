//! TLS handshake diagnostics.
//!
//! Each probe performs a full TLS handshake to one destination socket address
//! while presenting an explicit Server Name (SNI). Connecting to a specific IP
//! while presenting the hostname as SNI is the recommended pattern, because
//! many servers are virtual-hosted and answer differently per SNI.
//!
//! The module exposes a lower-level `connect` helper (used by the HTTP
//! probes) and a higher-level [`probe`] that records a complete
//! [`TlsObservation`].

use crate::model::tls::{CertificateSummary, TlsObservation};
use crate::model::{FailureKind, ProbeError};
use crate::tcp::classify_io_error;
use crate::text::escape_control_chars;
use crate::time::format_utc;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;

/// ALPN protocols offered for a general TLS observation probe.
pub const ALPN_GENERAL: &[&[u8]] = &[b"h2", b"http/1.1"];
/// ALPN protocols offered when forcing a plain HTTP/1.1 exchange.
pub const ALPN_HTTP1: &[&[u8]] = &[b"http/1.1"];
/// ALPN protocol offered when requesting HTTP/2.
pub const ALPN_H2: &[&[u8]] = &[b"h2"];

/// ALPN protocol identifier for DNS-over-TLS (RFC 7858 / RFC 8310).
pub(crate) const ALPN_DOT: &[&[u8]] = &[b"dot"];

/// ring-backed provider used throughout the crate. rustls 0.23.48 deprecates
/// the helper in favour of a post-quantum-capable provider, but this crate
/// intentionally selects ring (and quinn's rustls-ring integration), so keep
/// the deprecated constructor isolated here.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Shared ring-backed [`rustls::crypto::CryptoProvider`].
static PROVIDER: std::sync::LazyLock<Arc<rustls::crypto::CryptoProvider>> =
    std::sync::LazyLock::new(|| Arc::new(ring_provider()));

pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::clone(&PROVIDER)
}

// Trusted roots, loaded once per process.
static ROOTS: std::sync::LazyLock<rustls::RootCertStore> = std::sync::LazyLock::new(|| {
    // rustls 0.23 requires an explicit provider when multiple provider
    // features are enabled transitively. Install ring once.
    let _ = ring_provider().install_default();
    let mut store = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = store.add(cert);
    }
    store
});

/// Borrow the system trust store loaded once per process.
pub(crate) fn roots_ref() -> &'static rustls::RootCertStore {
    &ROOTS
}

/// Which trust configuration a TLS connection should use.
#[derive(Clone, Copy)]
pub(crate) enum TlsMode<'a> {
    /// Verify the peer against an explicit root store.
    Roots(&'a rustls::RootCertStore),
    /// Skip certificate validation entirely (the `--insecure` CLI flag).
    Insecure,
}

/// Which TLS protocol versions to offer during the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsProtocol {
    /// Offer the rustls defaults (TLS 1.2 and 1.3).
    Auto,
    /// Offer TLS 1.2 only.
    Tls12,
    /// Offer TLS 1.3 only.
    Tls13,
}

/// The rustls protocol-version set for a [`TlsProtocol`] selection.
static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
fn protocol_versions(protocol: TlsProtocol) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match protocol {
        TlsProtocol::Auto => rustls::ALL_VERSIONS,
        TlsProtocol::Tls12 => TLS12_ONLY,
        TlsProtocol::Tls13 => TLS13_ONLY,
    }
}

type ClientConfigKey = (Vec<Vec<u8>>, TlsProtocol, bool);

static CLIENT_CONFIGS: std::sync::LazyLock<std::sync::RwLock<HashMap<ClientConfigKey, Arc<rustls::ClientConfig>>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

fn build_client_config(
    alpn: &[&[u8]],
    roots: Option<&rustls::RootCertStore>,
    protocol: TlsProtocol,
) -> Arc<rustls::ClientConfig> {
    let provider = crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(protocol_versions(protocol))
        .expect("ring supports the selected TLS protocols");
    let mut config = if let Some(roots) = roots {
        builder.with_root_certificates(roots.clone()).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(provider)))
            .with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

fn cached_client_config(alpn: &[&[u8]], protocol: TlsProtocol, insecure: bool) -> Arc<rustls::ClientConfig> {
    let key = (alpn.iter().map(|p| p.to_vec()).collect(), protocol, insecure);
    if let Some(config) = CLIENT_CONFIGS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
    {
        return Arc::clone(config);
    }
    let config = build_client_config(alpn, (!insecure).then(roots_ref), protocol);
    let mut cache = CLIENT_CONFIGS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(cache.entry(key).or_insert(config))
}

/// Build a TLS client configuration offering the given ALPN protocols and
/// trusting `roots` (the default system store is cached per ALPN/protocol).
fn client_config(alpn: &[&[u8]], roots: &rustls::RootCertStore, protocol: TlsProtocol) -> Arc<rustls::ClientConfig> {
    if std::ptr::eq(roots, roots_ref()) {
        cached_client_config(alpn, protocol, false)
    } else {
        build_client_config(alpn, Some(roots), protocol)
    }
}

/// Build a TLS client configuration that skips certificate verification.
///
/// Used only by the explicit `--insecure` CLI flag for probing self-signed or
/// private-PKI endpoints; signatures are still verified, so the wire
/// cryptography is unchanged.
pub(crate) fn insecure_client_config(alpn: &[&[u8]], protocol: TlsProtocol) -> Arc<rustls::ClientConfig> {
    cached_client_config(alpn, protocol, true)
}

/// A [`rustls::client::danger::ServerCertVerifier`] that accepts any
/// certificate. The TLS handshake's `CertificateVerify` signature is still
/// verified with the presented public key, but chain trust, validity dates
/// and hostname coverage are intentionally skipped (`--insecure`).
#[derive(Debug)]
struct NoCertificateVerification(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A completed TLS handshake together with the negotiated parameters.
pub(crate) struct TlsConnection {
    /// The established TLS stream.
    pub stream: tokio_rustls::client::TlsStream<TcpStream>,
    /// Negotiated TLS version, e.g. `TLSv1.3`.
    pub version: Option<String>,
    /// Negotiated cipher suite.
    pub cipher: Option<String>,
    /// Negotiated ALPN protocol.
    pub alpn: Option<String>,
    /// Peer certificate summary.
    pub certificate: Option<CertificateSummary>,
    /// Handshake latency in milliseconds.
    pub latency_ms: u64,
}

/// Perform TCP connect + TLS handshake to `destination` presenting `sni`,
/// bounded by `timeout`, using the given trust mode.
pub(crate) async fn connect_to(
    destination: SocketAddr,
    sni: &str,
    alpn: &[&[u8]],
    timeout: Duration,
    mode: TlsMode<'_>,
    protocol: TlsProtocol,
) -> Result<TlsConnection, ProbeError> {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    // Validate/encode the SNI before opening a socket: an invalid server name
    // is a caller error that must not perform network I/O (the CLI validates
    // it at parse, but library callers reach this directly).
    let Some(name) = server_name(sni) else {
        return Err(ProbeError {
            kind: FailureKind::Protocol,
            message: format!("cannot use {sni:?} as a server name"),
        });
    };

    let stream = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        TcpStream::connect(destination),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(ProbeError {
                kind: classify_io_error(&e),
                message: format!("tcp connect to {destination} failed: {e}"),
            });
        }
        Err(_elapsed) => {
            return Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("tcp connect to {destination} timed out after {timeout:?}"),
            });
        }
    };

    let connector = TlsConnector::from(match mode {
        TlsMode::Roots(roots) => client_config(alpn, roots, protocol),
        TlsMode::Insecure => insecure_client_config(alpn, protocol),
    });
    let handshake = connector.connect(name, stream);
    let tls_stream = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), handshake).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let kind = classify_tls_error(&e);
            // The most common TLS caller error is pointing the TLS path at a
            // plaintext (e.g. HTTP) port. rustls refuses the non-TLS bytes with
            // an opaque record-parse error ("received corrupt message of type
            // InvalidContentType") that says nothing about the real mistake;
            // name the failure with an actionable hint. Only message-parse
            // failures — where the peer genuinely answered in cleartext —
            // carry it, so every other handshake error is unchanged.
            let message = format!("tls handshake to {destination} with SNI {sni} failed: {e}");
            let hint = plaintext_hint(&e.to_string(), sni);
            return Err(ProbeError {
                kind,
                message: match hint {
                    Some(h) => format!("{message} — {h}"),
                    None => message,
                },
            });
        }
        Err(_elapsed) => {
            // A handshake that stalls past the bound is a timeout like every
            // other stage (TCP connect, HTTP handshake, QUIC); diagnostics
            // recognizes the `tls handshake to ...` stage message so an HTTP
            // row does not double-count it as an HTTP-layer error.
            return Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("tls handshake to {destination} with SNI {sni} timed out after {timeout:?}"),
            });
        }
    };

    let conn = tls_stream.get_ref().1;
    let version = conn.protocol_version().map(version_name).map(str::to_string);
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|cs| cipher_name(cs.suite()))
        .map(str::to_string);
    let alpn = conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned());
    let certificate = conn.peer_certificates().and_then(|c| c.first()).and_then(cert_summary);

    Ok(TlsConnection {
        stream: tls_stream,
        version,
        cipher,
        alpn,
        certificate,
        latency_ms: start.elapsed().as_millis() as u64,
    })
}

/// Perform a single TLS handshake to `destination` presenting `sni`, bounded
/// by `timeout`, and record a complete observation.
pub async fn probe(destination: SocketAddr, sni: &str, timeout: Duration) -> TlsObservation {
    probe_impl(
        destination,
        sni,
        timeout,
        TlsMode::Roots(roots_ref()),
        TlsProtocol::Auto,
    )
    .await
}

/// [`probe`] offering only the given TLS protocol version.
pub async fn probe_with_version(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    protocol: TlsProtocol,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Roots(roots_ref()), protocol).await
}

/// [`probe`] trusting an explicit root store, for verifying TLS fixtures.
pub async fn probe_with_roots(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    roots: &rustls::RootCertStore,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Roots(roots), TlsProtocol::Auto).await
}

/// [`probe`] without certificate validation (the `--insecure` CLI flag).
pub async fn probe_insecure(destination: SocketAddr, sni: &str, timeout: Duration) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Insecure, TlsProtocol::Auto).await
}

/// [`probe_insecure`] offering only the given TLS protocol version.
pub async fn probe_insecure_with_version(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    protocol: TlsProtocol,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Insecure, protocol).await
}

/// Shared probe body for the given trust mode.
async fn probe_impl(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    mode: TlsMode<'_>,
    protocol: TlsProtocol,
) -> TlsObservation {
    let start = Instant::now();
    match connect_to(destination, sni, ALPN_GENERAL, timeout, mode, protocol).await {
        Ok(conn) => TlsObservation {
            destination,
            // Record the wire-presented identity, bracket-stripped: a
            // bracketed IPv6-literal target (`tls [::1]`) presents `::1` as
            // its ServerName (server_name strips the brackets), so the
            // recorded sni must match what was named, not the literal bracket
            // form (parity with the bearer HTTP observation and HTTP/3).
            sni: crate::http::common::wire_host(sni).to_string(),
            success: true,
            version: conn.version,
            cipher: conn.cipher,
            alpn: conn.alpn,
            certificate: conn.certificate,
            latency_ms: Some(start.elapsed().as_millis() as u64),
            failure: None,
        },
        Err(failure) => TlsObservation {
            destination,
            sni: crate::http::common::wire_host(sni).to_string(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: None,
            latency_ms: None,
            failure: Some(failure),
        },
    }
}

/// Build a rustls [`ServerName`] from a host string, supporting IP literals
/// (bracketed or bare) and DNS hostnames.
pub(crate) fn server_name(host: &str) -> Option<ServerName<'static>> {
    let trimmed = crate::target::strip_host_brackets(host);
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_string()).ok()
}

/// Map a tokio-rustls I/O error to a [`FailureKind`], distinguishing
/// certificate validity failures from generic handshake failures by
/// inspecting the underlying rustls error.
fn classify_tls_error(e: &std::io::Error) -> FailureKind {
    let underlying = e.get_ref().and_then(|s| s.downcast_ref::<rustls::Error>());
    if matches!(underlying, Some(rustls::Error::InvalidCertificate(_))) {
        FailureKind::Certificate
    } else {
        FailureKind::TlsHandshake
    }
}

/// An actionable hint for the common "TLS path against a cleartext server"
/// mistake, drawn from the rustls failure message. A handshake that received
/// non-TLS bytes fails with a record-parse error (`received corrupt message of
/// type InvalidContentType`); only that class of failure carries the hint, so
/// every other TLS error (alert, timeout, bad certificate, …) is unchanged.
fn plaintext_hint(err: &str, sni: &str) -> Option<String> {
    let looks_non_tls = err.contains("received corrupt message") || err.contains("invalid content type");
    if looks_non_tls {
        Some(format!(
            "the server {sni:?} answered in cleartext (HTTP?) instead of TLS — \
             this is usually a plaintext port; for an HTTP probe use --plain ({sni:?} probes with the TLS path)"
        ))
    } else {
        None
    }
}

const fn version_name(v: rustls::ProtocolVersion) -> &'static str {
    match v {
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        _ => "unknown",
    }
}

/// Map a negotiated cipher suite to a human-readable name (falling back to a
/// hex identifier for suites not in the table).
const fn cipher_name(cs: rustls::CipherSuite) -> &'static str {
    use rustls::CipherSuite::{
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    match cs {
        TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => "ECDHE_ECDSA_AES_128_GCM_SHA256",
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => "ECDHE_ECDSA_AES_256_GCM_SHA384",
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE_ECDSA_CHACHA20_POLY1305_SHA256",
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => "ECDHE_RSA_AES_128_GCM_SHA256",
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => "ECDHE_RSA_AES_256_GCM_SHA384",
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE_RSA_CHACHA20_POLY1305_SHA256",
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA => "ECDHE_RSA_AES_128_CBC_SHA",
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA => "ECDHE_RSA_AES_256_CBC_SHA",
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 => "ECDHE_RSA_AES_128_CBC_SHA256",
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 => "ECDHE_RSA_AES_256_CBC_SHA384",
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA => "ECDHE_ECDSA_AES_128_CBC_SHA",
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA => "ECDHE_ECDSA_AES_256_CBC_SHA",
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 => "ECDHE_ECDSA_AES_128_CBC_SHA256",
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 => "ECDHE_ECDSA_AES_256_CBC_SHA384",
        _ => "unknown",
    }
}

/// Extract a certificate summary from the peer's DER certificate. `pub(crate)`
/// for the HTTP/3 observer, which feeds the same summary from quinn's
/// `peer_identity()` chain so the h3 report shows the same `cert :` + `covers`
/// verdict as h1/h2.
pub(crate) fn cert_summary(der: &rustls_pki_types::CertificateDer<'_>) -> Option<CertificateSummary> {
    use x509_parser::prelude::*;
    let (_, cert) = parse_x509_certificate(der.as_ref()).ok()?;
    // Certificate names and SANs are peer-controlled: escape C0 control bytes
    // (including ESC and newlines) before they enter the public model, so no
    // human report, CSV cell or JSON consumer can receive a terminal escape.
    let subject = escape_control_chars(&cert.subject().to_string());
    let issuer = escape_control_chars(&cert.issuer().to_string());
    let sans = cert.subject_alternative_name().ok().flatten().map_or_default(|san| {
        san.value
            .general_names
            .iter()
            .filter_map(|gn| general_name_string(gn))
            .map(|s| escape_control_chars(&s))
            .collect()
    });
    Some(CertificateSummary {
        subject,
        issuer,
        not_before_utc: format_utc(cert.validity().not_before.timestamp()),
        not_after_utc: format_utc(cert.validity().not_after.timestamp()),
        sans,
    })
}

/// Render a certificate
/// [`GeneralName`](x509_parser::extensions::GeneralName) (subjectAltName) as
/// a string, or `None` for name types we do not surface (otherName,
/// registered ID, ...).
fn general_name_string(name: &x509_parser::extensions::GeneralName) -> Option<String> {
    use x509_parser::extensions::GeneralName;
    Some(match name {
        GeneralName::DNSName(n) | GeneralName::RFC822Name(n) | GeneralName::URI(n) => n.to_string(),
        GeneralName::IPAddress(bytes) => {
            let ip = match bytes.len() {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).ok()?)),
                16 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).ok()?)),
                _ => return None,
            };
            ip.to_string()
        }
        GeneralName::DirectoryName(dn) => dn.to_string(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_versions_select_the_requested_single_version() {
        let auto = protocol_versions(TlsProtocol::Auto);
        assert!(auto.iter().any(|v| v.version == rustls::ProtocolVersion::TLSv1_3));
        assert!(auto.iter().any(|v| v.version == rustls::ProtocolVersion::TLSv1_2));

        let v13 = protocol_versions(TlsProtocol::Tls13);
        assert_eq!(v13.len(), 1);
        assert_eq!(v13[0].version, rustls::ProtocolVersion::TLSv1_3);

        let v12 = protocol_versions(TlsProtocol::Tls12);
        assert_eq!(v12.len(), 1);
        assert_eq!(v12[0].version, rustls::ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn formats_epoch_as_utc() {
        // 2000-01-02T03:04:05Z = 946782245
        assert_eq!(format_utc(946_782_245).as_deref(), Some("2000-01-02T03:04:05Z"));
        // 2026-07-29T22:10:08Z
        assert!(format_utc(1_785_500_000).is_some());
        assert_eq!(format_utc(-1), None);
    }

    #[tokio::test]
    async fn invalid_sni_is_rejected_without_opening_a_tcp_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener.set_nonblocking(true).expect("nonblocking listener");
        let addr = listener.local_addr().expect("listener addr");
        let obs = probe_insecure(addr, "not a host name", Duration::from_secs(2)).await;
        assert!(!obs.success, "invalid SNI must fail: {obs:?}");
        assert_eq!(
            obs.failure.as_ref().map(|e| e.kind),
            Some(FailureKind::Protocol),
            "invalid SNI is a protocol/caller error: {obs:?}"
        );
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("invalid SNI must not open a TCP connection, got {other:?}"),
        }
    }

    #[test]
    fn plaintext_hint_fires_only_on_a_non_tls_record_parse_failure() {
        // The rustls failure message for a plaintext HTTP answer parsed as a
        // TLS record is the trigger for the hint.
        assert!(plaintext_hint("received corrupt message of type InvalidContentType", "localhost").is_some());
        assert!(plaintext_hint("received corrupt message of type Unknown", "localhost").is_some());
        // Every other TLS failure — an alert, a timeout, a bad certificate —
        // must pass through unchanged with no hint.
        assert!(
            plaintext_hint("received fatal alert: UnknownCa", "localhost").is_none(),
            "a TLS alert is not a cleartext answer"
        );
        assert!(
            plaintext_hint("certificate verify failed", "localhost").is_none(),
            "a verification failure is a different mistake"
        );
        // The hint names the presented identity and points at --plain.
        let hint = plaintext_hint("received corrupt message", "vhost.example").unwrap();
        assert!(hint.contains("cleartext") && hint.contains("--plain"), "{hint}");
        assert!(hint.contains("vhost.example"), "{hint}");
    }

    #[test]
    fn default_root_client_configs_are_cached() {
        let a = client_config(ALPN_HTTP1, roots_ref(), TlsProtocol::Auto);
        let b = client_config(ALPN_HTTP1, roots_ref(), TlsProtocol::Auto);
        assert!(Arc::ptr_eq(&a, &b));
        let plain = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
        let plain_again = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
        assert!(Arc::ptr_eq(&plain, &plain_again));
    }
}
