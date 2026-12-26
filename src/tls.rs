//! TLS probes.

use crate::model::tls::{CertificateSummary, TlsObservation};
use crate::model::{FailureKind, ProbeError, ProbeStage};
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

/// General ALPN set (h2 + HTTP/1.1).
pub const ALPN_GENERAL: &[&[u8]] = &[b"h2", b"http/1.1"];
/// HTTP/1.1 ALPN.
pub const ALPN_HTTP1: &[&[u8]] = &[b"http/1.1"];
/// HTTP/2 ALPN.
pub const ALPN_H2: &[&[u8]] = &[b"h2"];

pub(crate) const ALPN_DOT: &[&[u8]] = &[b"dot"];

// rustls marks the ring provider deprecated in favor of newer providers; this
// crate deliberately uses ring through quinn and tokio-rustls.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

static PROVIDER: std::sync::LazyLock<Arc<rustls::crypto::CryptoProvider>> =
    std::sync::LazyLock::new(|| Arc::new(ring_provider()));

pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::clone(&PROVIDER)
}

static ROOTS: std::sync::LazyLock<rustls::RootCertStore> = std::sync::LazyLock::new(|| {
    let _ = ring_provider().install_default();
    let mut store = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = store.add(cert);
    }
    store
});

pub(crate) fn roots_ref() -> &'static rustls::RootCertStore {
    &ROOTS
}

#[derive(Clone, Copy)]
pub(crate) enum TlsMode<'a> {
    Roots(&'a rustls::RootCertStore),
    Insecure,
}

/// TLS protocol version selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsProtocol {
    /// Use rustls defaults.
    Auto,
    /// TLS 1.2 only.
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// Trust policy shared by TLS, HTTP, and QUIC probes.
#[derive(Debug, Clone, Copy)]
pub enum TlsTrust<'a> {
    /// Verify the peer against the process system roots.
    SystemRoots,
    /// Verify the peer against an explicit root store.
    CustomRoots(&'a rustls::RootCertStore),
    /// Skip certificate validation.
    Insecure,
}

impl<'a> TlsTrust<'a> {
    pub(crate) fn mode(self) -> TlsMode<'a> {
        match self {
            Self::SystemRoots => TlsMode::Roots(roots_ref()),
            Self::CustomRoots(roots) => TlsMode::Roots(roots),
            Self::Insecure => TlsMode::Insecure,
        }
    }
}

/// Options for a single TLS handshake probe.
#[derive(Debug, Clone, Copy)]
pub struct TlsProbeOptions<'a> {
    /// Host presented as SNI.
    pub sni: &'a str,
    /// Whole-probe timeout.
    pub timeout: Duration,
    /// TLS protocol selection.
    pub protocol: TlsProtocol,
    /// TLS trust policy.
    pub trust: TlsTrust<'a>,
}

impl<'a> TlsProbeOptions<'a> {
    /// Start with system roots, automatic TLS version, and `sni`.
    #[must_use]
    pub const fn new(sni: &'a str, timeout: Duration) -> Self {
        Self {
            sni,
            timeout,
            protocol: TlsProtocol::Auto,
            trust: TlsTrust::SystemRoots,
        }
    }

    /// Set the TLS protocol selection.
    #[must_use]
    pub const fn protocol(mut self, protocol: TlsProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the TLS trust policy.
    #[must_use]
    pub const fn trust(mut self, trust: TlsTrust<'a>) -> Self {
        self.trust = trust;
        self
    }
}

static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
fn protocol_versions(protocol: TlsProtocol) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match protocol {
        TlsProtocol::Auto => rustls::ALL_VERSIONS,
        TlsProtocol::Tls12 => TLS12_ONLY,
        TlsProtocol::Tls13 => TLS13_ONLY,
    }
}

type InsecureConfigKey = (Vec<Vec<u8>>, TlsProtocol);

static INSECURE_CONFIGS: std::sync::LazyLock<std::sync::RwLock<HashMap<InsecureConfigKey, Arc<rustls::ClientConfig>>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

static DEFAULT_VERIFIER: std::sync::LazyLock<Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>> =
    std::sync::LazyLock::new(|| {
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots_ref().clone()), crypto_provider())
            .build()
            .ok()
            .map(|verifier| verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>)
    });

fn default_server_verifier() -> Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    DEFAULT_VERIFIER.clone()
}

#[derive(Debug)]
struct RecordingVerifier {
    inner: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    captured: Arc<std::sync::Mutex<Option<CertificateSummary>>>,
}

impl rustls::client::danger::ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(summary) = cert_summary(end_entity) {
            *self.captured.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(summary);
        }
        self.inner.as_ref().map_or_else(
            || {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            },
            |inner| inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now),
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.as_ref().map_or_else(
            || Err(rustls::Error::General("no trusted roots configured".into())),
            |inner| inner.verify_tls12_signature(message, cert, dss),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.as_ref().map_or_else(
            || Err(rustls::Error::General("no trusted roots configured".into())),
            |inner| inner.verify_tls13_signature(message, cert, dss),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.as_ref().map_or_else(
            || crypto_provider().signature_verification_algorithms.supported_schemes(),
            |inner| inner.supported_verify_schemes(),
        )
    }
}

fn build_insecure_config(alpn: &[&[u8]], protocol: TlsProtocol) -> Arc<rustls::ClientConfig> {
    let provider = crypto_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(protocol_versions(protocol))
        .expect("ring supports the selected TLS protocols")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

pub(crate) fn insecure_client_config(alpn: &[&[u8]], protocol: TlsProtocol) -> Arc<rustls::ClientConfig> {
    let key = (alpn.iter().map(|p| p.to_vec()).collect(), protocol);
    if let Some(config) = INSECURE_CONFIGS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
    {
        return Arc::clone(config);
    }
    let config = build_insecure_config(alpn, protocol);
    let mut cache = INSECURE_CONFIGS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(cache.entry(key).or_insert(config))
}

pub(crate) fn recording_client_config(
    alpn: &[&[u8]],
    roots: &rustls::RootCertStore,
    protocol: TlsProtocol,
) -> (
    Arc<rustls::ClientConfig>,
    Arc<std::sync::Mutex<Option<CertificateSummary>>>,
) {
    let inner = if std::ptr::eq(roots, roots_ref()) {
        default_server_verifier()
    } else {
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots.clone()), crypto_provider())
            .build()
            .ok()
            .map(|verifier| verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>)
    };
    let captured = Arc::new(std::sync::Mutex::new(None));
    let verifier = Arc::new(RecordingVerifier {
        inner,
        captured: Arc::clone(&captured),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(protocol_versions(protocol))
        .expect("ring supports the selected TLS protocols")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    (Arc::new(config), captured)
}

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

pub(crate) struct TlsConnection {
    pub stream: tokio_rustls::client::TlsStream<TcpStream>,
    pub version: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub certificate: Option<CertificateSummary>,
    pub latency_ms: u64,
}

pub(crate) struct TlsConnectError {
    pub failure: ProbeError,
    pub certificate: Option<Box<CertificateSummary>>,
}

impl TlsConnectError {
    const fn without_cert(failure: ProbeError) -> Self {
        Self {
            failure,
            certificate: None,
        }
    }
}

fn take_captured(captured: Option<&Arc<std::sync::Mutex<Option<CertificateSummary>>>>) -> Option<CertificateSummary> {
    captured.and_then(|slot| slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take())
}

pub(crate) async fn connect_to(
    destination: SocketAddr,
    sni: &str,
    alpn: &[&[u8]],
    timeout: Duration,
    mode: TlsMode<'_>,
    protocol: TlsProtocol,
) -> Result<TlsConnection, TlsConnectError> {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let Some(name) = server_name(sni) else {
        return Err(TlsConnectError::without_cert(ProbeError {
            kind: FailureKind::Protocol,
            message: format!("cannot use {sni:?} as a server name"),
            stage: Some(ProbeStage::Tls),
        }));
    };

    let stream = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        TcpStream::connect(destination),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(TlsConnectError::without_cert(ProbeError {
                kind: classify_io_error(&e),
                message: format!("tcp connect to {destination} failed: {e}"),
                stage: Some(ProbeStage::Tcp),
            }));
        }
        Err(_elapsed) => {
            return Err(TlsConnectError::without_cert(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("tcp connect to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Tcp),
            }));
        }
    };

    let (config, captured) = match mode {
        TlsMode::Roots(roots) => {
            let (config, captured) = recording_client_config(alpn, roots, protocol);
            (config, Some(captured))
        }
        TlsMode::Insecure => (insecure_client_config(alpn, protocol), None),
    };
    let connector = TlsConnector::from(config);
    let handshake = connector.connect(name, stream);
    let tls_stream = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), handshake).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let kind = classify_tls_error(&e);
            let message = format!("tls handshake to {destination} with SNI {sni} failed: {e}");
            let hint = plaintext_hint(&e.to_string(), sni);
            let certificate = take_captured(captured.as_ref()).map(Box::new);
            return Err(TlsConnectError {
                failure: ProbeError {
                    kind,
                    message: match hint {
                        Some(h) => format!("{message} — {h}"),
                        None => message,
                    },
                    stage: Some(ProbeStage::Tls),
                },
                certificate,
            });
        }
        Err(_elapsed) => {
            let certificate = take_captured(captured.as_ref()).map(Box::new);
            return Err(TlsConnectError {
                failure: ProbeError {
                    kind: FailureKind::Timeout,
                    message: format!("tls handshake to {destination} with SNI {sni} timed out after {timeout:?}"),
                    stage: Some(ProbeStage::Tls),
                },
                certificate,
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
    let certificate = take_captured(captured.as_ref())
        .or_else(|| conn.peer_certificates().and_then(|c| c.first()).and_then(cert_summary));

    Ok(TlsConnection {
        stream: tls_stream,
        version,
        cipher,
        alpn,
        certificate,
        latency_ms: start.elapsed().as_millis() as u64,
    })
}

/// Probe a TLS handshake using shared options.
pub async fn probe_with_options(destination: SocketAddr, options: TlsProbeOptions<'_>) -> TlsObservation {
    probe_impl(
        destination,
        options.sni,
        options.timeout,
        options.trust.mode(),
        options.protocol,
    )
    .await
}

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
            sni: crate::http::shared::wire_host(sni).to_string(),
            success: true,
            version: conn.version,
            cipher: conn.cipher,
            alpn: conn.alpn,
            certificate: conn.certificate,
            latency_ms: Some(start.elapsed().as_millis() as u64),
            failure: None,
        },
        Err(err) => TlsObservation {
            destination,
            sni: crate::http::shared::wire_host(sni).to_string(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: err.certificate.map(|cert| *cert),
            latency_ms: None,
            failure: Some(err.failure),
        },
    }
}

pub(crate) fn server_name(host: &str) -> Option<ServerName<'static>> {
    let trimmed = crate::target::strip_host_brackets(host);
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_string()).ok()
}

pub(crate) const fn is_certificate_alert_code(code: u8) -> bool {
    matches!(code, 0x2a..=0x2e | 0x30 | 0x71..=0x72 | 0x74)
}

fn classify_tls_error(e: &std::io::Error) -> FailureKind {
    let underlying = e.get_ref().and_then(|s| s.downcast_ref::<rustls::Error>());
    match underlying {
        Some(rustls::Error::InvalidCertificate(_)) => FailureKind::Certificate,
        Some(rustls::Error::AlertReceived(alert)) if is_certificate_alert_code(u8::from(*alert)) => {
            FailureKind::Certificate
        }
        _ => FailureKind::TlsHandshake,
    }
}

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

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => oid,
    }
    .to_string()
}

fn public_key_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.2.840.10040.4.1" => "DSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => oid,
    }
    .to_string()
}

pub(crate) fn cert_summary(der: &rustls_pki_types::CertificateDer<'_>) -> Option<CertificateSummary> {
    use x509_parser::prelude::*;
    let (_, cert) = parse_x509_certificate(der.as_ref()).ok()?;
    let subject = escape_control_chars(&cert.subject().to_string());
    let issuer = escape_control_chars(&cert.issuer().to_string());
    let signature_algorithm = signature_algorithm_name(&cert.signature_algorithm.algorithm.to_id_string());
    let key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let public_key_algorithm = public_key_algorithm_name(&key_oid);
    let public_key_bits = cert
        .public_key()
        .parsed()
        .ok()
        .map(|key| key.key_size())
        .filter(|&bits| bits > 0)
        .or(match key_oid.as_str() {
            "1.3.101.112" => Some(256),
            "1.3.101.113" => Some(456),
            _ => None,
        });
    let mut sans = Vec::new();
    let mut ip_sans = Vec::new();
    if let Some(san) = cert.subject_alternative_name().ok().flatten() {
        for gn in &san.value.general_names {
            let Some(value) = general_name_string(gn) else {
                continue;
            };
            let value = escape_control_chars(&value);
            if matches!(gn, x509_parser::extensions::GeneralName::IPAddress(_)) {
                ip_sans.push(value.clone());
            }
            sans.push(value);
        }
    }
    Some(CertificateSummary {
        subject,
        issuer,
        serial_number: Some(cert.raw_serial_as_string()),
        signature_algorithm: Some(signature_algorithm),
        public_key_algorithm: Some(public_key_algorithm),
        public_key_bits,
        not_before_utc: format_utc(cert.validity().not_before.timestamp()),
        not_after_utc: format_utc(cert.validity().not_after.timestamp()),
        sans,
        ip_sans,
    })
}

fn general_name_string(name: &x509_parser::extensions::GeneralName) -> Option<String> {
    use x509_parser::extensions::GeneralName;
    Some(match name {
        // Only DNS names and IP addresses are usable for hostname coverage;
        // email, URI, and directoryName SANs must not be treated as host names.
        GeneralName::DNSName(n) => n.to_string(),
        GeneralName::IPAddress(bytes) => {
            let ip = match bytes.len() {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).ok()?)),
                16 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).ok()?)),
                _ => return None,
            };
            ip.to_string()
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
