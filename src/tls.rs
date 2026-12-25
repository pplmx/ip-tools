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

fn recording_client_config(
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

/// Probe a TLS handshake.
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

/// [`probe`] with an explicit TLS protocol version.
pub async fn probe_with_version(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    protocol: TlsProtocol,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Roots(roots_ref()), protocol).await
}

/// [`probe`] trusting an explicit root store.
pub async fn probe_with_roots(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    roots: &rustls::RootCertStore,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Roots(roots), TlsProtocol::Auto).await
}

/// [`probe`] without certificate validation.
pub async fn probe_insecure(destination: SocketAddr, sni: &str, timeout: Duration) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Insecure, TlsProtocol::Auto).await
}

/// [`probe_insecure`] with an explicit TLS protocol version.
pub async fn probe_insecure_with_version(
    destination: SocketAddr,
    sni: &str,
    timeout: Duration,
    protocol: TlsProtocol,
) -> TlsObservation {
    probe_impl(destination, sni, timeout, TlsMode::Insecure, protocol).await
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

fn classify_tls_error(e: &std::io::Error) -> FailureKind {
    let underlying = e.get_ref().and_then(|s| s.downcast_ref::<rustls::Error>());
    if matches!(underlying, Some(rustls::Error::InvalidCertificate(_))) {
        FailureKind::Certificate
    } else {
        FailureKind::TlsHandshake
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

pub(crate) fn cert_summary(der: &rustls_pki_types::CertificateDer<'_>) -> Option<CertificateSummary> {
    use x509_parser::prelude::*;
    let (_, cert) = parse_x509_certificate(der.as_ref()).ok()?;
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
        assert_eq!(format_utc(946_782_245).as_deref(), Some("2000-01-02T03:04:05Z"));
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
        assert!(plaintext_hint("received corrupt message of type InvalidContentType", "localhost").is_some());
        assert!(plaintext_hint("received corrupt message of type Unknown", "localhost").is_some());
        assert!(
            plaintext_hint("received fatal alert: UnknownCa", "localhost").is_none(),
            "a TLS alert is not a cleartext answer"
        );
        assert!(
            plaintext_hint("certificate verify failed", "localhost").is_none(),
            "a verification failure is a different mistake"
        );
        let hint = plaintext_hint("received corrupt message", "vhost.example").unwrap();
        assert!(hint.contains("cleartext") && hint.contains("--plain"), "{hint}");
        assert!(hint.contains("vhost.example"), "{hint}");
    }

    #[test]
    fn default_verifier_and_insecure_configs_are_cached() {
        let (Some(a), Some(b)) = (default_server_verifier(), default_server_verifier()) else {
            panic!("system trust store must build a verifier in this environment");
        };
        assert!(Arc::ptr_eq(&a, &b));
        let plain = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
        let plain_again = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
        assert!(Arc::ptr_eq(&plain, &plain_again));
    }
}
