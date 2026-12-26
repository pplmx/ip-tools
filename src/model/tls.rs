//! TLS observation types.

use std::net::SocketAddr;

/// Summary of the peer-end entity certificate presented during the handshake.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CertificateSummary {
    /// Raw subject (DN).
    pub subject: String,
    /// Raw issuer (DN).
    pub issuer: String,
    /// Certificate serial number in colon-separated hex form.
    pub serial_number: Option<String>,
    /// Signature algorithm name or OID when not recognized.
    pub signature_algorithm: Option<String>,
    /// Subject public key algorithm name or OID when not recognized.
    pub public_key_algorithm: Option<String>,
    /// Subject public key size in bits when known.
    pub public_key_bits: Option<usize>,
    /// `notBefore` as an RFC 3339 UTC timestamp, when available.
    pub not_before_utc: Option<String>,
    /// `notAfter` as an RFC 3339 UTC timestamp, when available.
    pub not_after_utc: Option<String>,
    /// Subject Alternative Names relevant to hostname coverage (DNS names and
    /// IP addresses) in certificate order.
    pub sans: Vec<String>,
    /// IP address SANs kept separately so coverage checks cannot confuse a
    /// DNS SAN that resembles an IP literal with an actual IP SAN.
    #[serde(skip)]
    pub ip_sans: Vec<String>,
}

impl CertificateSummary {
    /// Whether any typed SAN covers the presented hostname/SNI.
    #[must_use]
    pub fn covers_hostname(&self, host: &str) -> bool {
        crate::cert::cert_covers_hostname(host, &self.sans, &self.ip_sans)
    }
}

/// A single TLS handshake observation for one destination.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TlsObservation {
    /// Destination socket address probed.
    pub destination: SocketAddr,
    /// Server Name Indication presented in the `ClientHello`.
    pub sni: String,
    /// Whether the TLS handshake completed.
    pub success: bool,
    /// Negotiated TLS version, e.g. `TLSv1.3`.
    pub version: Option<String>,
    /// Negotiated cipher suite.
    pub cipher: Option<String>,
    /// Negotiated ALPN protocol (e.g. `h2`, `http/1.1`).
    pub alpn: Option<String>,
    /// Peer certificate summary.
    pub certificate: Option<CertificateSummary>,
    /// Handshake latency in milliseconds on success.
    pub latency_ms: Option<u64>,
    /// Classified failure mode and context, when not successful.
    pub failure: Option<super::ProbeError>,
}
