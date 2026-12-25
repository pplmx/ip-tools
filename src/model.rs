//! Core typed data model for network observations and diagnoses.
//!
//! This module is intentionally free of any networking code. It is the
//! normalized vocabulary used between the measurement layer and the
//! (pure) diagnostic engine so that observations can be produced,
//! serialized and diagnosed independently of how they were measured.

pub mod diagnosis;
pub mod dns;
pub mod http;
pub mod latency;
pub mod probe;
pub mod tcp;
pub mod tls;

pub use diagnosis::{Confidence, Diagnosis, DiagnosticCategory, Evidence, Severity};
pub use dns::{DnsObservation, DnsRecord, DnsRecordType, DnsRepeatResult, ResolverKind};
pub use http::HttpObservation;
pub use latency::{LatencyStats, LatencySummary};
pub use probe::{FailureCount, ProbeResult, StatusCount};
pub use tcp::TcpObservation;
pub use tls::{CertificateSummary, TlsObservation};

/// Stage of the probe at which a failure occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeStage {
    /// DNS resolution.
    Dns,
    /// TCP connect.
    Tcp,
    /// TLS/QUIC handshake and certificate validation.
    Tls,
    /// HTTP request, response, or body handling.
    Http,
    /// QUIC/HTTP/3 transport setup.
    Quic,
    /// Stage not recorded by the caller.
    Other,
}

/// A classified low-level failure with a human-readable context message.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProbeError {
    /// The classified failure mode.
    pub kind: FailureKind,
    /// Human-readable context, e.g. `connection refused by 1.2.3.4:443`.
    pub message: String,
    /// Structured stage used by diagnostics; not serialized.
    #[serde(skip)]
    pub stage: Option<ProbeStage>,
}

/// Classification of a network failure into a distinct, observable mode.
///
/// The variants are kept deliberately distinct because `timeout != reset !=
/// refused`: each implies a different failure mechanism and must never be
/// silently collapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Operation did not complete within its configured deadline.
    Timeout,
    /// Destination actively refused the connection (RST from listener).
    ConnectionRefused,
    /// Connection was reset out-of-band during the operation (RST).
    ConnectionReset,
    /// Network reported the destination network as unreachable.
    NetworkUnreachable,
    /// Network reported the destination host as unreachable.
    HostUnreachable,
    /// DNS resolution failed.
    Dns,
    /// TLS handshake failed / was aborted.
    TlsHandshake,
    /// TLS certificate validation failed.
    Certificate,
    /// A protocol-level violation.
    Protocol,
    /// An HTTP-level error.
    Http,
    /// A QUIC/HTTP3 transport error.
    Quic,
    /// A failure that does not fit a more specific category.
    Other,
    /// The failure could not be characterised.
    Unknown,
}

impl FailureKind {
    /// Stable `snake_case` identifier used by machine-readable formats (JSON,
    /// CSV). Matches the serde representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        use FailureKind::{
            Certificate, ConnectionRefused, ConnectionReset, Dns, HostUnreachable, Http, NetworkUnreachable, Other,
            Protocol, Quic, Timeout, TlsHandshake, Unknown,
        };
        match self {
            Timeout => "timeout",
            ConnectionRefused => "connection_refused",
            ConnectionReset => "connection_reset",
            NetworkUnreachable => "network_unreachable",
            HostUnreachable => "host_unreachable",
            Dns => "dns",
            TlsHandshake => "tls_handshake",
            Certificate => "certificate",
            Protocol => "protocol",
            Http => "http",
            Quic => "quic",
            Other => "other",
            Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for FailureKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use FailureKind::{
            Certificate, ConnectionRefused, ConnectionReset, Dns, HostUnreachable, Http, NetworkUnreachable, Other,
            Protocol, Quic, Timeout, TlsHandshake, Unknown,
        };
        let s = match self {
            Timeout => "timeout",
            ConnectionRefused => "connection refused",
            ConnectionReset => "connection reset",
            NetworkUnreachable => "network unreachable",
            HostUnreachable => "host unreachable",
            Dns => "dns",
            TlsHandshake => "tls handshake",
            Certificate => "certificate",
            Protocol => "protocol",
            Http => "http",
            Quic => "quic",
            Other => "other",
            Unknown => "unknown",
        };
        f.write_str(s)
    }
}

/// Version of the IP protocol an endpoint uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

#[cfg(test)]
mod tests {
    use super::FailureKind;

    #[test]
    fn failure_kind_as_str_is_stable_snake_case() {
        assert_eq!(FailureKind::ConnectionRefused.as_str(), "connection_refused");
        assert_eq!(FailureKind::ConnectionReset.as_str(), "connection_reset");
        assert_eq!(FailureKind::NetworkUnreachable.as_str(), "network_unreachable");
        assert_eq!(FailureKind::HostUnreachable.as_str(), "host_unreachable");
        assert_eq!(FailureKind::TlsHandshake.as_str(), "tls_handshake");
        assert_eq!(FailureKind::Timeout.as_str(), "timeout");
        assert_eq!(FailureKind::ConnectionRefused.to_string(), "connection refused");
    }
}
