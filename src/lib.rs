//! Network observability and diagnostics toolkit.

mod cert;
pub mod diagnostics;
/// DNS resolution probes.
pub mod dns;
pub mod error;
pub mod http;
/// HTTP/2 probes.
pub mod http2;
/// HTTP/3 / QUIC probes.
pub mod http3;
mod local_ip;
pub mod model;
/// Repeated probes and latency statistics.
pub mod probe;
pub mod report;
/// Hop-by-hop traceroute.
pub mod route;
pub mod style;
/// Target (`host[:port]`) parsing.
pub mod target;
/// TCP probes.
pub mod tcp;
#[cfg(feature = "test-server")]
/// Local TLS/HTTP test fixtures.
pub mod test_support;
pub mod text;
mod time;
/// TLS probes.
pub mod tls;

pub use diagnostics::{DiagnosticInput, diagnose};
pub use error::DiagError;
pub use http::HttpProbeOptions;
pub use local_ip::{IpXError, get_local_ip, list_net_ifs};
pub use model::{
    CertificateSummary, Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType,
    DnsRepeatResult, Evidence, FailureCount, FailureKind, HttpObservation, LatencyStats, LatencySummary, ProbeError,
    ProbeResult, ProbeStage, ResolverKind, Severity, StatusCount, TcpObservation, TlsObservation,
};
pub use route::{
    RouteHop, RouteHopStats, RouteRepeat, RouteRepeatCoverage, TracerouteConfig, aggregate_runs, traceroute,
    traceroute_repeat, traceroute_repeat_with_coverage,
};
pub use tls::{TlsProbeOptions, TlsProtocol, TlsTrust};
