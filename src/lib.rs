//! Network observability and diagnostics toolkit.

mod cert;
pub mod diagnostics;
pub mod dns;
pub mod error;
pub mod http;
pub mod http2;
pub mod http3;
mod local_ip;
pub mod model;
pub mod probe;
pub mod report;
pub mod route;
pub mod style;
pub mod target;
pub mod tcp;
/// Local TLS/HTTP test fixtures.
#[cfg(feature = "test-server")]
pub mod test_support;
pub mod text;
mod time;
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
