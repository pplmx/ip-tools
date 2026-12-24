//! ip-tools — a network observability and diagnostics toolkit.
//!
//! The project measures *what actually happens* when a destination is reached
//! at each protocol layer (DNS, TCP, TLS, HTTP, …), records strongly typed
//! observations, and then — separately — interprets them. Measurement and
//! diagnosis are kept apart: the diagnostic engine is deterministic and does
//! no network I/O.
//!
//! The toolkit does **not** claim that a network failure is censorship merely
//! because a connection fails. It reports evidence and confidence, and always
//! lists alternative explanations that remain consistent with the evidence.
//!
//! # Modules
//!
//! * [`model`] — the typed observation and diagnosis vocabulary.
//! * [`dns`] — DNS resolution probes.
//! * [`tcp`] — TCP connect probes with failure-mode classification.
//! * [`tls`] — TLS handshake probes (SNI, ALPN, certificate).
//! * [`http`] — HTTPS and cleartext HTTP/1.1 (`--plain`) request probes.
//! * [`http2`] — HTTP/2 request probes.
//! * [`http3`] — HTTP/3 / QUIC (UDP path) request probes.
//! * [`probe`] — repeated probing and latency statistics.
//! * [`diagnostics`] — the deterministic, evidence-based diagnostic engine.
//! * [`target`] — target (host/port) parsing.
//! * [`route`] — hop-by-hop path probing.
//! * [`report`] — human and JSON rendering.
//! * [`style`] — terminal styling and color policy.
//! * [`text`] — terminal-safe text escaping.
//! * [`error`] — context-preserving error types.
//!
//! # Local IP helpers
//!
//! The historical local-IP surface is preserved: [`get_local_ip`] and
//! [`list_net_ifs`] with [`IpToolsError`].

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
#[cfg(feature = "test-server")]
pub mod test_support;
pub mod text;
mod time;
pub mod tls;

pub use diagnostics::{DiagnosticInput, diagnose};
pub use local_ip::{IpToolsError, get_local_ip, list_net_ifs};
pub use model::{
    CertificateSummary, Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType, Evidence,
    FailureKind, HttpObservation, IpVersion, LatencyStats, ProbeError, ProbeResult, ResolverKind, Severity,
    TcpObservation, TlsObservation,
};
pub use route::{RouteHop, RouteHopStats, RouteRepeat, TracerouteConfig, aggregate_runs, traceroute_repeat};
