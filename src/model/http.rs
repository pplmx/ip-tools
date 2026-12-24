//! HTTP observation types.

use std::net::SocketAddr;

use super::ProbeError;
use crate::model::TlsObservation;

/// A single HTTPS/HTTP request to one destination socket address.
///
/// `tls` carries the underlying TLS handshake details (when the handshake
/// succeeded) so a single HTTP probe also reveals the negotiated TLS version,
/// cipher, ALPN and certificate. `protocol` identifies the wire protocol
/// actually used (e.g. `HTTP/1.1`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HttpObservation {
    /// Destination socket address probed.
    pub destination: SocketAddr,
    /// Host used for SNI and the `Host` header.
    pub host: String,
    /// HTTP method used (e.g. `GET`, `HEAD`).
    pub method: String,
    /// Request path (e.g. `/`, `/healthz`).
    pub path: String,
    /// Underlying TLS handshake when it succeeded.
    pub tls: Option<TlsObservation>,
    /// Wire protocol, e.g. `HTTP/1.1`.
    pub protocol: Option<String>,
    /// HTTP response status code.
    pub status: Option<u16>,
    /// `Location` header (redirect target), when present.
    pub location: Option<String>,
    /// Response headers (name → value) received, excluding the `Location`
    /// header recorded separately. Bounded to the first 24 headers so a
    /// hostile server cannot balloon the observation. Empty when no response
    /// headers were seen.
    pub headers: Vec<(String, String)>,
    /// Response body bytes read, capped at `max-body-bytes` (1 MiB without an
    /// override). `None` when headers were received but the body did not
    /// complete within the probe timeout (a stalled or truncated response),
    /// for every protocol.
    pub body_bytes: Option<u64>,
    /// Whether `body_bytes` hit the `max-body-bytes` cap rather than the
    /// response ending there — distinct from `body_bytes == Some(MAX)`: a body
    /// could genuinely end at exactly the cap, and an operator override moves
    /// the cap. Carries the honesty fact so a report never presents the cap
    /// count as the true response size.
    pub body_capped: bool,
    /// A bounded, lossy-UTF8 textual snippet of the response body (first 1024
    /// bytes, or fewer when `--max-body-bytes` is lower, with an explicit `…`
    /// when the body continued past the cap). `None` when no response body
    /// bytes were captured. Carried in `--json` and shown as evidence in the
    /// human report.
    pub body_snippet: Option<String>,
    /// Overall latency (TLS + HTTP) in milliseconds on success.
    pub latency_ms: Option<u64>,
    /// Time-to-first-byte: milliseconds from sending the request to receiving
    /// the response headers. `None` when no headers arrived (an HTTP-layer
    /// failure before any response). Carried in `--json` and shown in the
    /// human report; separates server response latency from body transfer.
    pub ttfb_ms: Option<u64>,
    /// Classified failure mode and context, when not successful.
    pub failure: Option<ProbeError>,
}

impl HttpObservation {
    /// Construct the blank start of an observation before any probe step runs.
    /// Failures are attached via [`Self::with_failure`].
    pub(crate) fn base(destination: SocketAddr, host: &str, method: &str, path: &str) -> Self {
        Self {
            destination,
            host: host.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            tls: None,
            protocol: None,
            status: None,
            location: None,
            headers: Vec::new(),
            body_bytes: None,
            body_capped: false,
            body_snippet: None,
            latency_ms: None,
            ttfb_ms: None,
            failure: None,
        }
    }

    /// Attach a classified failure mode and context to this observation.
    pub(crate) fn with_failure(mut self, failure: ProbeError) -> Self {
        self.failure = Some(failure);
        self
    }
}
