//! HTTP observation types.

use std::net::SocketAddr;

use super::ProbeError;
use crate::model::TlsObservation;

/// A single HTTP request/response observation for one destination.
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
    /// Underlying TLS observation: present when the handshake succeeded, or a
    /// failed observation retained for certificate validation evidence.
    pub tls: Option<TlsObservation>,
    /// Wire protocol, e.g. `HTTP/1.1`.
    pub protocol: Option<String>,
    /// HTTP response status code.
    pub status: Option<u16>,
    /// `Location` header (redirect target), when present.
    pub location: Option<String>,
    /// Response headers (excluding `Location`), capped at 24 entries.
    pub headers: Vec<(String, String)>,
    /// Response body bytes read under the cap; `None` when the body did not complete.
    pub body_bytes: Option<u64>,
    /// True when the body hit the cap rather than ending naturally.
    pub body_capped: bool,
    /// Bounded lossy-UTF8 body snippet, with `…` when truncated.
    pub body_snippet: Option<String>,
    /// Overall latency on success, in milliseconds.
    pub latency_ms: Option<u64>,
    /// Time from request send to response headers, in milliseconds.
    pub ttfb_ms: Option<u64>,
    /// Classified failure mode and context, when not successful.
    pub failure: Option<ProbeError>,
}

impl HttpObservation {
    /// Construct a blank observation before any probe step runs.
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

    /// Attach a failure to this observation.
    pub(crate) fn with_failure(mut self, failure: ProbeError) -> Self {
        self.failure = Some(failure);
        self
    }
}
