//! Shared argument/request parsing for the HTTP-family probe handlers.
//!
//! `http`, `http2` and `http3` accept the same request-shaping flags; keeping
//! their parsing in one place prevents guard-ordering and default drift (for
//! example, expectations must be validated before header/body files or stdin
//! are consumed, and HTTP/2/3 must reject connection-specific headers).

use clap::ArgMatches;
use ip_tools::model::HttpObservation;
use ip_tools::tls::TlsProtocol;

/// Parsed request-shaping arguments shared by the HTTP-family handlers.
pub(super) struct HttpProbeArgs {
    /// HTTP method token (`GET`, `POST`, ...).
    pub method: String,
    /// Origin-form request target.
    pub path: String,
    /// Extra request headers from `--header`.
    pub headers: Vec<(String, String)>,
    /// Request body bytes from `--body`.
    pub body: Option<Vec<u8>>,
    /// Optional response-body capture path from `--output-body`.
    pub output_body: Option<String>,
    /// Response-body read cap from `--max-body-bytes`.
    pub max_body_bytes: u64,
    /// Per-observation `--expect-*` gate.
    pub expect_check: Option<super::ExpectCheck<HttpObservation>>,
    /// Whether certificate validation is disabled.
    pub insecure: bool,
    /// TLS protocol version selection.
    pub tls_protocol: TlsProtocol,
}

/// Parse the shared HTTP-family arguments, returning a usage error string on
/// the common exit-2 channel. `validate_h2_h3` controls whether HTTP/2/3
/// connection-specific header validation runs (HTTP/1.1 allows them).
pub(super) fn parse_http_probe_args(sub_m: &ArgMatches, validate_h2_h3: bool) -> Result<HttpProbeArgs, String> {
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let insecure = sub_m.get_flag("insecure");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    // Validate expectations before reading headers/body: both may consume
    // stdin or files, and an invalid expectation must fail fast first.
    let expect_check = super::http::expect_check(super::parse_expectation(sub_m)?);
    let headers = super::parse_custom_headers(sub_m)?;
    if validate_h2_h3 {
        ip_tools::http::validate_h2_h3_request_headers(&headers)?;
    }
    let body = super::parse_body(sub_m)?;
    let output_body = sub_m.try_get_one::<String>("output-body").ok().flatten().cloned();
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    Ok(HttpProbeArgs {
        method,
        path,
        headers,
        body,
        output_body,
        max_body_bytes,
        expect_check,
        insecure,
        tls_protocol,
    })
}
