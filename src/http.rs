//! HTTPS / HTTP/1.1 probing (plus `--plain` cleartext HTTP/1.1).
//! One probe connects to a destination, sends one request, and records rather
//! than follows redirects.

pub(crate) mod shared;

pub use crate::http::shared::{
    BODY_SNIPPET_BYTES, HTTP_DEFAULT_PORT, HTTPS_DEFAULT_PORT, MAX_BODY_BYTES, MAX_BODY_BYTES_LIMIT,
    MAX_REQUEST_BODY_BYTES, validate_h2_h3_request_headers, validate_max_body_bytes, validate_request_authority,
    validate_request_target,
};
use crate::http::shared::{
    BodyCollector, build_failed_tls_observation, build_tls_observation, collect_response_headers, http_error,
    parse_content_length, response_has_no_body, validate_probe_inputs, write_body_file_async,
};
use crate::model::http::HttpObservation;
use crate::model::{FailureKind, ProbeError, ProbeStage, TlsObservation};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Trust policy for an HTTPS/HTTP probe.
#[derive(Debug, Clone, Copy)]
pub enum HttpTrust<'a> {
    /// Verify the peer against the process system roots.
    SystemRoots,
    /// Verify the peer against an explicit root store.
    CustomRoots(&'a rustls::RootCertStore),
    /// Skip certificate validation.
    Insecure,
}

/// Options shared by the HTTP/1.1, HTTP/2 and HTTP/3 probe entry points.
#[derive(Debug, Clone, Copy)]
pub struct HttpProbeOptions<'a> {
    /// Host presented as SNI and in the authority/Host header.
    pub host: &'a str,
    /// HTTP method token.
    pub method: &'a str,
    /// Origin-form request target.
    pub path: &'a str,
    /// Additional request headers.
    pub headers: &'a [(&'a str, &'a str)],
    /// Optional request body.
    pub body: Option<&'a [u8]>,
    /// Whole-probe timeout.
    pub timeout: Duration,
    /// TLS protocol selection.
    pub protocol: crate::tls::TlsProtocol,
    /// Maximum response body bytes to read.
    pub max_body_bytes: u64,
    /// Optional capture path for the bounded response body.
    pub output: Option<&'a std::path::Path>,
    /// TLS trust policy.
    pub trust: HttpTrust<'a>,
    /// Use cleartext HTTP/1.1 (HTTP/1.1 only; default `false`).
    pub plain: bool,
}

impl<'a> HttpProbeOptions<'a> {
    /// Start with system roots, automatic TLS version, the default response cap,
    /// no headers/body/output capture, and TLS enabled.
    #[must_use]
    pub const fn new(host: &'a str, method: &'a str, path: &'a str, timeout: Duration) -> Self {
        Self {
            host,
            method,
            path,
            headers: &[],
            body: None,
            timeout,
            protocol: crate::tls::TlsProtocol::Auto,
            max_body_bytes: MAX_BODY_BYTES,
            output: None,
            trust: HttpTrust::SystemRoots,
            plain: false,
        }
    }

    /// Set extra request headers.
    #[must_use]
    pub const fn headers(mut self, headers: &'a [(&'a str, &'a str)]) -> Self {
        self.headers = headers;
        self
    }

    /// Set the request body.
    #[must_use]
    pub const fn body(mut self, body: Option<&'a [u8]>) -> Self {
        self.body = body;
        self
    }

    /// Set the TLS protocol selection.
    #[must_use]
    pub const fn protocol(mut self, protocol: crate::tls::TlsProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the response body cap.
    #[must_use]
    pub const fn max_body_bytes(mut self, max_body_bytes: u64) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Set the optional capture path.
    #[must_use]
    pub const fn output(mut self, output: Option<&'a std::path::Path>) -> Self {
        self.output = output;
        self
    }

    /// Set the TLS trust policy.
    #[must_use]
    pub const fn trust(mut self, trust: HttpTrust<'a>) -> Self {
        self.trust = trust;
        self
    }

    /// Select cleartext HTTP/1.1.
    #[must_use]
    pub const fn plain(mut self, plain: bool) -> Self {
        self.plain = plain;
        self
    }
}

/// Probe one destination over HTTPS/HTTP/1.1, presenting `host` as SNI/Host.
/// Failures are returned in the observation; redirects are not followed.
pub async fn probe(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Roots(crate::tls::roots_ref()),
        crate::tls::TlsProtocol::Auto,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// Probe one destination over cleartext HTTP/1.1 (no TLS handshake).
#[allow(clippy::too_many_arguments)]
pub async fn probe_plain(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> HttpObservation {
    plain_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe_plain`] with an explicit body cap and optional capture path.
#[allow(clippy::too_many_arguments)]
pub async fn probe_plain_output(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_body_bytes: u64,
    output: Option<&std::path::Path>,
) -> HttpObservation {
    plain_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        max_body_bytes,
        output,
    )
    .await
}

/// [`probe`] offering only the given TLS protocol version.
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_version(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    protocol: crate::tls::TlsProtocol,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Roots(crate::tls::roots_ref()),
        protocol,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe`] trusting an explicit root store, for verifying TLS fixtures.
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_roots(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    roots: &rustls::RootCertStore,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Roots(roots),
        crate::tls::TlsProtocol::Auto,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe`] without certificate validation (the `--insecure` CLI flag).
pub async fn probe_insecure(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Insecure,
        crate::tls::TlsProtocol::Auto,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe_with_version`] with an explicit body cap and optional capture path.
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_version_output(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    protocol: crate::tls::TlsProtocol,
    max_body_bytes: u64,
    output: Option<&std::path::Path>,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Roots(crate::tls::roots_ref()),
        protocol,
        max_body_bytes,
        output,
    )
    .await
}

/// [`probe_insecure`] offering only the given TLS protocol version.
#[allow(clippy::too_many_arguments)]
pub async fn probe_insecure_with_version(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    protocol: crate::tls::TlsProtocol,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Insecure,
        protocol,
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe_insecure_with_version`] with an explicit body cap and capture path.
#[allow(clippy::too_many_arguments)]
pub async fn probe_insecure_with_version_output(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    protocol: crate::tls::TlsProtocol,
    max_body_bytes: u64,
    output: Option<&std::path::Path>,
) -> HttpObservation {
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Insecure,
        protocol,
        max_body_bytes,
        output,
    )
    .await
}

/// Probe one destination using shared options (HTTP/1.1 TLS or plain mode).
pub async fn probe_with_options(destination: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    if options.plain {
        return plain_impl(
            destination,
            options.host,
            options.method,
            options.path,
            options.headers,
            options.body,
            options.timeout,
            options.max_body_bytes,
            options.output,
        )
        .await;
    }
    let mode = match options.trust {
        HttpTrust::SystemRoots => crate::tls::TlsMode::Roots(crate::tls::roots_ref()),
        HttpTrust::CustomRoots(roots) => crate::tls::TlsMode::Roots(roots),
        HttpTrust::Insecure => crate::tls::TlsMode::Insecure,
    };
    probe_impl(
        destination,
        options.host,
        options.method,
        options.path,
        options.headers,
        options.body,
        options.timeout,
        mode,
        options.protocol,
        options.max_body_bytes,
        options.output,
    )
    .await
}

/// Shared HTTPS probe body for the given trust mode.
#[allow(clippy::too_many_arguments)]
async fn probe_impl(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    mode: crate::tls::TlsMode<'_>,
    protocol: crate::tls::TlsProtocol,
    max_body_bytes: u64,
    body_output: Option<&std::path::Path>,
) -> HttpObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let base = HttpObservation {
        protocol: Some("HTTP/1.1".to_string()),
        ..HttpObservation::base(destination, host, method, path)
    };
    if let Err(message) = validate_probe_inputs(method, path, headers, body, max_body_bytes) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }
    if let Err(message) = validate_request_authority(host, destination.port()) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }

    // TLS handshake (HTTP/1.1 ALPN).
    let tls_obs;
    let connect_budget = crate::time::remaining_timeout(deadline, timeout);
    let conn = match crate::tls::connect_to(
        destination,
        host,
        crate::tls::ALPN_HTTP1,
        connect_budget,
        mode,
        protocol,
    )
    .await
    {
        Ok(c) => {
            tls_obs = build_tls_observation(&c, destination, host);
            c
        }
        Err(err) => {
            let crate::tls::TlsConnectError { failure, certificate } = err;
            let tls_failure = failure.clone();
            let mut obs = base.with_failure(failure);
            obs.tls = Some(build_failed_tls_observation(
                destination,
                host,
                tls_failure,
                certificate.map(|cert| *cert),
            ));
            return obs;
        }
    };
    drive_http1(
        TokioIo::new(conn.stream),
        base,
        Some(tls_obs),
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        max_body_bytes,
        body_output,
        start,
    )
    .await
}

/// Shared cleartext HTTP/1.1 probe body: raw TCP, no TLS handshake.
#[allow(clippy::too_many_arguments)]
async fn plain_impl(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_body_bytes: u64,
    body_output: Option<&std::path::Path>,
) -> HttpObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let base = HttpObservation {
        protocol: Some("HTTP/1.1".to_string()),
        ..HttpObservation::base(destination, host, method, path)
    };
    if let Err(message) = validate_probe_inputs(method, path, headers, body, max_body_bytes) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }
    if let Err(message) = validate_request_authority(host, destination.port()) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }

    // Raw TCP connect.
    let stream = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        TcpStream::connect(destination),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return base.with_failure(ProbeError {
                kind: crate::tcp::classify_io_error(&e),
                message: format!("tcp connect to {destination} failed: {e}"),
                stage: Some(ProbeStage::Tcp),
            });
        }
        Err(_elapsed) => {
            return base.with_failure(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("tcp connect to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Tcp),
            });
        }
    };

    drive_http1(
        TokioIo::new(stream),
        base,
        None,
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        max_body_bytes,
        body_output,
        start,
    )
    .await
}

/// Drive one HTTP/1.1 request + bounded body read over an already-connected
/// stream (TLS-wrapped for HTTPS, a bare TCP stream for `--plain`). Handles
/// the hyper handshake, the request send, the response read and the bounded
/// body capture; `tls` is embedded into the observation for HTTPS and left
/// `None` for cleartext.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)] // hand-written sequential HTTP steps are clearest inline
async fn drive_http1<S>(
    io: TokioIo<S>,
    mut base: HttpObservation,
    tls: Option<TlsObservation>,
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_body_bytes: u64,
    body_output: Option<&std::path::Path>,
    start: Instant,
) -> HttpObservation
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let tls_present = tls.is_some();
    // Attach the already-completed TLS handshake to the observation before any
    // HTTP-layer step can fail, so a failed request/body still carries the
    // negotiated TLS evidence the model documents.
    base.tls = tls;
    let deadline = start.checked_add(timeout);

    // Drive the hyper HTTP/1.1 connection.
    let handshake = hyper::client::conn::http1::handshake(io);
    let (mut sender, connection) =
        match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), handshake).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return base.with_failure(http_error("HTTP/1.1 handshake", &e)),
            Err(_) => {
                return base.with_failure(ProbeError {
                    kind: FailureKind::Timeout,
                    message: format!("http/1.1 handshake to {destination} timed out after {timeout:?}"),
                    stage: Some(ProbeStage::Http),
                });
            }
        };
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // An explicit Host header replaces the default authority.
    let mut custom_host: Option<String> = None;
    let default_host: String = match headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("host")) {
        Some((_, v)) => {
            let v = crate::http::shared::wire_authority(v, destination.port(), tls_present);
            custom_host = Some(v.clone());
            v
        }
        None => crate::http::shared::wire_authority(host, destination.port(), tls_present),
    };
    let has_custom = |name: &str| headers.iter().any(|(header, _)| header.eq_ignore_ascii_case(name));
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", default_host);
    if !has_custom("user-agent") {
        builder = builder.header("user-agent", "ip-x");
    }
    if !has_custom("accept") {
        builder = builder.header("accept", "*/*");
    }
    for (name, value) in headers {
        // Framing headers are probe-owned; forwarding them stacks conflicting
        // headers or makes hyper chunk an uncompressed body.
        if (custom_host.is_none() || !name.eq_ignore_ascii_case("host"))
            && !name.eq_ignore_ascii_case("content-length")
            && !name.eq_ignore_ascii_case("transfer-encoding")
        {
            builder = builder.header(*name, *value);
        }
    }
    // Body-less requests use `Empty` (no content-length: 0); box both for a uniform type.
    if let Some(bytes) = body {
        builder = builder.header("content-length", bytes.len().to_string());
    }
    let request_body = body.map_or_else(
        || http_body_util::Empty::<bytes::Bytes>::new().boxed(),
        |bytes| http_body_util::Full::new(bytes::Bytes::copy_from_slice(bytes)).boxed(),
    );
    let request = match builder.body(request_body) {
        Ok(r) => r,
        Err(e) => {
            return base.with_failure(ProbeError {
                kind: FailureKind::Protocol,
                message: format!("could not build http request: {e}"),
                stage: None,
            });
        }
    };

    let ttfb_start = Instant::now();
    let response = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        sender.send_request(request),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return base.with_failure(http_error("http request", &e)),
        Err(_) => {
            return base.with_failure(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("http request to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Http),
            });
        }
    };
    let ttfb_ms = Some(ttfb_start.elapsed().as_millis() as u64);

    // An incomplete body keeps `body_bytes = None`; mid-body errors fail the probe.
    let status = response.status().as_u16();
    let protocol = Some(format!("{:?}", response.version()));
    let location = response
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(crate::http::shared::header_text)
        .map(str::to_string);
    let headers = collect_response_headers(response.headers());
    if let Err(msg) = parse_content_length(response.headers()) {
        return HttpObservation {
            status: Some(status),
            protocol: protocol.clone(),
            location,
            headers,
            ttfb_ms,
            failure: Some(ProbeError {
                kind: FailureKind::Http,
                message: format!("invalid content-length in HTTP/1.1 response: {msg}"),
                stage: None,
            }),
            ..base
        };
    }
    let mut body = response.into_body();
    let no_body = response_has_no_body(method, status);
    let header_only = max_body_bytes == 0;
    let mut collector = BodyCollector::new(max_body_bytes, body_output.is_some(), no_body || header_only);
    if !collector.ended() {
        loop {
            let remaining = crate::time::remaining_timeout(deadline, timeout);
            if remaining.is_zero() {
                break;
            }
            let frame = match tokio::time::timeout(remaining, body.frame()).await {
                Ok(Some(Ok(frame))) => frame,
                Ok(Some(Err(e))) => {
                    return HttpObservation {
                        status: Some(status),
                        protocol: protocol.clone(),
                        location: location.clone(),
                        headers: headers.clone(),
                        body_snippet: collector.snippet_string(),
                        body_capped: collector.body_capped(),
                        ttfb_ms,
                        failure: Some(http_error("HTTP/1.1 body", &e)),
                        ..base
                    };
                }
                Ok(None) => {
                    collector.mark_stream_ended();
                    break;
                }
                Err(_) => break,
            };
            if let Ok(data) = frame.into_data()
                && collector.accept(&data[..])
            {
                break;
            }
        }
    }
    let ended = collector.ended();
    let body_bytes = ended.then_some(collector.bytes_read());
    let body_snippet = collector.snippet_string();
    let body_capped = collector.body_capped() || (header_only && !no_body);
    let latency_ms = ended.then(|| start.elapsed().as_millis() as u64);
    if ended
        && !header_only
        && let Some(path) = body_output
        && let Err(e) = write_body_file_async(path, collector.into_full_body()).await
    {
        eprintln!("Warning: could not write response body to {}: {e}", path.display());
    }

    HttpObservation {
        status: Some(status),
        protocol,
        location,
        headers,
        body_bytes,
        body_capped,
        body_snippet,
        latency_ms,
        ttfb_ms,
        ..base
    }
}
