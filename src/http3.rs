//! HTTP/3 / QUIC probing over the UDP path.
//!
//! A completely separate transport path: UDP + QUIC (TLS 1.3 inside) +
//! HTTP/3, via `quinn` and `h3`. Keeping this distinct from the TCP path makes
//! `TCP/HTTPS PASS / QUIC/HTTP3 FAIL` (and the reverse) observable.

use crate::http::common::{
    BODY_SNIPPET_BYTES, MAX_BODY_BYTES, body_snippet_string, collect_response_headers, parse_content_length,
    push_bounded_body,
};
use crate::model::http::HttpObservation;
use crate::model::tls::TlsObservation;
use crate::model::{FailureKind, ProbeError};
use bytes::Buf;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

static QUIC_CONFIGS: std::sync::LazyLock<std::sync::RwLock<HashMap<bool, QuinnClientConfig>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

fn build_quic_client_config(mode: crate::tls::TlsMode<'_>) -> Result<QuinnClientConfig, String> {
    let rustls_cfg = match mode {
        crate::tls::TlsMode::Roots(roots) => {
            let mut cfg = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS protocols")
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h3".to_vec()];
            cfg
        }
        crate::tls::TlsMode::Insecure => {
            let cfg = crate::tls::insecure_client_config(&[b"h3"], crate::tls::TlsProtocol::Auto);
            (*cfg).clone()
        }
    };
    let quic_cfg = QuicClientConfig::try_from(rustls_cfg).map_err(|e| format!("invalid QUIC config: {e}"))?;
    Ok(QuinnClientConfig::new(Arc::new(quic_cfg)))
}

/// Build a QUIC client configuration for the given trust mode (insecure skips
/// certificate validation, per the `--insecure` CLI flag). Default-roots and
/// insecure configurations are cached per mode so repeated probes do not
/// rebuild rustls roots/VERIFY state.
fn quic_client_config_from(mode: crate::tls::TlsMode<'_>) -> Result<QuinnClientConfig, String> {
    let cache_key = match mode {
        crate::tls::TlsMode::Roots(roots) if std::ptr::eq(roots, crate::tls::roots_ref()) => Some(false),
        crate::tls::TlsMode::Insecure => Some(true),
        crate::tls::TlsMode::Roots(_) => None,
    };
    if let Some(insecure) = cache_key {
        if let Some(config) = QUIC_CONFIGS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&insecure)
        {
            return Ok(config.clone());
        }
        let config = build_quic_client_config(mode)?;
        let mut cache = QUIC_CONFIGS.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        return Ok(cache.entry(insecure).or_insert(config).clone());
    }
    build_quic_client_config(mode)
}

/// Bind a client QUIC endpoint on an ephemeral port suitable for `destination`.
fn client_endpoint(destination: SocketAddr) -> Result<Endpoint, String> {
    let bind_addr: SocketAddr = match destination.ip() {
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static ipv4 bind"),
        IpAddr::V6(_) => "[::]:0".parse().expect("static ipv6 bind"),
    };
    Endpoint::client(bind_addr).map_err(|e| format!("could not bind QUIC endpoint {bind_addr}: {e}"))
}

/// Perform a single HTTP/3 request over QUIC to `destination` (its IP)
/// presenting `host` as the server name, bounded by `timeout`.
///
/// `path` is the request target (e.g. `/`, `/healthz`). Extra `headers`
/// (each `name`, `value`) are sent verbatim on the request.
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
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe`] trusting an explicit root store, for verifying QUIC fixtures.
#[allow(clippy::too_many_arguments)] // destination/host/method/path/headers/body/timeout/roots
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
        MAX_BODY_BYTES,
        None,
    )
    .await
}

/// [`probe`] with a configurable body-read cap and optional `--output-body`
/// capture.
#[allow(clippy::too_many_arguments)] // destination/host/method/path/headers/body/timeout/max/output
pub async fn probe_output(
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
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Roots(crate::tls::roots_ref()),
        max_body_bytes,
        output,
    )
    .await
}

/// [`probe_insecure`] with a configurable body-read cap and optional
/// `--output-body` capture.
#[allow(clippy::too_many_arguments)] // destination/host/method/path/headers/body/timeout/max/output
pub async fn probe_insecure_output(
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
    probe_impl(
        destination,
        host,
        method,
        path,
        headers,
        body,
        timeout,
        crate::tls::TlsMode::Insecure,
        max_body_bytes,
        output,
    )
    .await
}

/// Shared probe body for the given trust mode.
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
    max_body_bytes: u64,
    body_output: Option<&std::path::Path>,
) -> HttpObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    // Name the protocol up front so a *failed* observation keeps its identity:
    // the QUIC diagnostics and the QUIC-only filtering signal match on
    // `protocol == "HTTP/3"`, so a failed h3 probe that lost its protocol
    // would be invisible to them.
    let mut base = HttpObservation {
        protocol: Some("HTTP/3".to_string()),
        ..HttpObservation::base(destination, host, method, path)
    };
    if let Err(message) = crate::http::common::validate_h2_h3_request_headers(headers) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
        });
    }
    // Validate the presented name before binding a UDP socket, matching the
    // TLS/H1/H2 paths: an invalid SNI is a caller error, not a QUIC failure
    // after network setup.
    if crate::tls::server_name(host).is_none() {
        return base.with_failure(failure(
            FailureKind::Protocol,
            format!("cannot use {host:?} as a server name"),
        ));
    }

    let mut endpoint = match client_endpoint(destination) {
        Ok(e) => e,
        Err(msg) => return base.with_failure(failure(FailureKind::Other, msg)),
    };
    let config = match quic_client_config_from(mode) {
        Ok(c) => c,
        Err(msg) => return base.with_failure(failure(FailureKind::Other, msg)),
    };
    endpoint.set_default_client_config(config);

    // QUIC handshake (UDP), bounded. The server name is bracket-stripped: a
    // bracketed IPv6-literal target (`Target::parse("[::1]", _)`) would
    // otherwise reach quinn's crypto layer as `ServerName::try_from("[::1]")`
    // → `InvalidServerName`, breaking HTTP/3 before any packet is sent.
    let connecting = match endpoint.connect(destination, crate::http::common::wire_host(host)) {
        Ok(c) => c,
        Err(e) => return base.with_failure(failure(FailureKind::Quic, format!("quic connect failed: {e}"))),
    };
    // The QUIC handshake time is measurable relative to just before the
    // connect future is driven, and is recorded on the TLS observation (the
    // h1/h2 TLS observations carry their handshake latency too).
    let handshake_start = Instant::now();
    let quic_conn = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let kind = classify_quic_handshake_error(&e);
            return base.with_failure(failure(kind, format!("quic handshake failed: {e}")));
        }
        Err(_) => {
            // A QUIC handshake timeout is almost always "the endpoint does not
            // speak HTTP/3" or "UDP/443 is filtered" (both silent), while TCP/
            // TLS may be fine — say so, or the operator cannot tell a missing
            // h3 deployment from a blocked UDP path.
            return base.with_failure(failure(
                FailureKind::Timeout,
                format!(
                    "quic handshake to {destination} timed out after {timeout:?} \
                     (the endpoint may not support HTTP/3, or UDP/443 may be filtered)"
                ),
            ));
        }
    };
    let tls_handshake_ms = handshake_start.elapsed().as_millis() as u64;
    // The QUIC/TLS handshake is complete at this point; record it before any
    // later HTTP/3-layer failure so the observation retains the TLS evidence.
    base.tls = Some(quic_tls_summary(&quic_conn, destination, host, tls_handshake_ms));

    // HTTP/3 connection over the QUIC connection.
    let h3_quinn = h3_quinn::Connection::new(quic_conn.clone());
    let (driver, mut send_request) = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        h3::client::new(h3_quinn),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return base.with_failure(failure(FailureKind::Http, format!("http/3 setup failed: {e}"))),
        Err(_) => {
            return base.with_failure(failure(
                FailureKind::Timeout,
                format!("http/3 setup to {destination} timed out after {timeout:?}"),
            ));
        }
    };
    tokio::spawn(async move {
        let mut driver = driver;
        let _ = driver.wait_idle().await;
    });

    // An explicit `host` header replaces the default in both the URI authority
    // (which drives h3's :authority) and the `host` header, instead of stacking
    // a second malformed Host on top of the default (RFC 7230 §5.4).
    let custom_host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| *v);
    let effective_host = custom_host.unwrap_or(host);
    // Both the URI authority (which drives h3's `:authority`) and the `host`
    // header re-bracket an IPv6 literal (`https://[::1]/`, `host: [::1]:8443`)
    // through the shared authority helpers, so the two wire forms agree
    // (RFC 9114 §4.3.1 requires them to match). An override already naming a
    // port is honored verbatim by both. Each names the destination port when
    // it is not 443, so host+port vhosting routes.
    let uri = format!(
        "https://{}{path}",
        crate::http::common::uri_authority_at(effective_host, destination.port())
    );
    let has_custom = |name: &str| headers.iter().any(|(header, _)| header.eq_ignore_ascii_case(name));
    let mut builder = hyper::Request::builder().method(method).uri(uri).header(
        "host",
        crate::http::common::wire_authority(effective_host, destination.port(), true),
    );
    if !has_custom("user-agent") {
        builder = builder.header("user-agent", "ip-tools");
    }
    if !has_custom("accept") {
        builder = builder.header("accept", "*/*");
    }
    for (name, value) in headers {
        // An explicit `content-length` header is always skipped: the probe is
        // the single authority for framing (computed from the actual body, or
        // omitted when there is no body). Otherwise a user-supplied value either
        // stacks a second header (RFC 9114 §4.1) or announces bytes that are
        // never sent, hanging the server.
        if (custom_host.is_none() || !name.eq_ignore_ascii_case("host")) && !name.eq_ignore_ascii_case("content-length")
        {
            builder = builder.header(*name, *value);
        }
    }
    // A request body is announced with an explicit content-length.
    let builder = match body {
        Some(bytes) => builder.header("content-length", bytes.len().to_string()),
        None => builder,
    };
    let request = match builder.body(()) {
        Ok(r) => r,
        Err(e) => return base.with_failure(failure(FailureKind::Protocol, format!("could not build request: {e}"))),
    };

    let req_stream = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        send_request.send_request(request),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return base.with_failure(failure(FailureKind::Http, format!("http/3 request failed: {e}"))),
        Err(_) => {
            return base.with_failure(failure(
                FailureKind::Timeout,
                format!("http/3 request to {destination} timed out after {timeout:?}"),
            ));
        }
    };
    let (mut send_stream, mut recv_stream) = req_stream.split();
    // TTFB is measured from the start of the request (matching HTTP/1.1 and
    // HTTP/2, whose TTFB includes request upload) until the final response
    // headers arrive. The upload runs concurrently with response reception so
    // an early 413/401/302 response is observed instead of being hidden behind
    // a body-send that stalls on QUIC flow control.
    let ttfb_start = Instant::now();
    let response = {
        let upload = async {
            if let Some(bytes) = body {
                match tokio::time::timeout(
                    crate::time::remaining_timeout(deadline, timeout),
                    send_stream.send_data(bytes::Bytes::copy_from_slice(bytes)),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return Err(failure(FailureKind::Http, format!("http/3 body send failed: {e}")));
                    }
                    Err(_) => {
                        return Err(failure(
                            FailureKind::Timeout,
                            format!("http/3 body send to {destination} timed out after {timeout:?}"),
                        ));
                    }
                }
            }
            // Finalize the request stream (FIN). A failure or a stall here means
            // the request side never completed — blame the request, not a later
            // response timeout (which would otherwise mislabel an un-flushable
            // upload).
            match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), send_stream.finish()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(failure(FailureKind::Http, format!("http/3 request finish failed: {e}"))),
                Err(_) => Err(failure(
                    FailureKind::Timeout,
                    format!("http/3 request finish to {destination} timed out after {timeout:?}"),
                )),
            }
        };
        let response_future = async {
            loop {
                let response = recv_stream
                    .recv_response()
                    .await
                    .map_err(|e| failure(FailureKind::Http, format!("http/3 response failed: {e}")))?;
                // 1xx interim responses (e.g. 103 Early Hints, 100 Continue) are
                // not the final response; keep waiting for the first non-1xx head.
                if response.status().is_informational() {
                    continue;
                }
                return Ok::<_, ProbeError>(response);
            }
        };
        tokio::pin!(upload);
        tokio::pin!(response_future);
        let mut upload_done = false;
        let mut upload_error: Option<ProbeError> = None;

        loop {
            if upload_done {
                match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), &mut response_future)
                    .await
                {
                    Ok(Ok(response)) => break response,
                    Ok(Err(err)) => {
                        // Preserve the more specific upload error when the peer
                        // reset the request stream without serving a response.
                        return base.with_failure(upload_error.unwrap_or(err));
                    }
                    Err(_) => {
                        if let Some(err) = upload_error {
                            return base.with_failure(err);
                        }
                        return base.with_failure(failure(
                            FailureKind::Timeout,
                            format!("http/3 response from {destination} timed out after {timeout:?}"),
                        ));
                    }
                }
            }
            tokio::select! {
                biased;
                response = &mut response_future => match response {
                    Ok(response) => break response,
                    Err(err) => return base.with_failure(upload_error.unwrap_or(err)),
                },
                upload = &mut upload => {
                    upload_done = true;
                    if let Err(err) = upload {
                        // A server may answer early (e.g. 413) and reset its
                        // receive side while the upload is still in flight;
                        // keep polling the separate receive half for that
                        // response before surfacing the send error.
                        upload_error = Some(err);
                    }
                }
            }
        }
    };
    let ttfb_ms = Some(ttfb_start.elapsed().as_millis() as u64);

    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(crate::http::common::header_text)
        .map(str::to_string);
    let headers = collect_response_headers(response.headers());
    let failure_observation = |message: String, snippet: Option<String>, body_capped: bool| {
        let mut obs = base.clone();
        obs.status = Some(status);
        obs.location.clone_from(&location);
        obs.headers.clone_from(&headers);
        obs.body_capped = body_capped;
        obs.body_snippet = snippet;
        obs.ttfb_ms = ttfb_ms;
        obs.failure = Some(failure(FailureKind::Http, message));
        obs
    };
    let declared_length = match parse_content_length(response.headers()) {
        Ok(length) => length,
        Err(msg) => {
            return failure_observation(format!("invalid content-length in HTTP/3 response: {msg}"), None, false);
        }
    };
    // HEAD, 204, 205 and 304 responses carry no response body; any DATA frame
    // is a framing violation regardless of Content-Length (which may describe
    // the would-be GET body for HEAD/304).
    let no_body = method.eq_ignore_ascii_case("HEAD") || matches!(status, 204 | 205 | 304);
    let expected_actual_length = if no_body { Some(0) } else { declared_length };

    // Read the (bounded) response body. `ended` distinguishes a body that
    // completed (end-of-stream reached, or the cap) from one that stalled:
    // a read that times out mid-body must leave the response visibly
    // incomplete (`None`) rather than appearing as a full reply. A transport
    // error mid-body is a failed observation, already returned above.
    let mut bytes_read: u64 = 0;
    let mut ended = false;
    let mut stream_ended = false;
    let mut body_capped = false;
    let mut snippet: Vec<u8> = Vec::with_capacity(BODY_SNIPPET_BYTES);
    let mut full_body: Vec<u8> = Vec::new();
    // The whole request + body exchange shares the probe's one wall-clock
    // deadline: a slow handshake leaves less time for the body, and a
    // slow-dripping body cannot keep extending the timeout.
    let mut cap_reached = false;
    loop {
        let remaining = crate::time::remaining_timeout(deadline, timeout);
        if remaining.is_zero() {
            break;
        }
        let chunk = match tokio::time::timeout(remaining, recv_stream.recv_data()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => {
                ended = true;
                stream_ended = true;
                break;
            }
            Err(_) => break, // body read timed out before completion
            Ok(Err(e)) => {
                return failure_observation(
                    format!("http/3 body failed: {e}"),
                    body_snippet_string(&snippet, body_capped || (bytes_read as usize) > snippet.len()),
                    body_capped,
                );
            }
        };
        let data = chunk.chunk();
        if let Some(expected) = expected_actual_length {
            let incoming = data.len() as u64;
            if incoming > 0 && bytes_read.saturating_add(incoming) > expected {
                return failure_observation(
                    format!("HTTP/3 response body exceeds content-length ({expected} bytes)"),
                    body_snippet_string(&snippet, body_capped || (bytes_read as usize) > snippet.len()),
                    body_capped,
                );
            }
        }
        if cap_reached {
            // The previous chunk landed exactly on the cap. Only a further
            // non-empty frame proves the body is longer than the cap.
            if data.is_empty() {
                continue;
            }
            body_capped = true;
            ended = true;
            break;
        }
        let status = push_bounded_body(
            &mut snippet,
            body_output.is_some().then_some(&mut full_body),
            &mut bytes_read,
            max_body_bytes,
            data,
        );
        if status.overflowed {
            ended = true;
            body_capped = true;
            break;
        }
        cap_reached = status.cap_reached;
    }
    // A Content-Length that declared more bytes than arrived at stream end is
    // a framing failure, not a completed response. A body stopped early by
    // `max_body_bytes` is instead reported as capped and is not an underflow.
    if stream_ended
        && let Some(expected) = expected_actual_length
        && bytes_read != expected
    {
        return failure_observation(
            format!(
                "HTTP/3 response body length mismatch: content-length declared {expected} bytes, received {bytes_read}"
            ),
            body_snippet_string(&snippet, body_capped || (bytes_read as usize) > snippet.len()),
            body_capped,
        );
    }

    let body_snippet = body_snippet_string(&snippet, body_capped || (bytes_read as usize) > snippet.len());
    // Snapshot the probe latency before the optional file write: the capture
    // artifact is an output side effect, not part of the network round trip.
    let latency_ms = ended.then(|| start.elapsed().as_millis() as u64);
    if ended
        && let Some(path) = body_output
        && let Err(e) = crate::http::common::write_body_to_file(path, &full_body)
    {
        eprintln!("Warning: could not write response body to {}: {e}", path.display());
    }
    HttpObservation {
        status: Some(status),
        protocol: Some("HTTP/3".to_string()),
        location,
        headers,
        body_bytes: ended.then_some(bytes_read),
        body_capped,
        body_snippet,
        latency_ms,
        ttfb_ms,
        ..base
    }
}

/// Map a QUIC handshake failure to a [`FailureKind`], preserving a local peer
/// certificate validation failure as `Certificate` instead of lumping it into
/// the generic transport/QUIC bucket (parity with the TLS probe).
fn classify_quic_handshake_error(error: &quinn::ConnectionError) -> FailureKind {
    let classify_crypto_alert = |code: u64| {
        if !(0x100..=0x1ff).contains(&code) {
            return None;
        }
        let alert = (code & 0xff) as u8;
        matches!(
            alert,
            0x29 | 0x2a..=0x2e | 0x30 | 0x6f..=0x72 | 0x74
        )
        .then_some(FailureKind::Certificate)
    };
    match error {
        quinn::ConnectionError::TimedOut => FailureKind::Timeout,
        quinn::ConnectionError::TransportError(t) => {
            if let Some(kind) = classify_crypto_alert(u64::from(t.code)) {
                return kind;
            }
            // A locally generated rustls verification error surfaces as a
            // PROTOCOL_VIOLATION transport error whose reason names the
            // rejected certificate rather than a crypto alert code.
            if t.reason.to_ascii_lowercase().contains("certificate") {
                return FailureKind::Certificate;
            }
            FailureKind::Quic
        }
        quinn::ConnectionError::ConnectionClosed(close) => {
            classify_crypto_alert(u64::from(close.error_code)).unwrap_or(FailureKind::Quic)
        }
        _ => FailureKind::Quic,
    }
}

/// Capture the (minimal) TLS/QUIC negotiated parameters for the observation.
fn quic_tls_summary(
    conn: &quinn::Connection,
    destination: SocketAddr,
    host: &str,
    tls_handshake_ms: u64,
) -> TlsObservation {
    let alpn = conn
        .handshake_data()
        .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hd| hd.protocol.clone())
        .map(|p| String::from_utf8_lossy(&p).into_owned());
    // The peer's certificate chain: quinn exposes it only via `peer_identity()`
    // (the rustls `TlsSession` identity is a `Vec<CertificateDer>`). Surfacing
    // it gives the h3 report the same `cert :` row and `covers <host>: yes/no`
    // verdict the README promises and h1/h2 already show — and under
    // `--insecure`, where chain validation is skipped, coverage is the only
    // wrong-host/wildcard-mismatch signal on the QUIC path too.
    let certificate = conn
        .peer_identity()
        .and_then(|ident| ident.downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>().ok())
        .and_then(|chain| chain.first().cloned())
        .and_then(|der| crate::tls::cert_summary(&der));
    TlsObservation {
        destination,
        // The SNI actually presented on the wire is the bracket-stripped form
        // (`[::1]` would be rejected by quinn's ServerName), so record that
        // rather than the raw (possibly bracketed) target host.
        sni: crate::http::common::wire_host(host).to_string(),
        success: true,
        version: Some("TLSv1.3".to_string()),
        cipher: None,
        alpn,
        certificate,
        latency_ms: Some(tls_handshake_ms),
        failure: None,
    }
}

const fn failure(kind: FailureKind, message: String) -> ProbeError {
    ProbeError { kind, message }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_idle_timeout_is_classified_as_timeout() {
        assert_eq!(
            classify_quic_handshake_error(&quinn::ConnectionError::TimedOut),
            FailureKind::Timeout
        );
    }
}
