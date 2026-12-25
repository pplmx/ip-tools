use crate::http::shared::{
    BodyCollector, MAX_BODY_BYTES, build_failed_tls_observation, build_tls_observation, collect_response_headers,
    http_error, response_has_no_body, validate_probe_inputs, validate_request_authority, write_body_file_async,
};
use crate::http::{HttpProbeOptions, HttpTrust};
use crate::model::http::HttpObservation;
use crate::model::{FailureKind, ProbeError, ProbeStage};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Probe one destination over HTTPS/HTTP/2.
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

#[allow(clippy::too_many_arguments)]
/// [`probe`] with an explicit TLS protocol version.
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

#[allow(clippy::too_many_arguments)]
/// [`probe`] trusting an explicit root store.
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

/// [`probe`] without certificate validation.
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

#[allow(clippy::too_many_arguments)]
/// [`probe_with_version`] with body cap and optional capture path.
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

#[allow(clippy::too_many_arguments)]
/// [`probe_insecure`] with an explicit TLS protocol version.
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

#[allow(clippy::too_many_arguments)]
/// [`probe_insecure_with_version`] with body cap and capture path.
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

/// Probe one destination over HTTPS/HTTP/2 using shared options.
pub async fn probe_with_options(destination: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    if options.plain {
        return crate::http::shared::unsupported_plain(
            destination,
            options.host,
            options.method,
            options.path,
            "HTTP/2",
        );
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
    let mut base = HttpObservation {
        protocol: Some("HTTP/2".to_string()),
        ..HttpObservation::base(destination, host, method, path)
    };
    if let Err(message) = crate::http::shared::validate_h2_h3_request_headers(headers) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }
    if let Err(message) = validate_probe_inputs(method, path, headers, body, max_body_bytes) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }
    let custom_host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| *v);
    let effective_host = custom_host.unwrap_or(host);
    if let Err(message) = validate_request_authority(effective_host, destination.port()) {
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message,
            stage: Some(ProbeStage::Http),
        });
    }

    let connect_budget = crate::time::remaining_timeout(deadline, timeout);
    let conn =
        match crate::tls::connect_to(destination, host, crate::tls::ALPN_H2, connect_budget, mode, protocol).await {
            Ok(c) => c,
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
    let tls_obs = build_tls_observation(&conn, destination, host);
    base.tls = Some(tls_obs);

    let (mut send_request, connection) = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        h2::client::handshake(conn.stream),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return base.with_failure(http_error("HTTP/2 handshake", &e)),
        Err(_) => {
            return base.with_failure(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("http/2 handshake to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Http),
            });
        }
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let uri = format!(
        "https://{}{path}",
        crate::http::shared::uri_authority_at(effective_host, destination.port())
    );
    let has_custom = |name: &str| headers.iter().any(|(header, _)| header.eq_ignore_ascii_case(name));
    let mut builder = hyper::Request::builder().method(method).uri(uri);
    if !has_custom("user-agent") {
        builder = builder.header("user-agent", "ip-x");
    }
    if !has_custom("accept") {
        builder = builder.header("accept", "*/*");
    }
    for (name, value) in headers {
        if (custom_host.is_none() || !name.eq_ignore_ascii_case("host")) && !name.eq_ignore_ascii_case("content-length")
        {
            builder = builder.header(*name, *value);
        }
    }
    let builder = match body {
        Some(bytes) => builder.header("content-length", bytes.len().to_string()),
        None => builder,
    };
    let request = match builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            return base.with_failure(ProbeError {
                kind: FailureKind::Protocol,
                message: format!("could not build http/2 request: {e}"),
                stage: None,
            });
        }
    };

    let ttfb_start = Instant::now();
    let (response_future, mut send_stream) = match send_request.send_request(request, body.is_none()) {
        Ok(pair) => pair,
        Err(e) => return base.with_failure(http_error("http/2 request", &e)),
    };
    let send_error = if let Some(bytes) = body
        && let Err(e) = send_stream.send_data(bytes::Bytes::copy_from_slice(bytes), true)
    {
        Some(http_error("http/2 body send", &e))
    } else {
        None
    };
    let response = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), response_future).await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            return base.with_failure(send_error.unwrap_or_else(|| http_error("http/2 response", &e)));
        }
        Err(_) => {
            return base.with_failure(send_error.unwrap_or_else(|| ProbeError {
                kind: FailureKind::Timeout,
                message: format!("http/2 request to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Http),
            }));
        }
    };
    let ttfb_ms = Some(ttfb_start.elapsed().as_millis() as u64);

    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(crate::http::shared::header_text)
        .map(str::to_string);
    let headers = collect_response_headers(response.headers());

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
            let chunk = match tokio::time::timeout(remaining, body.data()).await {
                Ok(Some(Ok(chunk))) => chunk,
                Ok(Some(Err(e)))
                    if e.is_reset() && e.reason() == Some(h2::Reason::NO_ERROR) && body.is_end_stream() =>
                {
                    collector.mark_stream_ended();
                    break;
                }
                Ok(Some(Err(e))) => {
                    return HttpObservation {
                        status: Some(status),
                        location: location.clone(),
                        headers: headers.clone(),
                        body_snippet: collector.snippet_string(),
                        body_capped: collector.body_capped(),
                        ttfb_ms,
                        failure: Some(http_error("http/2 body", &e)),
                        ..base
                    };
                }
                Ok(None) => {
                    collector.mark_stream_ended();
                    break;
                }
                Err(_) => break,
            };
            let _ = body.flow_control().release_capacity(chunk.len());
            if collector.accept(&chunk[..]) {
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
        protocol: Some("HTTP/2".to_string()),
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
