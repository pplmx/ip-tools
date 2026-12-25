use crate::http::shared::{
    BodyCollector, MAX_BODY_BYTES, collect_response_headers, parse_content_length, response_has_no_body,
    validate_probe_inputs, validate_request_authority, write_body_file_async,
};
use crate::http::{HttpProbeOptions, HttpTrust};
use crate::model::http::HttpObservation;
use crate::model::tls::TlsObservation;
use crate::model::{FailureKind, ProbeError, ProbeStage};
use bytes::Buf;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

static QUIC_CONFIGS: std::sync::LazyLock<std::sync::RwLock<HashMap<bool, QuinnClientConfig>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

fn quic_client_config(mode: crate::tls::TlsMode<'_>) -> Result<QuinnClientConfig, String> {
    let build = || -> Result<QuinnClientConfig, String> {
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
    };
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
        let config = build()?;
        let mut cache = QUIC_CONFIGS.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        return Ok(cache.entry(insecure).or_insert(config).clone());
    }
    build()
}

fn client_endpoint(destination: SocketAddr) -> Result<Endpoint, String> {
    let bind_addr: SocketAddr = match destination.ip() {
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static ipv4 bind"),
        IpAddr::V6(_) => "[::]:0".parse().expect("static ipv6 bind"),
    };
    Endpoint::client(bind_addr).map_err(|e| format!("could not bind QUIC endpoint {bind_addr}: {e}"))
}

/// Probe one destination over HTTP/3/QUIC.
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
        MAX_BODY_BYTES,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
/// [`probe`] with body cap and optional capture path.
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

#[allow(clippy::too_many_arguments)]
/// [`probe_insecure`] with body cap and optional capture path.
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

/// Probe one destination over HTTP/3/QUIC using shared options.
///
/// QUIC always uses TLS 1.3; `plain` and `TlsProtocol::Tls12` are rejected
/// before any network I/O. `TlsProtocol::Auto` and `TlsProtocol::Tls13` are
/// accepted.
pub async fn probe_with_options(destination: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    if options.plain {
        return crate::http::shared::unsupported_plain(
            destination,
            options.host,
            options.method,
            options.path,
            "HTTP/3",
        );
    }
    if matches!(options.protocol, crate::tls::TlsProtocol::Tls12) {
        let base = HttpObservation {
            protocol: Some("HTTP/3".to_string()),
            ..HttpObservation::base(destination, options.host, options.method, options.path)
        };
        return base.with_failure(ProbeError {
            kind: FailureKind::Protocol,
            message: "TLS 1.2 is not supported for HTTP/3 (QUIC always uses TLS 1.3)".to_string(),
            stage: Some(ProbeStage::Http),
        });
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
        options.max_body_bytes,
        options.output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)] // one request/response exchange sharing the probe deadline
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
    let mut base = HttpObservation {
        protocol: Some("HTTP/3".to_string()),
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
        return base.with_failure(failure(FailureKind::Protocol, message));
    }
    if crate::tls::server_name(host).is_none() {
        return base.with_failure(failure(
            FailureKind::Protocol,
            format!("cannot use {host:?} as a server name"),
        ));
    }
    let custom_host = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| *v);
    let effective_host = custom_host.unwrap_or(host);
    if let Err(message) = validate_request_authority(effective_host, destination.port()) {
        return base.with_failure(failure(FailureKind::Protocol, message));
    }

    let mut endpoint = match client_endpoint(destination) {
        Ok(e) => e,
        Err(msg) => return base.with_failure(failure(FailureKind::Other, msg)),
    };
    let config = match quic_client_config(mode) {
        Ok(c) => c,
        Err(msg) => return base.with_failure(failure(FailureKind::Other, msg)),
    };
    endpoint.set_default_client_config(config);

    let connecting = match endpoint.connect(destination, crate::http::shared::wire_host(host)) {
        Ok(c) => c,
        Err(e) => return base.with_failure(failure(FailureKind::Quic, format!("quic connect failed: {e}"))),
    };
    let handshake_start = Instant::now();
    let quic_conn = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let kind = classify_quic_error(&e);
            let stage = if kind == FailureKind::Certificate {
                ProbeStage::Tls
            } else {
                ProbeStage::Quic
            };
            return base.with_failure(failure_at(kind, stage, format!("quic handshake failed: {e}")));
        }
        Err(_) => {
            return base.with_failure(failure_at(
                FailureKind::Timeout,
                ProbeStage::Quic,
                format!(
                    "quic handshake to {destination} timed out after {timeout:?} \
                     (the endpoint may not support HTTP/3, or UDP/443 may be filtered)"
                ),
            ));
        }
    };
    let tls_handshake_ms = handshake_start.elapsed().as_millis() as u64;
    base.tls = Some(quic_tls_summary(&quic_conn, destination, host, tls_handshake_ms));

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

    let uri = format!(
        "https://{}{path}",
        crate::http::shared::uri_authority_at(effective_host, destination.port())
    );
    let has_custom = |name: &str| headers.iter().any(|(header, _)| header.eq_ignore_ascii_case(name));
    let mut builder = hyper::Request::builder().method(method).uri(uri).header(
        "host",
        crate::http::shared::wire_authority(effective_host, destination.port(), true),
    );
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
        Err(e) => return base.with_failure(failure(FailureKind::Protocol, format!("could not build request: {e}"))),
    };

    let ttfb_start = Instant::now();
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
        match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), send_stream.finish()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(failure(FailureKind::Http, format!("http/3 request finish failed: {e}"))),
            Err(_) => Err(failure(
                FailureKind::Timeout,
                format!("http/3 request finish to {destination} timed out after {timeout:?}"),
            )),
        }
    };
    tokio::pin!(upload);
    let mut upload_done = false;
    let mut upload_error: Option<ProbeError> = None;
    let response = {
        let response_future = async {
            loop {
                let response = recv_stream
                    .recv_response()
                    .await
                    .map_err(|e| failure(FailureKind::Http, format!("http/3 response failed: {e}")))?;
                if response.status().is_informational() {
                    continue;
                }
                return Ok::<_, ProbeError>(response);
            }
        };
        tokio::pin!(response_future);

        loop {
            if upload_done {
                match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), &mut response_future)
                    .await
                {
                    Ok(Ok(response)) => break response,
                    Ok(Err(err)) => {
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
                upload_result = &mut upload => {
                    upload_done = true;
                    if let Err(err) = upload_result {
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
        .and_then(crate::http::shared::header_text)
        .map(str::to_string);
    let headers = collect_response_headers(response.headers());
    let failure_observation = |kind: FailureKind, message: String, snippet: Option<String>, body_capped: bool| {
        let mut obs = base.clone();
        obs.status = Some(status);
        obs.location.clone_from(&location);
        obs.headers.clone_from(&headers);
        obs.body_capped = body_capped;
        obs.body_snippet = snippet;
        obs.ttfb_ms = ttfb_ms;
        obs.failure = Some(failure(kind, message));
        obs
    };
    let declared_length = match parse_content_length(response.headers()) {
        Ok(length) => length,
        Err(msg) => {
            return failure_observation(
                FailureKind::Http,
                format!("invalid content-length in HTTP/3 response: {msg}"),
                None,
                false,
            );
        }
    };
    let no_body = response_has_no_body(method, status);
    let expected_actual_length = if no_body { Some(0) } else { declared_length };

    let header_only = max_body_bytes == 0;
    let mut collector = BodyCollector::new(max_body_bytes, body_output.is_some(), no_body || header_only);
    let mut stream_ended = false;
    if !collector.ended() {
        loop {
            let remaining = crate::time::remaining_timeout(deadline, timeout);
            if remaining.is_zero() {
                break;
            }
            let step = tokio::time::timeout(remaining, async {
                tokio::select! {
                    biased;
                    received = recv_stream.recv_data() => Some(received),
                    upload_result = &mut upload, if !upload_done => {
                        upload_done = true;
                        if let Err(err) = upload_result {
                            upload_error = Some(err);
                        }
                        None
                    }
                }
            })
            .await;
            let chunk = match step {
                Err(_) => {
                    if let Some(err) = upload_error.take() {
                        return failure_observation(
                            err.kind,
                            err.message,
                            collector.snippet_string(),
                            collector.body_capped(),
                        );
                    }
                    break;
                }
                Ok(None) => continue,
                Ok(Some(Ok(Some(chunk)))) => chunk,
                Ok(Some(Ok(None))) => {
                    collector.mark_stream_ended();
                    stream_ended = true;
                    break;
                }
                Ok(Some(Err(e))) => {
                    let (kind, message) = upload_error.take().map_or_else(
                        || (FailureKind::Http, format!("http/3 body failed: {e}")),
                        |err| (err.kind, err.message),
                    );
                    return failure_observation(kind, message, collector.snippet_string(), collector.body_capped());
                }
            };
            let data = chunk.chunk();
            if let Some(expected) = expected_actual_length {
                let incoming = data.len() as u64;
                if incoming > 0 && collector.bytes_read().saturating_add(incoming) > expected {
                    return failure_observation(
                        FailureKind::Http,
                        format!("HTTP/3 response body exceeds content-length ({expected} bytes)"),
                        collector.snippet_string(),
                        collector.body_capped(),
                    );
                }
            }
            if collector.accept(data) {
                break;
            }
        }
    }
    if stream_ended
        && let Some(expected) = expected_actual_length
        && collector.bytes_read() != expected
    {
        return failure_observation(
            FailureKind::Http,
            format!(
                "HTTP/3 response body length mismatch: content-length declared {expected} bytes, received {}",
                collector.bytes_read()
            ),
            collector.snippet_string(),
            collector.body_capped(),
        );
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
        protocol: Some("HTTP/3".to_string()),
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

fn classify_quic_error(error: &quinn::ConnectionError) -> FailureKind {
    let classify_crypto_alert = |code: u64| {
        if !(0x100..=0x1ff).contains(&code) {
            return None;
        }
        let alert = (code & 0xff) as u8;
        matches!(alert, 0x2a..=0x2e | 0x30 | 0x71..=0x72 | 0x74).then_some(FailureKind::Certificate)
    };
    match error {
        quinn::ConnectionError::TimedOut => FailureKind::Timeout,
        quinn::ConnectionError::TransportError(t) => {
            if let Some(kind) = classify_crypto_alert(u64::from(t.code)) {
                return kind;
            }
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

const QUIC_TLS_VERSION: &str = "TLSv1.3";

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
    let certificate = conn
        .peer_identity()
        .and_then(|ident| ident.downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>().ok())
        .and_then(|chain| chain.first().cloned())
        .and_then(|der| crate::tls::cert_summary(&der));
    TlsObservation {
        destination,
        sni: crate::http::shared::wire_host(host).to_string(),
        success: true,
        version: Some(QUIC_TLS_VERSION.to_string()),
        cipher: None,
        alpn,
        certificate,
        latency_ms: Some(tls_handshake_ms),
        failure: None,
    }
}

const fn failure_at(kind: FailureKind, stage: ProbeStage, message: String) -> ProbeError {
    ProbeError {
        kind,
        message,
        stage: Some(stage),
    }
}

const fn failure(kind: FailureKind, message: String) -> ProbeError {
    let stage = match kind {
        FailureKind::Quic => ProbeStage::Quic,
        FailureKind::TlsHandshake | FailureKind::Certificate => ProbeStage::Tls,
        _ => ProbeStage::Http,
    };
    failure_at(kind, stage, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_idle_timeout_is_classified_as_timeout() {
        assert_eq!(
            classify_quic_error(&quinn::ConnectionError::TimedOut),
            FailureKind::Timeout
        );
    }

    #[test]
    fn crypto_alerts_classify_only_certificate_failures() {
        let closed = |alert: u8| {
            quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
                error_code: quinn::TransportErrorCode::crypto(alert),
                frame_type: None,
                reason: bytes::Bytes::new(),
            })
        };
        for alert in [42, 43, 44, 45, 46, 48, 113, 114, 116] {
            assert_eq!(
                classify_quic_error(&closed(alert)),
                FailureKind::Certificate,
                "alert {alert} is certificate-related"
            );
        }
        for alert in [41, 112, 115] {
            assert_eq!(
                classify_quic_error(&closed(alert)),
                FailureKind::Quic,
                "alert {alert} is not a certificate-validation failure"
            );
        }
        assert_eq!(QUIC_TLS_VERSION, "TLSv1.3");
    }
}
