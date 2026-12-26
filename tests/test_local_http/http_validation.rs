use crate::common::*;
use std::sync::Arc;

#[allow(deprecated)] // rustls deprecates the ring provider; the crate runs on ring.
async fn raw_h2_body_server(content_length: &'static str, body: &'static [u8]) -> SocketAddr {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate raw h2 cert");
    let key_der =
        rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .expect("build raw h2 TLS config");
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind raw h2 listener");
    let addr = listener.local_addr().expect("raw h2 local addr");
    tokio::spawn(async move {
        while let Ok((tcp, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(request) = connection.accept().await {
                    let Ok((_request, mut respond)) = request else {
                        return;
                    };
                    let response = hyper::Response::builder()
                        .status(200)
                        .header("content-length", content_length)
                        .body(())
                        .expect("raw h2 response");
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    if send.send_data(bytes::Bytes::from_static(body), true).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_times_out_when_server_never_responds() {
    let fixture = FixtureServer::start().await;
    let obs = http3_probe(
        fixture.udp_addr(),
        http_insecure("quiesce.invalid", "GET", "/", Duration::from_millis(600)),
    )
    .await;
    assert!(
        obs.failure.is_some() && obs.status.is_none(),
        "a hung h3 server must not report success: {obs:?}"
    );
    assert_eq!(
        obs.failure.as_ref().expect("failure").kind,
        ip_x::FailureKind::Timeout,
        "expected a clean Timeout, got {obs:?}"
    );
    assert!(
        obs.tls.is_some(),
        "the QUIC handshake succeeded, so the failed response must retain TLS evidence: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_and_http3_reject_plain_options_before_network_io() {
    let destination = "127.0.0.1:1".parse().expect("destination");
    for (protocol, observation) in [
        (
            "HTTP/2",
            http2::probe_with_options(
                destination,
                ip_x::http::HttpProbeOptions::new("localhost", "GET", "/", timeout()).plain(true),
            )
            .await,
        ),
        (
            "HTTP/3",
            http3::probe_with_options(
                destination,
                ip_x::http::HttpProbeOptions::new("localhost", "GET", "/", timeout()).plain(true),
            )
            .await,
        ),
    ] {
        assert_eq!(observation.destination, destination);
        assert_eq!(observation.protocol.as_deref(), Some(protocol));
        let failure = observation.failure.expect("plain mode must be rejected");
        assert_eq!(failure.kind, ip_x::FailureKind::Protocol);
        assert_eq!(failure.message, "cleartext HTTP is only supported for HTTP/1.1");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_rejects_tls12_option_before_network_io() {
    let destination = "127.0.0.1:1".parse().expect("destination");
    let observation = http3::probe_with_options(
        destination,
        ip_x::http::HttpProbeOptions::new("localhost", "GET", "/", timeout()).protocol(ip_x::tls::TlsProtocol::Tls12),
    )
    .await;
    let failure = observation.failure.expect("TLS 1.2 must be rejected for HTTP/3");
    assert_eq!(failure.kind, ip_x::FailureKind::Protocol);
    assert!(
        failure.message.contains("TLS 1.2") && failure.message.contains("TLS 1.3"),
        "failure must explain the QUIC TLS version constraint: {failure:?}"
    );
    assert!(observation.status.is_none() && observation.tls.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn http_h1_h2_pre_connect_failures_do_not_emit_failed_tls_evidence() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind closed port probe");
    let addr = listener.local_addr().expect("probe address");
    drop(listener);
    let h1 = http_probe(addr, http_insecure("localhost", "GET", "/", Duration::from_millis(500))).await;
    let h2 = http2_probe(addr, http_insecure("localhost", "GET", "/", Duration::from_millis(500))).await;
    for (label, obs) in [("h1", h1), ("h2", h2)] {
        assert!(obs.failure.is_some(), "{label} closed port must fail: {obs:?}");
        assert!(
            obs.tls.is_none(),
            "{label} pre-connect failure must not fabricate failed TLS evidence: {obs:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_h1_h2_and_http3_surface_output_body_write_failures() {
    let fixture = FixtureServer::start().await;
    let missing_parent = std::env::temp_dir().join(format!(
        "ip-x-missing-output-dir-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_nanos()
    ));
    let output = missing_parent.join("body.bin");
    let h1 = http_probe(
        fixture.tcp_addr(),
        http_insecure("localhost", "GET", "/", timeout()).output(Some(&output)),
    )
    .await;
    let h2 = http2_probe(
        fixture.tcp_addr(),
        http_insecure("localhost", "GET", "/", timeout()).output(Some(&output)),
    )
    .await;
    let h3 = http3_probe(
        fixture.udp_addr(),
        http_insecure("localhost", "GET", "/", timeout()).output(Some(&output)),
    )
    .await;
    for (label, obs) in [("h1", h1), ("h2", h2), ("h3", h3)] {
        assert_eq!(obs.status, Some(200), "{label} status must be retained: {obs:?}");
        assert_eq!(obs.body_bytes, Some(2), "{label} body size must be retained: {obs:?}");
        let failure = obs
            .failure
            .as_ref()
            .unwrap_or_else(|| panic!("{label} write failure missing: {obs:?}"));
        assert_eq!(failure.kind, ip_x::FailureKind::Io, "{label}: {failure:?}");
        assert!(
            failure.message.contains("could not write response body"),
            "{label} failure must explain the write error: {failure:?}"
        );
        assert!(
            !failure.message.contains(&missing_parent.display().to_string()),
            "{label} failure must not leak the local output path: {failure:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_rejects_response_content_length_mismatches() {
    let short_addr = raw_h2_body_server("10", b"abc").await;
    let short = http2_probe(short_addr, http_insecure("localhost", "GET", "/", timeout())).await;
    assert!(short.failure.is_some(), "short body must fail: {short:?}");
    assert_eq!(short.status, Some(200), "status must be retained: {short:?}");
    assert_eq!(
        short.protocol.as_deref(),
        Some("HTTP/2"),
        "protocol must be retained: {short:?}"
    );
    assert_eq!(
        short.body_bytes, None,
        "short body must not count as complete: {short:?}"
    );
    assert!(
        short.tls.as_ref().is_some_and(|tls| tls.success),
        "short body failure must retain successful TLS evidence: {short:?}"
    );
    assert_eq!(
        short.failure.as_ref().expect("failure").kind,
        ip_x::FailureKind::Http,
        "short body failure must be classified as HTTP: {short:?}"
    );
    let long_addr = raw_h2_body_server("3", b"abcdef").await;
    let long = http2_probe(long_addr, http_insecure("localhost", "GET", "/", timeout())).await;
    assert!(long.failure.is_some(), "overlong body must fail: {long:?}");
    assert_eq!(long.status, Some(200), "status must be retained: {long:?}");
    assert_eq!(
        long.protocol.as_deref(),
        Some("HTTP/2"),
        "protocol must be retained: {long:?}"
    );
    assert_eq!(
        long.body_bytes, None,
        "overlong body must not count as complete: {long:?}"
    );
    assert!(
        long.tls.as_ref().is_some_and(|tls| tls.success),
        "overlong body failure must retain successful TLS evidence: {long:?}"
    );
    assert_eq!(
        long.failure.as_ref().expect("failure").kind,
        ip_x::FailureKind::Http,
        "overlong body failure must be classified as HTTP: {long:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_h1_h2_tls_validation_failure_retains_certificate() {
    let fixture = FixtureServer::start().await;
    let h1 = http_probe(fixture.tcp_addr(), http_opts("localhost", "GET", "/", timeout())).await;
    let h2 = http2_probe(fixture.tcp_addr(), http_opts("localhost", "GET", "/", timeout())).await;
    for (label, obs) in [("h1", &h1), ("h2", &h2)] {
        assert_eq!(
            obs.failure.as_ref().map(|f| f.kind),
            Some(ip_x::FailureKind::Certificate),
            "{label} self-signed cert must fail validation: {obs:?}"
        );
        let tls = obs
            .tls
            .as_ref()
            .unwrap_or_else(|| panic!("{label} must retain failed TLS evidence"));
        assert!(!tls.success, "{label}: {tls:?}");
        assert!(
            tls.certificate.is_some(),
            "{label} must retain the captured leaf certificate: {tls:?}"
        );
        assert_eq!(
            tls.failure.as_ref().map(|f| f.kind),
            obs.failure.as_ref().map(|f| f.kind)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_plain_invalid_host_fails_before_network_io() {
    let fixture = FixtureServer::start().await;
    let obs = http_probe(fixture.plain_addr(), http_plain("bad host", "GET", "/", timeout())).await;
    let failure = obs.failure.as_ref().expect("invalid host authority must fail");
    assert_eq!(failure.kind, ip_x::FailureKind::Protocol, "{obs:?}");
    assert!(
        obs.status.is_none() && obs.body_bytes.is_none(),
        "no request may be sent: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_invalid_request_targets_fail_before_network_io() {
    let fixture = FixtureServer::start().await;
    for (label, obs) in [
        (
            "h1",
            http_probe(
                fixture.tcp_addr(),
                http_insecure("localhost", "GET", "/a<b>", timeout()),
            )
            .await,
        ),
        (
            "h2",
            http2_probe(
                fixture.tcp_addr(),
                http_insecure("localhost", "GET", "/a<b>", timeout()),
            )
            .await,
        ),
        (
            "h3",
            http3_probe(
                fixture.udp_addr(),
                http_insecure("localhost", "GET", "/a<b>", timeout()),
            )
            .await,
        ),
    ] {
        let failure = obs
            .failure
            .as_ref()
            .unwrap_or_else(|| panic!("{label} must fail: {obs:?}"));
        assert_eq!(failure.kind, ip_x::FailureKind::Protocol, "{label}: {obs:?}");
        assert!(
            obs.tls.is_none(),
            "{label} must fail before opening a connection: {obs:?}"
        );
    }
    for (label, obs) in [
        (
            "h1",
            http_probe(
                fixture.tcp_addr(),
                http_insecure("localhost", "GET", "/", timeout()).headers(&[("host", "bad host")]),
            )
            .await,
        ),
        (
            "h2",
            http2_probe(
                fixture.tcp_addr(),
                http_insecure("localhost", "GET", "/", timeout()).headers(&[("host", "bad host")]),
            )
            .await,
        ),
        (
            "h3",
            http3_probe(
                fixture.udp_addr(),
                http_insecure("localhost", "GET", "/", timeout()).headers(&[("host", "bad host")]),
            )
            .await,
        ),
    ] {
        let failure = obs
            .failure
            .as_ref()
            .unwrap_or_else(|| panic!("{label} must fail: {obs:?}"));
        assert_eq!(failure.kind, ip_x::FailureKind::Protocol, "{label}: {obs:?}");
        assert!(
            obs.tls.is_none(),
            "{label} invalid Host must fail before network I/O: {obs:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_incomplete_response_retains_completed_tls_evidence() {
    let fixture = FixtureServer::start().await;
    let stall = Duration::from_millis(400);

    let h1 = http_probe(fixture.tcp_addr(), http_insecure("stall.invalid", "GET", "/", stall)).await;
    assert_eq!(h1.status, Some(200), "h1 head evidence should be retained: {h1:?}");
    assert!(
        h1.body_bytes.is_none(),
        "h1 stalled body must not look complete: {h1:?}"
    );
    assert!(
        h1.tls.is_some(),
        "h1 incomplete response must keep TLS evidence: {h1:?}"
    );

    let h2 = http2_probe(fixture.tcp_addr(), http_insecure("stall.invalid", "GET", "/", stall)).await;
    assert_eq!(h2.status, Some(200), "h2 head evidence should be retained: {h2:?}");
    assert!(
        h2.body_bytes.is_none(),
        "h2 stalled body must not look complete: {h2:?}"
    );
    assert!(
        h2.tls.is_some(),
        "h2 incomplete response must keep TLS evidence: {h2:?}"
    );

    let h3 = http3_probe(fixture.udp_addr(), http_insecure("stall.invalid", "GET", "/", stall)).await;
    assert_eq!(h3.status, Some(200), "h3 head evidence should be retained: {h3:?}");
    assert!(
        h3.body_bytes.is_none(),
        "h3 stalled body must not look complete: {h3:?}"
    );
    assert!(
        h3.tls.is_some(),
        "h3 incomplete response must keep TLS evidence: {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_and_http3_reject_connection_specific_headers() {
    let fixture = FixtureServer::start().await;
    let h2 = http2_probe(
        fixture.tcp_addr(),
        http_insecure("localhost", "GET", "/", timeout()).headers(&[("connection", "close")]),
    )
    .await;
    assert!(h2.failure.is_some(), "h2 connection header must be rejected: {h2:?}");
    assert_eq!(h2.failure.as_ref().expect("failure").kind, ip_x::FailureKind::Protocol);
    let h3 = http3_probe(
        fixture.udp_addr(),
        http_insecure("localhost", "GET", "/", timeout()).headers(&[("connection", "close")]),
    )
    .await;
    assert!(h3.failure.is_some(), "h3 connection header must be rejected: {h3:?}");
    assert_eq!(h3.failure.as_ref().expect("failure").kind, ip_x::FailureKind::Protocol);
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_observes_an_early_response_while_uploading_a_large_body() {
    let fixture = FixtureServer::start().await;
    let body = vec![b'x'; 2 * 1024 * 1024];
    let obs = http3_probe(
        fixture.udp_addr(),
        http_insecure("early.invalid", "POST", "/", Duration::from_secs(2)).body(Some(&body)),
    )
    .await;
    assert!(
        obs.failure.is_none(),
        "early response must be observed, not a send timeout: {obs:?}"
    );
    assert_eq!(obs.status, Some(413), "server status must be recorded: {obs:?}");
    assert_eq!(obs.body_bytes, Some(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_skips_informational_response_heads() {
    let fixture = FixtureServer::start().await;
    let obs = http3_probe(
        fixture.udp_addr(),
        http_insecure("earlyhints.invalid", "GET", "/", timeout()),
    )
    .await;
    assert!(
        obs.failure.is_none(),
        "103 interim must not be treated as the final response: {obs:?}"
    );
    assert_eq!(obs.status, Some(200), "final response status must be recorded: {obs:?}");
    assert_eq!(obs.body_bytes, Some(5), "final response body must be read: {obs:?}");
    assert_eq!(obs.body_snippet.as_deref(), Some("final"));
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_rejects_response_content_length_mismatches() {
    let fixture = FixtureServer::start().await;
    let short = http3_probe(
        fixture.udp_addr(),
        http_insecure("shortbody.invalid", "GET", "/", timeout()),
    )
    .await;
    assert!(
        short.failure.is_some(),
        "declared 10 bytes but received 3 must fail: {short:?}"
    );
    assert_eq!(
        short.status,
        Some(200),
        "response head evidence must be retained: {short:?}"
    );
    assert_eq!(
        short.body_bytes, None,
        "an underflowed body is not a completed body: {short:?}"
    );
    assert_eq!(short.body_snippet.as_deref(), Some("abc"), "short: {short:?}");

    let long = http3_probe(
        fixture.udp_addr(),
        http_insecure("longbody.invalid", "GET", "/", timeout()),
    )
    .await;
    assert!(
        long.failure.is_some(),
        "declared 3 bytes but received 6 must fail: {long:?}"
    );
    assert_eq!(
        long.status,
        Some(200),
        "response head evidence must be retained: {long:?}"
    );
    assert_eq!(
        long.body_bytes, None,
        "an overlong body is not a completed body: {long:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_times_out_when_quic_handshake_never_reaches_h3() {
    let fixture = FixtureServer::start().await;
    let obs = http3_probe(
        fixture.stalled_quic_addr(),
        http_roots("localhost", "GET", "/", Duration::from_millis(600), &fixture.roots),
    )
    .await;
    assert!(
        obs.failure.is_some() && obs.status.is_none(),
        "an h3-less QUIC server must not report success: {obs:?}"
    );
    assert_eq!(
        obs.failure.as_ref().expect("failure").kind,
        ip_x::FailureKind::Timeout,
        "expected a clean Timeout, got {obs:?}"
    );
    assert_eq!(
        obs.protocol.as_deref(),
        Some("HTTP/3"),
        "failed h3 probe must retain its protocol: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_repeat_against_fixture_aggregates_all_protocols() {
    let fixture = FixtureServer::start().await;
    let c = 3usize;
    let h1 = probe::http_repeat(fixture.tcp_addr(), http_insecure("localhost", "GET", "/", timeout()), c).await;
    assert_eq!(h1.successes, c, "http1 repeat should be all-success: {h1:?}");
    let h2 = probe::http2_repeat(fixture.tcp_addr(), http_insecure("localhost", "GET", "/", timeout()), c).await;
    assert_eq!(h2.successes, c, "http2 repeat should be all-success: {h2:?}");
    let h3 = probe::http3_repeat(fixture.udp_addr(), http_insecure("localhost", "GET", "/", timeout()), c).await;
    assert_eq!(h3.successes, c, "http3 repeat should be all-success: {h3:?}");
    assert_eq!(h3.latency.count, c, "http3 repeat should yield latency samples");
    assert_eq!(h3.failure_counts, Vec::<ip_x::model::FailureCount>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_repeat_against_fixture_aggregates_handshake_latency() {
    let fixture = FixtureServer::start().await;
    let c = 3usize;
    let t = probe::tls_repeat(fixture.tcp_addr(), tls_insecure("localhost", timeout()), c).await;
    assert_eq!(t.successes, c, "tls repeat should be all-success: {t:?}");
    assert_eq!(t.latency.count, c, "tls repeat should yield latency samples");
    assert!(t.failure_counts.is_empty(), "no failures expected: {t:?}");
    let strict = probe::tls_repeat(fixture.tcp_addr(), tls_opts("localhost", timeout()), c).await;
    assert_eq!(
        strict.successes, 0,
        "self-signed fixture must fail hardened: {strict:?}"
    );
    assert_eq!(strict.failures, c, "every handshake should be a failure: {strict:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_times_out_against_silent_udp_socket() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind silent udp");
    let addr = sock.local_addr().expect("silent udp addr");

    let obs = http3_probe(addr, http_opts("localhost", "GET", "/", Duration::from_millis(600))).await;
    assert!(obs.failure.is_some(), "silent UDP must not report success: {obs:?}");
    let failure = obs.failure.as_ref().expect("expected a timeout failure");
    assert_eq!(failure.kind, ip_x::FailureKind::Timeout, "unexpected kind: {failure:?}");
    assert_eq!(
        obs.protocol.as_deref(),
        Some("HTTP/3"),
        "failed h3 probe must retain its protocol: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_fails_against_closed_udp_port() {
    let port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe port");
        s.local_addr().expect("probe port addr").port()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let obs = http3_probe(addr, http_opts("localhost", "GET", "/", Duration::from_millis(800))).await;
    assert_eq!(
        obs.protocol.as_deref(),
        Some("HTTP/3"),
        "failed h3 probe must retain its protocol: {obs:?}"
    );
    assert!(
        obs.failure.is_some(),
        "closed UDP port must not report success: {obs:?}"
    );
}
