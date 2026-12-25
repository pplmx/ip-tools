use crate::common::*;

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_times_out_when_server_never_responds() {
    let fixture = FixtureServer::start().await;
    let obs = http3::probe_insecure(
        fixture.udp_addr(),
        "quiesce.invalid",
        "GET",
        "/",
        &[],
        None,
        Duration::from_millis(600),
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
async fn http_h1_h2_tls_validation_failure_retains_certificate() {
    let fixture = FixtureServer::start().await;
    let h1 = http::probe(fixture.tcp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    let h2 = http2::probe(fixture.tcp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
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
    let obs = http::probe_plain(fixture.plain_addr(), "bad host", "GET", "/", &[], None, timeout()).await;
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
            http::probe_insecure(fixture.tcp_addr(), "localhost", "GET", "/a<b>", &[], None, timeout()).await,
        ),
        (
            "h2",
            http2::probe_insecure(fixture.tcp_addr(), "localhost", "GET", "/a<b>", &[], None, timeout()).await,
        ),
        (
            "h3",
            http3::probe_insecure(fixture.udp_addr(), "localhost", "GET", "/a<b>", &[], None, timeout()).await,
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
            http::probe_insecure(
                fixture.tcp_addr(),
                "localhost",
                "GET",
                "/",
                &[("host", "bad host")],
                None,
                timeout(),
            )
            .await,
        ),
        (
            "h2",
            http2::probe_insecure(
                fixture.tcp_addr(),
                "localhost",
                "GET",
                "/",
                &[("host", "bad host")],
                None,
                timeout(),
            )
            .await,
        ),
        (
            "h3",
            http3::probe_insecure(
                fixture.udp_addr(),
                "localhost",
                "GET",
                "/",
                &[("host", "bad host")],
                None,
                timeout(),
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

    let h1 = http::probe_insecure(fixture.tcp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
    assert_eq!(h1.status, Some(200), "h1 head evidence should be retained: {h1:?}");
    assert!(
        h1.body_bytes.is_none(),
        "h1 stalled body must not look complete: {h1:?}"
    );
    assert!(
        h1.tls.is_some(),
        "h1 incomplete response must keep TLS evidence: {h1:?}"
    );

    let h2 = http2::probe_insecure(fixture.tcp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
    assert_eq!(h2.status, Some(200), "h2 head evidence should be retained: {h2:?}");
    assert!(
        h2.body_bytes.is_none(),
        "h2 stalled body must not look complete: {h2:?}"
    );
    assert!(
        h2.tls.is_some(),
        "h2 incomplete response must keep TLS evidence: {h2:?}"
    );

    let h3 = http3::probe_insecure(fixture.udp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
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
    let h2 = http2::probe_insecure(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[("connection", "close")],
        None,
        timeout(),
    )
    .await;
    assert!(h2.failure.is_some(), "h2 connection header must be rejected: {h2:?}");
    assert_eq!(h2.failure.as_ref().expect("failure").kind, ip_x::FailureKind::Protocol);
    let h3 = http3::probe_insecure(
        fixture.udp_addr(),
        "localhost",
        "GET",
        "/",
        &[("connection", "close")],
        None,
        timeout(),
    )
    .await;
    assert!(h3.failure.is_some(), "h3 connection header must be rejected: {h3:?}");
    assert_eq!(h3.failure.as_ref().expect("failure").kind, ip_x::FailureKind::Protocol);
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_observes_an_early_response_while_uploading_a_large_body() {
    let fixture = FixtureServer::start().await;
    let body = vec![b'x'; 2 * 1024 * 1024];
    let obs = http3::probe_insecure(
        fixture.udp_addr(),
        "early.invalid",
        "POST",
        "/",
        &[],
        Some(&body),
        Duration::from_secs(2),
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
    let obs = http3::probe_insecure(
        fixture.udp_addr(),
        "earlyhints.invalid",
        "GET",
        "/",
        &[],
        None,
        timeout(),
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
    let short = http3::probe_insecure(
        fixture.udp_addr(),
        "shortbody.invalid",
        "GET",
        "/",
        &[],
        None,
        timeout(),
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
    assert_eq!(short.body_snippet.as_deref(), Some("abc"));

    let long = http3::probe_insecure(fixture.udp_addr(), "longbody.invalid", "GET", "/", &[], None, timeout()).await;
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
    let obs = http3::probe_with_roots(
        fixture.stalled_quic_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        Duration::from_millis(600),
        &fixture.roots,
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
    let h1 = probe::http_repeat(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        c,
        timeout(),
        true,
    )
    .await;
    assert_eq!(h1.successes, c, "http1 repeat should be all-success: {h1:?}");
    let h2 = probe::http2_repeat(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        c,
        timeout(),
        true,
    )
    .await;
    assert_eq!(h2.successes, c, "http2 repeat should be all-success: {h2:?}");
    let h3 = probe::http3_repeat(
        fixture.udp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        c,
        timeout(),
        true,
    )
    .await;
    assert_eq!(h3.successes, c, "http3 repeat should be all-success: {h3:?}");
    assert_eq!(h3.latency.count, c, "http3 repeat should yield latency samples");
    assert_eq!(h3.failure_counts, Vec::<ip_x::model::FailureCount>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_repeat_against_fixture_aggregates_handshake_latency() {
    let fixture = FixtureServer::start().await;
    let c = 3usize;
    let t = probe::tls_repeat(fixture.tcp_addr(), "localhost", c, timeout(), true).await;
    assert_eq!(t.successes, c, "tls repeat should be all-success: {t:?}");
    assert_eq!(t.latency.count, c, "tls repeat should yield latency samples");
    assert!(t.failure_counts.is_empty(), "no failures expected: {t:?}");
    let strict = probe::tls_repeat(fixture.tcp_addr(), "localhost", c, timeout(), false).await;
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

    let obs = http3::probe(addr, "localhost", "GET", "/", &[], None, Duration::from_millis(600)).await;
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

    let obs = http3::probe(addr, "localhost", "GET", "/", &[], None, Duration::from_millis(800)).await;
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
