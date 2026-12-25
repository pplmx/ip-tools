use crate::common::*;

#[tokio::test(flavor = "multi_thread")]
async fn http1_probe_gets_200_from_local_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = http::probe_with_roots(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(obs.failure.is_none(), "http1 probe failed: {:?}", obs.failure);
    assert_eq!(obs.status, Some(200), "expected 200: {obs:?}");
    assert_eq!(obs.protocol.as_deref(), Some("HTTP/1.1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_probe_gets_200_from_cleartext_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = http::probe_plain(fixture.plain_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    assert!(obs.failure.is_none(), "plain probe failed: {:?}", obs.failure);
    assert_eq!(obs.status, Some(200), "expected 200: {obs:?}");
    assert_eq!(obs.protocol.as_deref(), Some("HTTP/1.1"));
    assert!(
        obs.headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("server") && v == "ip-tools-plain"),
        "expected the cleartext server header: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_repeat_aggregates_cleartext_http() {
    let fixture = FixtureServer::start().await;
    let r = probe::http_repeat_plain(fixture.plain_addr(), "localhost", "GET", "/", &[], None, 3, timeout()).await;
    assert_eq!(r.failures, 0, "plaintext repeat should be all-success: {r:?}");
    assert_eq!(r.successes, 3, "expected 3/3 success: {r:?}");
    assert_eq!(
        r.status_counts.iter().find(|s| s.status == 200).map(|s| s.count),
        Some(3),
        "expected 200x3 status distribution: {r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_probe_gets_200_from_local_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = http2::probe_with_roots(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(obs.failure.is_none(), "http2 probe failed: {:?}", obs.failure);
    assert_eq!(obs.status, Some(200), "expected 200: {obs:?}");
    assert_eq!(obs.protocol.as_deref(), Some("HTTP/2"), "expected HTTP/2: {obs:?}");
    if let Some(tls) = &obs.tls {
        assert_eq!(tls.alpn.as_deref(), Some("h2"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_probe_gets_200_from_local_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = http3::probe_with_roots(
        fixture.udp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(obs.failure.is_none(), "http3 probe failed: {:?}", obs.failure);
    assert_eq!(obs.status, Some(200), "expected 200 over QUIC: {obs:?}");
    assert_eq!(obs.protocol.as_deref(), Some("HTTP/3"), "expected HTTP/3: {obs:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http_probes_capture_ttfb() {
    let fixture = FixtureServer::start().await;

    let h1 = http::probe_with_roots(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(h1.ttfb_ms.is_some(), "http1 must capture ttfb: {h1:?}");
    assert!(
        h1.ttfb_ms <= h1.latency_ms,
        "ttfb must not exceed total latency: {h1:?}"
    );

    let h2 = http2::probe_with_roots(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(h2.ttfb_ms.is_some(), "http2 must capture ttfb: {h2:?}");
    assert!(
        h2.ttfb_ms <= h2.latency_ms,
        "ttfb must not exceed total latency: {h2:?}"
    );

    let h3 = http3::probe_with_roots(
        fixture.udp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        &fixture.roots,
    )
    .await;
    assert!(h3.ttfb_ms.is_some(), "http3 must capture ttfb: {h3:?}");
    assert!(
        h3.ttfb_ms <= h3.latency_ms,
        "ttfb must not exceed total latency: {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_probes_send_request_body_through_echo() {
    let fixture = FixtureServer::start().await;
    let marker = b"body-marker-7f3a";

    let h1 = http::probe_insecure(
        fixture.tcp_addr(),
        "echo.invalid",
        "POST",
        "/",
        &[],
        Some(marker),
        timeout(),
    )
    .await;
    assert!(h1.failure.is_none(), "h1 body probe: {h1:?}");
    assert!(
        h1.body_snippet.as_deref().unwrap_or("").contains("body-marker-7f3a"),
        "h1 must echo the request body: {h1:?}"
    );

    let h2 = http2::probe_insecure(
        fixture.tcp_addr(),
        "echo.invalid",
        "POST",
        "/",
        &[],
        Some(marker),
        timeout(),
    )
    .await;
    assert!(h2.failure.is_none(), "h2 body probe: {h2:?}");
    assert!(
        h2.body_snippet.as_deref().unwrap_or("").contains("body-marker-7f3a"),
        "h2 must echo the request body: {h2:?}"
    );

    let h3 = http3::probe_insecure(
        fixture.udp_addr(),
        "echo.invalid",
        "POST",
        "/",
        &[],
        Some(marker),
        timeout(),
    )
    .await;
    assert!(h3.failure.is_none(), "h3 body probe: {h3:?}");
    assert!(
        h3.body_snippet.as_deref().unwrap_or("").contains("body-marker-7f3a"),
        "h3 must echo the request body: {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn default_verification_rejects_self_signed_but_insecure_accepts() {
    let fixture = FixtureServer::start().await;

    let rejected = tls::probe(fixture.tcp_addr(), "localhost", timeout()).await;
    assert!(
        !rejected.success,
        "system roots must reject the self-signed fixture: {rejected:?}"
    );
    assert!(
        rejected
            .failure
            .as_ref()
            .is_some_and(|e| matches!(e.kind, ip_tools::FailureKind::Certificate)),
        "expected a certificate failure: {rejected:?}"
    );
    let rejected_cert = rejected
        .certificate
        .as_ref()
        .expect("validation failure must still capture the leaf certificate");
    assert!(
        rejected_cert.sans.iter().any(|s| s == "localhost"),
        "captured certificate must carry the fixture SANs: {rejected_cert:?}"
    );

    let accepted = tls::probe_insecure(fixture.tcp_addr(), "localhost", timeout()).await;
    assert!(accepted.success, "insecure tls probe should succeed: {accepted:?}");
    assert_eq!(accepted.version.as_deref(), Some("TLSv1.3"));
}

#[tokio::test(flavor = "multi_thread")]
async fn validating_mode_captures_certificate_for_wrong_hostname() {
    let fixture = FixtureServer::start().await;
    let obs = tls::probe_with_roots(fixture.tcp_addr(), "wrong.example", timeout(), &fixture.roots).await;
    assert!(!obs.success, "name mismatch must fail validation: {obs:?}");
    assert_eq!(
        obs.failure.as_ref().map(|e| e.kind),
        Some(ip_tools::FailureKind::Certificate)
    );
    let cert = obs
        .certificate
        .as_ref()
        .expect("failed validation must still capture the peer certificate");
    assert!(cert.sans.iter().any(|s| s == "localhost"), "{cert:?}");

    let input = DiagnosticInput {
        hostname: "wrong.example",
        dns: &[],
        tcp: &[],
        tls: std::slice::from_ref(&obs),
        http: &[],
        probes: &[],
    };
    let out = diagnose(&input);
    assert!(
        out.iter()
            .any(|d| d.category == ip_tools::DiagnosticCategory::Certificate && d.summary.contains("does not cover")),
        "certificate coverage rule must see the captured cert: {out:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_default_verification_reports_certificate_failure() {
    let fixture = FixtureServer::start().await;
    let obs = http3::probe(fixture.udp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    let failure = obs.failure.as_ref().expect("self-signed cert must be rejected");
    assert_eq!(
        failure.kind,
        ip_tools::FailureKind::Certificate,
        "HTTP/3 certificate rejection must be classified as Certificate: {failure:?}"
    );
    assert_eq!(obs.protocol.as_deref(), Some("HTTP/3"));
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_large_post_keeps_early_response_when_server_does_not_read_body() {
    let fixture = FixtureServer::start().await;
    let body = vec![b'x'; 512 * 1024];
    let obs = http2::probe_insecure(
        fixture.tcp_addr(),
        "localhost",
        "POST",
        "/",
        &[],
        Some(&body),
        timeout(),
    )
    .await;
    assert!(
        obs.failure.is_none(),
        "large-body POST must observe the response: {obs:?}"
    );
    assert_eq!(obs.status, Some(200), "early 200 must be retained: {obs:?}");
    assert_eq!(obs.body_bytes, Some(2), "response body 'ok' must complete: {obs:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_invalid_server_name_is_protocol_error_before_network() {
    let fixture = FixtureServer::start().await;
    let obs = http3::probe_insecure(fixture.udp_addr(), "not a host name", "GET", "/", &[], None, timeout()).await;
    let failure = obs.failure.as_ref().expect("invalid server name must fail");
    assert_eq!(failure.kind, ip_tools::FailureKind::Protocol, "{failure:?}");
    assert!(failure.message.contains("server name"), "{failure:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http_probes_work_insecure_against_self_signed_fixture() {
    let fixture = FixtureServer::start().await;
    let h1 = http::probe_insecure(fixture.tcp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    assert_eq!(h1.status, Some(200), "http1 insecure: {h1:?}");
    let h2 = http2::probe_insecure(fixture.tcp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    assert_eq!(h2.status, Some(200), "http2 insecure: {h2:?}");
    assert_eq!(h2.protocol.as_deref(), Some("HTTP/2"));
    let h3 = http3::probe_insecure(fixture.udp_addr(), "localhost", "GET", "/", &[], None, timeout()).await;
    assert_eq!(h3.status, Some(200), "http3 insecure: {h3:?}");
    assert_eq!(h3.protocol.as_deref(), Some("HTTP/3"));
}

const MAX_BODY_BYTES: u64 = 1024 * 1024;

#[tokio::test(flavor = "multi_thread")]
async fn http_probes_record_302_location_instead_of_following() {
    let fixture = FixtureServer::start().await;

    let h1 = http::probe_insecure(fixture.tcp_addr(), "redirect.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h1.failure.is_none(), "http1 redirect probe: {h1:?}");
    assert_eq!(h1.status, Some(302), "http1 must record the 302: {h1:?}");
    assert_eq!(
        h1.location.as_deref(),
        Some("https://redirect.invalid/landed"),
        "http1 must record the Location, not chase it: {h1:?}"
    );

    let h2 = http2::probe_insecure(fixture.tcp_addr(), "redirect.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h2.failure.is_none(), "http2 redirect probe: {h2:?}");
    assert_eq!(h2.status, Some(302), "http2 must record the 302: {h2:?}");
    assert_eq!(
        h2.location.as_deref(),
        Some("https://redirect.invalid/landed"),
        "http2 must record the Location, not chase it: {h2:?}"
    );

    let h3 = http3::probe_insecure(fixture.udp_addr(), "redirect.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h3.failure.is_none(), "http3 redirect probe: {h3:?}");
    assert_eq!(h3.status, Some(302), "http3 must record the 302: {h3:?}");
    assert_eq!(
        h3.location.as_deref(),
        Some("https://redirect.invalid/landed"),
        "http3 must record the Location, not chase it: {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_probes_cap_oversized_response_bodies() {
    let fixture = FixtureServer::start().await;

    let h1 = http::probe_insecure(fixture.tcp_addr(), "big.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h1.failure.is_none(), "http1 big-body probe: {h1:?}");
    assert_eq!(h1.status, Some(200), "http1 big-body probe: {h1:?}");
    assert!(
        h1.body_bytes.is_some_and(|b| b < 2 * MAX_BODY_BYTES),
        "http1 must cap the body at {MAX_BODY_BYTES} bytes, got {h1:?}"
    );

    let h2 = http2::probe_insecure(fixture.tcp_addr(), "big.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h2.failure.is_none(), "http2 big-body probe: {h2:?}");
    assert_eq!(h2.status, Some(200), "http2 big-body probe: {h2:?}");
    assert!(
        h2.body_bytes.is_some_and(|b| b < 2 * MAX_BODY_BYTES),
        "http2 must cap the body at {MAX_BODY_BYTES} bytes, got {h2:?}"
    );

    let h3 = http3::probe_insecure(fixture.udp_addr(), "big.invalid", "GET", "/", &[], None, timeout()).await;
    assert!(h3.failure.is_none(), "http3 big-body probe: {h3:?}");
    assert_eq!(h3.status, Some(200), "http3 big-body probe: {h3:?}");
    assert!(
        h3.body_bytes.is_some_and(|b| b < 2 * MAX_BODY_BYTES),
        "http3 must cap the body at {MAX_BODY_BYTES} bytes, got {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn max_body_bytes_is_a_strict_bound_for_all_protocols() {
    let fixture = FixtureServer::start().await;
    let cap = 128u64;

    let h1 = http::probe_insecure_with_version_output(
        fixture.tcp_addr(),
        "big.invalid",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Auto,
        cap,
        None,
    )
    .await;
    assert_eq!(h1.body_bytes, Some(cap), "http1 must stop exactly at the cap: {h1:?}");
    assert!(h1.body_capped, "http1 oversize body must be flagged capped: {h1:?}");

    let h2 = http2::probe_insecure_with_version_output(
        fixture.tcp_addr(),
        "big.invalid",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Auto,
        cap,
        None,
    )
    .await;
    assert_eq!(h2.body_bytes, Some(cap), "http2 must stop exactly at the cap: {h2:?}");
    assert!(h2.body_capped, "http2 oversize body must be flagged capped: {h2:?}");

    let h3 = http3::probe_insecure_output(
        fixture.udp_addr(),
        "big.invalid",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        cap,
        None,
    )
    .await;
    assert_eq!(h3.body_bytes, Some(cap), "http3 must stop exactly at the cap: {h3:?}");
    assert!(h3.body_capped, "http3 oversize body must be flagged capped: {h3:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_exactly_at_the_cap_is_not_marked_capped() {
    let fixture = FixtureServer::start().await;
    let cap = 2u64; // the fixture's Normal response body is "ok"

    let h1 = http::probe_insecure_with_version_output(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Auto,
        cap,
        None,
    )
    .await;
    assert_eq!(h1.body_bytes, Some(cap), "http1 exact-cap body: {h1:?}");
    assert!(
        !h1.body_capped,
        "http1 exact-cap body must not be marked capped: {h1:?}"
    );

    let h2 = http2::probe_insecure_with_version_output(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Auto,
        cap,
        None,
    )
    .await;
    assert_eq!(h2.body_bytes, Some(cap), "http2 exact-cap body: {h2:?}");
    assert!(
        !h2.body_capped,
        "http2 exact-cap body must not be marked capped: {h2:?}"
    );

    let h3 = http3::probe_insecure_output(
        fixture.udp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        cap,
        None,
    )
    .await;
    assert_eq!(h3.body_bytes, Some(cap), "http3 exact-cap body: {h3:?}");
    assert!(
        !h3.body_capped,
        "http3 exact-cap body must not be marked capped: {h3:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_body_transport_error_keeps_observed_response_metadata() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nServer: partial-fixture\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .expect("write partial response");
        let _ = stream.shutdown().await;
    });

    let obs = http::probe_plain(addr, "localhost", "GET", "/", &[], None, timeout()).await;
    server.await.expect("server task");
    assert!(
        obs.failure.is_some(),
        "a body truncated before content-length must fail: {obs:?}"
    );
    assert_eq!(
        obs.status,
        Some(200),
        "headers arrived before the body error, so status must be retained: {obs:?}"
    );
    assert!(
        obs.ttfb_ms.is_some(),
        "TTFB was observed when the headers arrived: {obs:?}"
    );
    assert!(
        obs.headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("server") && value == "partial-fixture"),
        "response headers must be retained on the failure observation: {obs:?}"
    );
    assert!(
        obs.body_bytes.is_none(),
        "incomplete body must have no final size: {obs:?}"
    );
    assert_eq!(
        obs.body_snippet.as_deref(),
        Some("abc"),
        "bytes captured before the body error must survive as a snippet: {obs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_capped_body_is_still_sized() {
    let fixture = FixtureServer::start().await;
    let h3 = http3::probe_insecure(fixture.udp_addr(), "big.invalid", "GET", "/", &[], None, timeout()).await;
    let bytes = h3.body_bytes.expect("http3 body bytes present");
    assert!(
        bytes > MAX_BODY_BYTES - 128 * 1024,
        "http3 should read at least ~1 MiB before stopping, got {bytes}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_body_reports_incomplete_for_all_protocols() {
    let fixture = FixtureServer::start().await;
    let stall = Duration::from_secs(2);

    let h1 = http::probe_insecure(fixture.tcp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
    assert_eq!(h1.status, Some(200), "http1 headers received: {h1:?}");
    assert!(
        h1.failure.is_none(),
        "headers received is not a transport failure: {h1:?}"
    );
    assert_eq!(
        h1.body_bytes, None,
        "http1 must report a stalled body as incomplete: {h1:?}"
    );

    let h2 = http2::probe_insecure(fixture.tcp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
    assert_eq!(h2.status, Some(200), "http2 headers received: {h2:?}");
    assert!(
        h2.failure.is_none(),
        "headers received is not a transport failure: {h2:?}"
    );
    assert_eq!(
        h2.body_bytes, None,
        "http2 must report a stalled body as incomplete: {h2:?}"
    );

    let h3 = http3::probe_insecure(fixture.udp_addr(), "stall.invalid", "GET", "/", &[], None, stall).await;
    assert_eq!(h3.status, Some(200), "http3 headers received: {h3:?}");
    assert!(
        h3.failure.is_none(),
        "headers received is not a transport failure: {h3:?}"
    );
    assert_eq!(
        h3.body_bytes, None,
        "http3 must report a stalled body as incomplete: {h3:?}"
    );
}

#[test]
fn probe_repeat_counts_a_stalled_body_as_a_failure() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let tls = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "probe",
            &tls,
            "--protocol",
            "http",
            "--insecure",
            "--header",
            "host: stall.invalid",
            "--count",
            "3",
            "--timeout",
            "800",
            "--expect-rate",
            "1",
            "--expect-status",
            "2xx",
        ])
        .output()
        .expect("run probe --expect-rate against a stall server");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a body-stalling endpoint must not pass --expect-rate 1: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("success:  0"),
        "the aggregate must report zero successful exchanges: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("failure:  3"),
        "every stalled attempt must be bucketed as a failure: {stdout}\n{stderr}"
    );
}
