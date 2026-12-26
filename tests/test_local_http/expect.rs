use crate::common::*;

fn run_http_probe(fixture: &FixtureServer, sub: &str, extra: &[&str]) -> (bool, String, String) {
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([sub, &fixture.tcp_addr().to_string(), "--insecure", "--timeout", "1500"])
        .args(extra)
        .output()
        .expect("run http-family probe with expectations");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn http_cli_expect_status_gates_exit_code() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-status", "200"]);
    assert!(ok, "--expect-status 200 should pass on a 200: {stderr}");

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-status", "2xx"]);
    assert!(ok, "--expect-status 2xx should pass on a 200: {stderr}");

    let (ok, stdout, stderr) = run_http_probe(&fixture, "http", &["--expect-status", "403"]);
    assert!(!ok, "--expect-status 403 must fail on a 200");
    assert!(
        stdout.contains("200"),
        "the report (stdout) still renders the actual status: {stdout}"
    );
    assert!(
        stderr.contains("expectation violated:") && stderr.contains("expected 403"),
        "the violation verdict must name the destination and expectation: {stderr}"
    );
}

#[test]
fn http_cli_expect_contains_gates_exit_code() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-contains", "ok"]);
    assert!(ok, "--expect-contains ok should pass on body 'ok': {stderr}");

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-contains", "deploy-live"]);
    assert!(!ok, "--expect-contains deploy-live must fail on body 'ok'");
    assert!(
        stderr.contains("expectation violated:") && stderr.contains("missing \"deploy-live\""),
        "the violation verdict must name the missing needle: {stderr}"
    );
}

#[test]
fn http_cli_expect_composes_status_and_contains() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-status", "200", "--expect-contains", "ok"]);
    assert!(ok, "both assertions satisfied on a 200 'ok' response: {stderr}");

    let (ok, _, stderr) = run_http_probe(
        &fixture,
        "http",
        &["--expect-status", "200", "--expect-contains", "gone"],
    );
    assert!(!ok, "a failing needle must fail the run even with matching status");
    assert!(
        stderr.contains("expected 200") || stderr.contains("missing \"gone\""),
        "the verdict should mention at least the violating assertion: {stderr}"
    );
}

#[test]
fn http_cli_expect_applies_to_a_redirected_response() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, stdout, stderr) = run_http_probe(
        &fixture,
        "http",
        &["--sni", "redirect.invalid", "--expect-status", "3xx"],
    );
    assert!(ok, "--expect-status 3xx should pass on a 302: {stderr}");
    assert!(stdout.contains("302"), "the report must show the actual 302: {stdout}");

    let (ok, _, stderr) = run_http_probe(
        &fixture,
        "http",
        &["--sni", "redirect.invalid", "--expect-status", "2xx"],
    );
    assert!(!ok, "--expect-status 2xx must fail on a 302");
    assert!(stderr.contains("status 302 (expected 2xx)"), "{stderr}");
}

#[test]
fn http_cli_expect_rejects_malformed_specs_at_parse() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    for bad in ["20x", "0xx", "999"] {
        let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-status", bad]);
        assert!(!ok, "--expect-status {bad} must be rejected");
        assert!(
            stderr.contains("invalid --expect-status"),
            "--expect-status {bad} should error clearly: {stderr}"
        );
    }

    let (ok, _, stderr) = run_http_probe(&fixture, "http", &["--expect-contains", ""]);
    assert!(!ok, "--expect-contains '' must be rejected");
    assert!(
        stderr.contains("cannot be an empty string"),
        "empty needle should error clearly: {stderr}"
    );

    let (ok, _, _) = run_http_probe(&fixture, "http", &[]);
    assert!(ok, "no --expect flags leaves default exit semantics untouched");
}

#[test]
fn http2_and_http3_cli_expect_status_gate_exit_code() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    for (sub, addr) in [
        ("http2", fixture.tcp_addr().to_string()),
        ("http3", fixture.udp_addr().to_string()),
    ] {
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([sub, &addr, "--insecure", "--timeout", "1500", "--expect-status", "200"])
            .output()
            .expect("run http-family probe with expectation");
        assert!(
            out.status.success(),
            "{sub} --expect-status 200 should pass on a 200: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([sub, &addr, "--insecure", "--timeout", "1500", "--expect-status", "403"])
            .output()
            .expect("run http-family probe with expectation");
        assert!(!out.status.success(), "{sub} --expect-status 403 must fail on a 200");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("expectation violated:"),
            "{sub} violation verdict missing: {stderr}"
        );
    }
}

fn run_probe_expect(fixture: &FixtureServer, extra: &[&str]) -> (bool, String, String) {
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &fixture.tcp_addr().to_string(),
            "--insecure",
            "--timeout",
            "2000",
        ])
        .args(extra)
        .output()
        .expect("run repeated probe with expectations");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn probe_cli_expect_status_gates_the_http_repeat_distribution() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, _, stderr) = run_probe_expect(
        &fixture,
        &["--protocol", "http", "--count", "6", "--expect-status", "200"],
    );
    assert!(ok, "--expect-status 200 should pass on an all-200 repeat: {stderr}");

    let (ok, _, stderr) = run_probe_expect(
        &fixture,
        &["--protocol", "http", "--count", "6", "--expect-status", "2xx"],
    );
    assert!(ok, "--expect-status 2xx should pass on an all-200 repeat: {stderr}");

    let (ok, _, stderr) = run_probe_expect(
        &fixture,
        &["--protocol", "http", "--count", "6", "--expect-status", "404"],
    );
    assert!(!ok, "--expect-status 404 must fail on an all-200 repeat");
    assert!(
        stderr.contains("expectation violated:"),
        "a violation verdict must name the destination: {stderr}"
    );

    let (ok, _, stderr) = run_probe_expect(
        &fixture,
        &[
            "--protocol",
            "http",
            "--count",
            "4",
            "--sni",
            "redirect.invalid",
            "--expect-status",
            "3xx",
        ],
    );
    assert!(ok, "--expect-status 3xx should pass on an all-302 repeat: {stderr}");

    let (ok, _, stderr) = run_probe_expect(
        &fixture,
        &[
            "--protocol",
            "http",
            "--count",
            "4",
            "--sni",
            "redirect.invalid",
            "--expect-status",
            "2xx",
        ],
    );
    assert!(!ok, "--expect-status 2xx must fail on an all-302 repeat");
    assert!(
        stderr.contains("302x4"),
        "the violation must show the offending status distribution: {stderr}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn http1_205_without_content_length_is_bodyless() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 205 Reset Content\r\n\r\n")
            .await
            .expect("write 205");
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let obs = tokio::time::timeout(
        Duration::from_secs(2),
        http_probe(addr, http_plain("localhost", "GET", "/", Duration::from_millis(800))),
    )
    .await
    .expect("a legal 205 must not stall until the timeout");
    assert_eq!(obs.status, Some(205), "{obs:?}");
    assert_eq!(obs.body_bytes, Some(0), "{obs:?}");
    assert!(obs.failure.is_none(), "205 must be a clean observation: {obs:?}");
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn http1_204_with_nonzero_content_length_is_an_http_failure() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 5\r\n\r\n")
            .await
            .expect("write 204");
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let obs = tokio::time::timeout(
        Duration::from_secs(2),
        http_probe(addr, http_plain("localhost", "GET", "/", Duration::from_millis(800))),
    )
    .await
    .expect("invalid 204 must not stall the probe");
    assert_eq!(obs.status, Some(204), "{obs:?}");
    let failure = obs.failure.expect("non-zero content-length on 204 must fail");
    assert_eq!(failure.kind, ip_x::model::FailureKind::Http, "{failure:?}");
    assert!(
        failure.message.contains("204") && failure.message.contains("content-length"),
        "failure must explain the 204 length violation: {failure:?}"
    );
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn http1_transfer_encoding_header_is_not_forwarded() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .map_or(0, |r| r.unwrap_or(0));
        let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await;
    });
    let obs = http_probe(
        addr,
        http_plain("localhost", "POST", "/", Duration::from_secs(2))
            .headers(&[("transfer-encoding", "gzip")])
            .body(Some(b"hello")),
    )
    .await;
    assert!(obs.failure.is_none(), "probe must complete: {obs:?}");
    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report request")
        .expect("channel open");
    assert!(
        !request.to_ascii_lowercase().contains("transfer-encoding"),
        "probing framing must not forward user transfer-encoding:\n{request}"
    );
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn library_rejects_non_origin_path_and_bad_authority_before_network() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("listener addr");

    for obs in [
        http_probe(addr, http_plain("localhost", "GET", "healthz", timeout())).await,
        http_probe(addr, http_plain("localhost", "GET", "@evil/x", timeout())).await,
        http2_probe(addr, http_opts("localhost", "GET", "healthz", timeout())).await,
        http2_probe(
            addr,
            http_opts("localhost", "GET", "/", timeout()).headers(&[("host", "@evil")]),
        )
        .await,
    ] {
        assert_eq!(
            obs.failure.as_ref().map(|e| e.kind),
            Some(ip_x::FailureKind::Protocol),
            "non-origin path/bad authority must fail as Protocol: {obs:?}"
        );
    }
    let h3 = http3_probe(addr, http_insecure("localhost", "GET", "healthz", timeout())).await;
    assert_eq!(
        h3.failure.as_ref().map(|e| e.kind),
        Some(ip_x::FailureKind::Protocol),
        "h3 must reject a non-origin path before QUIC setup: {h3:?}"
    );
    assert!(
        listener.accept().is_err(),
        "validation failures must not open a connection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http3_lowercase_head_is_not_treated_as_head() {
    let fixture = FixtureServer::start().await;
    let obs = http3_probe(fixture.udp_addr(), http_insecure("localhost", "head", "/", timeout())).await;
    assert!(
        obs.failure.is_none(),
        "lowercase extension method must complete: {obs:?}"
    );
    assert_eq!(obs.status, Some(200), "{obs:?}");
    assert_eq!(obs.body_bytes, Some(2), "only exact HEAD suppresses the body: {obs:?}");
    assert_eq!(obs.body_snippet.as_deref(), Some("ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn zero_body_cap_skips_body_and_preserves_output_capture() {
    let fixture = FixtureServer::start().await;
    let dir = temp_path("ip-x-zero-cap", "");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let out_path = dir.join("capture.bin");
    std::fs::write(&out_path, b"PREVIOUS CAPTURE").expect("seed capture");

    let options = http_insecure("localhost", "GET", "/", timeout())
        .max_body_bytes(0)
        .output(Some(&out_path));
    let h1 = http_probe(fixture.tcp_addr(), options).await;
    let h2 = http2_probe(fixture.tcp_addr(), options).await;
    let h3 = http3_probe(fixture.udp_addr(), options).await;
    for obs in [&h1, &h2, &h3] {
        assert!(obs.failure.is_none(), "zero cap is headers-only success: {obs:?}");
        assert_eq!(obs.status, Some(200), "{obs:?}");
        assert_eq!(obs.body_bytes, Some(0), "{obs:?}");
        assert!(
            obs.body_capped,
            "headers-only on a body-bearing response is capped at zero: {obs:?}"
        );
        assert!(
            obs.body_snippet.is_none(),
            "headers-only must not capture a body snippet: {obs:?}"
        );
    }
    assert_eq!(
        std::fs::read(&out_path).expect("read capture"),
        b"PREVIOUS CAPTURE",
        "a zero body cap must not replace the capture"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn probe_cli_expect_status_rejects_incomplete_attempts_even_with_200_headers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let (ok, stdout, stderr) = run_probe_expect(
        &fixture,
        &[
            "--protocol",
            "http",
            "--header",
            "host: stall.invalid",
            "--count",
            "1",
            "--expect-status",
            "2xx",
        ],
    );
    assert!(
        !ok,
        "incomplete attempts must violate --expect-status even when headers say 200: {stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("expectation violated:") && stderr.contains("1 of 1 attempt(s) failed to complete"),
        "violation must name the incomplete attempt count: {stderr}"
    );
    assert!(
        stdout.contains("failure:  1"),
        "aggregate must show the failure: {stdout}"
    );
}

#[test]
fn probe_cli_expect_rate_gates_the_http_repeat_aggregate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    for rate in ["0.5", "1", "100%"] {
        let (ok, _, stderr) =
            run_probe_expect(&fixture, &["--protocol", "http", "--count", "6", "--expect-rate", rate]);
        assert!(
            ok,
            "--expect-rate {rate} should pass when every attempt succeeds: {stderr}"
        );
    }
}
