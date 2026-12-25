use crate::common::*;

#[test]
fn http_cli_report_shows_certificate_and_covers_verdict() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http", &addr, "--sni", "localhost", "--insecure", "--timeout", "2000"])
        .output()
        .expect("run http --sni localhost");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --sni localhost should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("cert : "),
        "http report must show the certificate row: {stdout}"
    );
    assert!(
        stdout.contains("covers localhost: yes"),
        "http report must show the SAN-coverage verdict: {stdout}"
    );
}

#[test]
fn http3_cli_report_shows_certificate_and_covers_verdict() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.udp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http3", &addr, "--sni", "localhost", "--insecure", "--timeout", "2000"])
        .output()
        .expect("run http3 --sni localhost");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http3 --sni localhost should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("cert : "),
        "http3 report must show the certificate row: {stdout}"
    );
    assert!(
        stdout.contains("covers localhost: yes"),
        "http3 report must show the SAN-coverage verdict: {stdout}"
    );
}

#[test]
fn http_cli_csv_export_renders_status_rows() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http", &addr, "--insecure", "--csv", "--timeout", "2000"])
        .output()
        .expect("run http --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some(
            "host,destination,protocol,method,path,status,location,body_bytes,ttfb_ms,latency_ms,sni,version,cipher,alpn,subject,issuer,not_before_utc,not_after_utc,sans,covers,headers,body_snippet,failure_kind,failure_message,body_capped"
        ),
        "CSV header: {stdout}"
    );
    assert!(
        lines.any(|l| l.starts_with("127.0.0.1,") && l.contains(",200,")),
        "expected a row with status 200: {stdout}"
    );
    assert!(
        stdout.contains("server: ip-tools-fixture"),
        "the http --csv row should carry the observed response headers (the fixture sets `server: ip-tools-fixture`): {stdout}"
    );
    assert!(
        stdout.contains("body content") || stdout.contains(",ok,") || stdout.contains("body_snippet"),
        "the http --csv row should carry the response body snippet: {stdout}"
    );
}

#[test]
fn http_cli_csv_exposes_negotiated_tls_details() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    for cmd in ["http", "http2", "http3"] {
        let dest = if cmd == "http3" {
            fixture.udp_addr().to_string()
        } else {
            addr.clone()
        };
        let out = Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args([cmd, &dest, "--insecure", "--csv", "--timeout", "2000"])
            .output()
            .unwrap_or_else(|e| panic!("run {cmd} --csv: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{cmd} --csv should exit 0: {stdout}
{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("version,cipher,alpn,subject,issuer,not_before_utc,not_after_utc"),
            "{cmd} --csv must carry the TLS header: {stdout}"
        );
        assert!(
            stdout.contains(",TLSv1.3,") || stdout.contains(",TLSv1.2,"),
            "{cmd} --csv must expose the negotiated TLS version: {stdout}"
        );
        if cmd != "http3" {
            assert!(
                stdout.contains("subject=") || stdout.contains("CN="),
                "{cmd} --csv must expose the certificate subject: {stdout}"
            );
        }
    }
}

#[test]
fn http_cli_insecure_probes_self_signed_fixture() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http2", &addr.to_string(), "--insecure", "--timeout", "2000"])
        .output()
        .expect("run http2 --insecure");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http2 --insecure should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("200"), "expected a 200 response: {stdout}");
    assert!(stdout.contains("HTTP/2"), "expected HTTP/2: {stdout}");

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http2", &addr.to_string(), "--timeout", "2000"])
        .output()
        .expect("run http2 without --insecure");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("certificate") || stdout.contains("failed") || !out.status.success(),
        "without --insecure the self-signed cert must be rejected: {stdout}"
    );
}

#[test]
fn http_cli_plain_probes_cleartext_http() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.plain_addr();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http", &addr.to_string(), "--plain", "--timeout", "2000"])
        .output()
        .expect("run http --plain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --plain should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("200"), "expected a 200 response: {stdout}");
    assert!(
        stdout.contains("HTTP/1.1"),
        "expected HTTP/1.1 over plaintext: {stdout}"
    );
    assert!(
        stdout.contains("server: ip-tools-plain") || stdout.contains("body content"),
        "expected the cleartext response (headers/body) to surface: {stdout}"
    );
}

#[test]
fn http_cli_includes_body_content_snippet() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http2", &addr, "--insecure", "--timeout", "2000"])
        .output()
        .expect("run http2 --insecure");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http2 --insecure should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("body content: ok"),
        "small body snippet must be captured: {stdout}"
    );

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http2", &addr, "--insecure", "--json", "--timeout", "2000"])
        .output()
        .expect("run http2 --insecure --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"body_snippet\": \"ok\""),
        "json must carry the body snippet: {stdout}"
    );
}

#[test]
fn http_output_body_writes_full_body_to_file() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    for (cmd, dest_addr) in [
        ("http", fixture.tcp_addr().to_string()),
        ("http2", fixture.tcp_addr().to_string()),
        ("http3", fixture.udp_addr().to_string()),
    ] {
        let dir = std::env::temp_dir();
        let out_path = dir.join(format!("ip-tools-output-body-{cmd}-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&out_path);
        let out = Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args([
                cmd,
                &dest_addr,
                "--insecure",
                "--output-body",
                out_path.to_str().unwrap(),
                "--timeout",
                "2000",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run {cmd} --output-body: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{cmd} --output-body should exit 0: {stdout}
{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let written = std::fs::read_to_string(&out_path)
            .unwrap_or_else(|e| panic!("read {cmd} output body file {out_path:?}: {e}"));
        assert_eq!(written, "ok", "{cmd} must write the full body verbatim to the file");
        let _ = std::fs::remove_file(&out_path);
    }
}

#[test]
fn http_output_body_does_not_replace_a_capture_with_an_incomplete_body() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    for (cmd, dest_addr) in [
        ("http", fixture.tcp_addr().to_string()),
        ("http2", fixture.tcp_addr().to_string()),
        ("http3", fixture.udp_addr().to_string()),
    ] {
        let dir = std::env::temp_dir();
        let out_path = dir.join(format!("ip-tools-output-body-stalled-{cmd}-{}.txt", std::process::id()));
        std::fs::write(&out_path, b"previous capture").expect("seed capture");
        let out = Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args([
                cmd,
                &dest_addr,
                "--sni",
                "stall.invalid",
                "--insecure",
                "--output-body",
                out_path.to_str().unwrap(),
                "--timeout",
                "500",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run {cmd} --output-body against stall: {e}"));
        assert!(
            out.status.success(),
            "{cmd} stalled body should still exit 0: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let written = std::fs::read(&out_path).expect("read capture");
        assert_eq!(
            written, b"previous capture",
            "{cmd} must not truncate/replace the capture with an incomplete body"
        );
        let _ = std::fs::remove_file(&out_path);
    }
}

#[test]
fn http_cli_truncates_large_body_snippet() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["http", &addr, "--sni", "big.invalid", "--insecure", "--timeout", "2000"])
        .output()
        .expect("run http --sni big.invalid");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http big.invalid should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let snippet_line = stdout
        .lines()
        .find(|l| l.contains("body content:"))
        .expect("a body content line must be present");
    assert!(
        snippet_line.ends_with('…'),
        "large body snippet must be truncated with …: {stdout}"
    );
}

#[test]
fn http_cli_sends_request_body_through_echo() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "http",
            &addr,
            "--sni",
            "echo.invalid",
            "--body",
            "cli-body-7fa3",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http --body");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --body should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("cli-body-7fa3"),
        "the --body must reach the server and be echoed back: {stdout}"
    );
}

#[test]
fn http_cli_body_reads_from_file_and_stdin() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let path = std::env::temp_dir().join(format!("ip-tools-body-test-{}.txt", std::process::id()));
    std::fs::write(&path, b"file-body-9d2c").expect("write body file");
    let file_arg = format!("@{}", path.display());
    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "http",
            &addr,
            "--sni",
            "echo.invalid",
            "--body",
            &file_arg,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http --body @file");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --body @file should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("file-body-9d2c"),
        "the file body must reach the server and be echoed back: {stdout}"
    );
    let _ = std::fs::remove_file(&path);

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "http",
            &addr,
            "--sni",
            "echo.invalid",
            "--body",
            "-",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .write_stdin("stdin-body-4ab1")
        .output()
        .expect("run http --body -");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --body - should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("stdin-body-4ab1"),
        "the stdin body must reach the server and be echoed back: {stdout}"
    );
}

#[test]
fn diagnose_cli_sends_request_body_through_echo() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            &addr,
            "--sni",
            "echo.invalid",
            "--body",
            "diag-body-5c1",
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run diagnose --body --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --body should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("diag-body-5c1"),
        "the --body must appear in the diagnose HTTP evidence: {stdout}"
    );
}

#[test]
fn diagnose_cli_csv_export_renders_diagnosis_rows() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["diagnose", &addr, "--insecure", "--csv", "--timeout", "1500"])
        .output()
        .expect("run diagnose --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("host,severity,category,confidence,summary,evidence,possible_causes"),
        "CSV header: {stdout}"
    );
    let some_row = lines.any(|l| l.starts_with(&format!("{addr},")));
    assert!(some_row, "expected a per-host diagnosis row: {stdout}");
    assert!(
        stdout.contains("QUIC/HTTP3 fails while TCP+HTTPS succeeds")
            && stdout.contains("TCP path OK; UDP/QUIC path failed")
            && stdout.contains("QUIC disabled / not offered by server"),
        "expected the diagnosis row to carry its evidence and possible causes: {stdout}"
    );
    assert!(
        !stdout.contains("TotalConnectivityLoss") && !stdout.contains(",High,") && !stdout.contains(",Medium,"),
        "diagnose --csv must use JSON enum spellings, not Debug's: {stdout}"
    );
}

#[test]
fn diagnose_flags_http_status_flapping_on_transport_healthy_path() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            &addr,
            "--sni",
            "flap.invalid",
            "--insecure",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose against flapping route");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("HTTP status flapping") && stdout.contains("flapping / degraded backend"),
        "the flapping diagnosis (and its possible cause) must surface: {stdout}"
    );
}

#[test]
fn diagnose_count_controls_the_stability_repeat() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            &addr,
            "--sni",
            "flap.invalid",
            "--insecure",
            "--count",
            "1",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose --count 1");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --count 1 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !stdout.contains("HTTP status flapping"),
        "a single attempt cannot observe status flapping, so --count 1 must suppress the verdict: {stdout}"
    );

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            &addr,
            "--sni",
            "flap.invalid",
            "--insecure",
            "--count",
            "5",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose --count 5");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("HTTP status flapping"),
        "a 5-attempt stability repeat should observe 200/503 flapping: {stdout}"
    );
}

#[test]
fn diagnose_flags_latency_instability_on_stable_transport() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            &addr,
            "--sni",
            "slowflap.invalid",
            "--insecure",
            "--timeout",
            "3000",
        ])
        .output()
        .expect("run diagnose against slow-flapping route");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Latency instability") && stdout.contains("only the latency tail is long"),
        "the latency-instability diagnosis (and its evidence) must surface: {stdout}"
    );
}
