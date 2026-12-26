use crate::common::*;

#[test]
fn tcp_cli_multiple_targets_produce_per_target_array() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr1 = fixture.tcp_addr().to_string();
    let addr2 = "127.0.0.2:443".to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["tcp", &addr1, &addr2, "--timeout", "1000"])
        .output()
        .expect("run tcp with two targets");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target tcp should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("127.0.0.1:") && stdout.contains("127.0.0.2:"),
        "each target block must be labeled: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["tcp", &addr1, &addr2, "--json", "--timeout", "1000"])
        .output()
        .expect("run multi-target tcp --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target tcp --json should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("tcp --json must parse");
    let reports = parsed["targets"].as_array().expect("targets array");
    assert_eq!(reports.len(), 2, "expected 2 reports: {stdout}");
    let targets: Vec<&str> = reports
        .iter()
        .filter_map(|r| r.get("target").and_then(serde_json::Value::as_str))
        .collect();
    assert!(
        targets.contains(&addr1.as_str()),
        "report for {addr1} missing: {targets:?}"
    );
    assert!(
        targets.contains(&"127.0.0.2"),
        "report for 127.0.0.2 (default port omitted) missing: {targets:?}"
    );
}

#[test]
fn diagnose_cli_includes_doh_resolver_evidence() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "500",
        ])
        .output()
        .expect("run diagnose --doh");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --doh should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("192.0.2.77"),
        "DoH-resolved record missing from evidence: {stdout}"
    );
    assert!(stdout.contains("Diagnosis"), "diagnoses missing: {stdout}");
}

#[test]
fn diagnose_cli_tls_version_forces_protocol() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr,
            "--insecure",
            "--tls-version",
            "1.3",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run diagnose --tls-version 1.3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --tls-version 1.3 should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("TLSv1.3"),
        "expected a forced TLSv1.3 row in the diagnose output: {stdout}"
    );
    assert!(stdout.contains("HTTPS"), "HTTP evidence missing: {stdout}");
}

#[test]
fn diagnose_cli_tls_version_1_2_skips_http3() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr,
            "--insecure",
            "--tls-version",
            "1.2",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run diagnose --tls-version 1.2");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --tls-version 1.2 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("diagnose JSON must parse");
    let http = value["targets"][0]["http"].as_array().expect("http observations");
    assert!(
        http.iter().any(|obs| obs["protocol"] == "HTTP/1.1") && http.iter().any(|obs| obs["protocol"] == "HTTP/2"),
        "TLS 1.2 diagnosis must still probe HTTP/1.1 and HTTP/2: {http:?}"
    );
    assert!(
        http.iter().all(|obs| obs["protocol"] != "HTTP/3"),
        "TLS 1.2 diagnosis must skip HTTP/3 because QUIC is TLS 1.3-only: {http:?}"
    );
    let tls = value["targets"][0]["tls"].as_array().expect("tls observations");
    assert!(
        tls.iter().all(|obs| obs["version"] == "TLSv1.2"),
        "TLS-version forcing must cover every TLS observation: {tls:?}"
    );
}

#[test]
fn diagnose_cli_includes_dot_resolver_evidence() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = fixture.dot_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            "host.example",
            "--dot",
            &endpoint,
            "--insecure",
            "--timeout",
            "500",
        ])
        .output()
        .expect("run diagnose --dot");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --dot should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("192.0.2.77"),
        "DoT-resolved record missing from evidence: {stdout}"
    );
    assert!(stdout.contains("Diagnosis"), "diagnoses missing: {stdout}");
}

#[test]
fn probe_cli_http2_repeats_fixture_via_protocol_flag() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "http2",
            "--count",
            "3",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http2");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --protocol http2 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Repeated probes"),
        "repeated-probe heading missing: {stdout}"
    );
    assert!(stdout.contains("success:  3"), "expected 3 successes: {stdout}");
}

#[test]
fn probe_cli_http3_repeats_fixture_via_protocol_flag() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.udp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "http3",
            "--count",
            "3",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --protocol http3 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Repeated probes"),
        "repeated-probe heading missing: {stdout}"
    );
    assert!(stdout.contains("success:  3"), "expected 3 successes: {stdout}");
}

#[test]
fn probe_http_repeat_surfaces_status_distribution() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "http",
            "--count",
            "3",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http --count 3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --protocol http should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("success:  3"),
        "expected 3 successful exchanges: {stdout}"
    );
    assert!(
        stdout.contains("200x3"),
        "the HTTP status distribution (200x3) must be surfaced: {stdout}"
    );
    assert!(
        stdout.contains("    ttfb:\n") && stdout.contains("p50:"),
        "the HTTP repeat must surface the ttfb latency block: {stdout}"
    );
}

#[test]
fn probe_cli_csv_export_renders_rows() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["probe", &addr, "--count", "3", "--csv", "--timeout", "2000"])
        .output()
        .expect("run probe --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some(
            "host,destination,attempts,success_rate,latency_mean_ms,latency_min_ms,latency_p50_ms,latency_p90_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,latency_jitter_ms,ttfb_mean_ms,ttfb_min_ms,ttfb_p50_ms,ttfb_p90_ms,ttfb_p95_ms,ttfb_p99_ms,ttfb_max_ms,ttfb_jitter_ms,failures,failure_counts,statuses,error"
        ),
        "CSV header: {stdout}"
    );
    assert!(
        stdout.lines().any(|l| l.contains(&format!("{addr},3,1.0000,"))),
        "expected a 3/3 success row for {addr}: {stdout}"
    );
    assert!(
        stdout.lines().any(|l| {
            let cols: Vec<&str> = l.split(',').collect();
            cols.len() == 24
                && cols.get(12..20).is_some_and(|c| c.iter().all(|v| v.is_empty()))
                && cols.get(20) == Some(&"0")
                && cols.get(21) == Some(&"")
                && cols.get(22) == Some(&"")
                && cols.get(23) == Some(&"")
        }),
        "transport repeat row should leave the ttfb cells empty: {stdout}"
    );
}

#[test]
fn probe_http_csv_export_includes_statuses() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "http",
            "--count",
            "3",
            "--insecure",
            "--csv",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --protocol http --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.lines().any(|l| l.contains("200x3")),
        "the HTTP status distribution must appear in the CSV: {stdout}"
    );
    assert!(
        stdout.contains("ttfb_p50_ms,ttfb_p90_ms,ttfb_p95_ms"),
        "the probe HTTP CSV header must carry the TTFB columns: {stdout}"
    );
    assert!(
        stdout.lines().any(|l| {
            let cols: Vec<&str> = l.split(',').collect();
            cols.len() == 24
                && cols.get(22) == Some(&"200x3")
                && cols.get(23) == Some(&"")
                && cols.get(20) == Some(&"0")
                && cols.get(21) == Some(&"")
                && cols.get(14).is_some_and(|c| !c.is_empty())
                && cols.get(16).is_some_and(|c| !c.is_empty())
                && cols.get(18).is_some_and(|c| !c.is_empty())
        }),
        "the HTTP repeat CSV row must carry non-empty ttfb cells: {stdout}"
    );
}

#[test]
fn probe_cli_plain_repeats_cleartext_http() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.plain_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "http",
            "--count",
            "3",
            "--plain",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http --plain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe --protocol http --plain should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("100.0%") && stdout.contains("success:  3"),
        "the plaintext HTTP repeat should be all-success: {stdout}"
    );
    assert!(
        stdout.contains("200x3"),
        "the plaintext HTTP status distribution (200x3) must appear: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr,
            "--protocol",
            "tls",
            "--count",
            "2",
            "--plain",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol tls --plain");
    assert!(
        !out.status.success(),
        "probe --plain with a non-http protocol must fail: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn diagnose_cli_plain_does_not_attempt_tls_http2_probes() {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind plain listener");
    let addr = listener.local_addr().expect("plain listener addr");
    let tls_hellos = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&tls_hellos);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let counter = Arc::clone(&counter);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut first = [0u8; 1];
                if !matches!(stream.read(&mut first), Ok(1)) {
                    return;
                }
                if first[0] == 0x16 {
                    counter.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let mut request = vec![first[0]];
                let mut buf = [0u8; 512];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                let _ = stream.flush();
            });
        }
    });

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr.to_string(),
            "--plain",
            "--count",
            "1",
            "--timeout",
            "500",
        ])
        .output()
        .expect("run diagnose --plain");
    assert!(
        out.status.success(),
        "diagnose --plain should succeed against a plaintext server: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        tls_hellos.load(Ordering::SeqCst),
        0,
        "diagnose --plain must not run TLS/HTTP2 probes (or discard their results)"
    );
}

#[test]
fn diagnose_cli_plain_probes_cleartext_http_end_to_end() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.plain_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["diagnose", &addr, "--plain", "--count", "2", "--timeout", "2000"])
        .output()
        .expect("run diagnose --plain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --plain should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("200"),
        "diagnose --plain should see the cleartext 200: {stdout}"
    );
    assert!(
        stdout.contains("server: ip-x-plain") || stdout.contains("body content"),
        "the cleartext response (headers/body) must surface: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["diagnose", &addr, "--insecure", "--timeout", "2000"])
        .output()
        .expect("run diagnose without --plain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TLS handshake fails where TCP connects"),
        "without --plain the plaintext endpoint must be TLS-failing: {stdout}"
    );
}

#[test]
fn diagnose_cli_ipv4_and_ipv6_scope_the_pipeline_to_one_family() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.plain_addr().to_string();

    let run = |extra: &[&str]| {
        Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args(["diagnose", &addr, "--plain", "--timeout", "2000"])
            .args(extra)
            .output()
            .expect("run diagnose family scope")
    };

    let out = run(&["--ipv4", "--count", "2"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --ipv4 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("200"),
        "diagnose --ipv4 must probe the v4 loopback's cleartext 200: {stdout}"
    );
    assert!(
        !stdout.contains("AddressFamily"),
        "a family-scoped diagnosis must not raise the cross-family AddressFamily verdict: {stdout}"
    );

    let out = run(&["--ipv6"]);
    assert!(
        !out.status.success(),
        "diagnose --ipv6 on an IPv4 literal must fail (no address of that family)"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--ipv6 scope leaves no IPv6 addresses"),
        "--ipv6 must report the family-scoped empty pool: {stderr}"
    );
    assert!(
        !stderr.contains("did not resolve"),
        "--ipv6 on a resolving target must not claim resolution failed: {stderr}"
    );

    let failed = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["diagnose", &addr, "--ipv4", "--ipv6"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&failed.get_output().stderr).to_string();
    assert!(
        err.contains("cannot be used with") || err.contains("conflicts"),
        "--ipv4 and --ipv6 must conflict at parse: {err}"
    );
}

#[test]
fn probe_json_status_counts_are_deterministic_on_tied_distributions() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let run = |()| {
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([
                "probe",
                &addr,
                "--protocol",
                "http",
                "--insecure",
                "--sni",
                "flap.invalid",
                "--count",
                "6",
                "--json",
                "--timeout",
                "2000",
            ])
            .output()
            .expect("run probe --json against the flap fixture");
        assert!(
            out.status.success(),
            "probe --json should exit 0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("probe --json must parse");
        doc["targets"][0]["results"][0]["status_counts"].clone()
    };
    let a = run(());
    let b = run(());
    assert_eq!(
        a, b,
        "tied status_counts must order identically across runs:\nA={a}\nB={b}"
    );
    assert_eq!(
        a,
        serde_json::json!([{"status": 200, "count": 3}, {"status": 503, "count": 3}]),
        "the 200/503 tie must order by status ascent: {a}"
    );
}

#[test]
fn diagnose_json_probe_order_is_deterministic_across_runs() {
    let run = || {
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args(["diagnose", "localhost", "--json", "--count", "3", "--timeout", "2000"])
            .output()
            .expect("run diagnose --json against localhost");
        assert!(
            out.status.success(),
            "diagnose --json should exit 0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("diagnose --json must parse");
        let probes = doc["targets"][0]["probes"].as_array().expect("probes array").clone();
        let order: Vec<String> = probes
            .iter()
            .map(|p| p["destination"].as_str().expect("destination string").to_string())
            .collect();
        order
    };
    let a = run();
    let b = run();
    assert_eq!(
        a, b,
        "diagnose probes must order identically across runs:\nA={a:?}\nB={b:?}"
    );
}
