use crate::common::*;

#[test]
fn diagnose_cli_multiple_targets_render_each_and_emit_json_array() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr1 = fixture.tcp_addr().to_string();
    let host1 = addr1.clone();
    let addr2 = "127.0.0.2".to_string();
    let host2 = "127.0.0.2".to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["diagnose", &addr1, &addr2, "--insecure", "--timeout", "1500"])
        .output()
        .expect("run diagnose with two targets");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target diagnose should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("DNS {host1}")) && stdout.contains(&format!("DNS {host2}")),
        "each target's report must render: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["diagnose", &addr1, &addr2, "--insecure", "--json", "--timeout", "1500"])
        .output()
        .expect("run multi-target diagnose --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target diagnose --json should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("diagnose --json must parse");
    let reports = parsed["targets"].as_array().expect("targets array");
    assert_eq!(reports.len(), 2, "expected 2 reports: {stdout}");
    let targets: Vec<&str> = reports
        .iter()
        .filter_map(|r| r.get("target").and_then(serde_json::Value::as_str))
        .collect();
    assert!(
        targets.contains(&host1.as_str()),
        "report for {host1} missing: {targets:?}"
    );
    assert!(
        targets.contains(&host2.as_str()),
        "report for {host2} missing: {targets:?}"
    );
}

#[test]
fn diagnose_multi_target_json_stays_array_when_one_target_is_unresolved() {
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
            "[::1]",
            "--ipv4",
            "--insecure",
            "--json",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run mixed-resolved diagnose --json");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "an unresolved target must fail the sweep even when the other host resolved"
    );
    assert!(
        stderr.contains("produced no address"),
        "the error must name the unresolved target(s): {stderr}"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("diagnose --json must parse");
    let reports = parsed["targets"]
        .as_array()
        .expect("a >1 target invocation must stay a JSON array when one host is unresolved");
    assert_eq!(
        reports.len(),
        2,
        "both resolved and unresolved targets must stay in the JSON report: {parsed}"
    );
    assert_eq!(reports[0]["target"], addr);
    assert!(
        reports[0].get("error").is_none(),
        "resolved report must omit error: {parsed}"
    );
    assert_eq!(reports[1]["target"], "[::1]");
    assert!(
        reports[1]["error"]
            .as_str()
            .is_some_and(|e| e.contains("scope leaves no IPv4 addresses")),
        "unresolved report must carry its structured error: {parsed}"
    );
    assert_eq!(reports[1]["dns"].as_array().map(Vec::len), Some(0));
    assert_eq!(reports[1]["tcp"].as_array().map(Vec::len), Some(0));
    assert_eq!(reports[1]["http"].as_array().map(Vec::len), Some(0));
}

#[test]
fn diagnose_multiple_targets_preserve_input_order_under_concurrency() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr1 = fixture.tcp_addr().to_string();
    let host1 = addr1.clone();
    let addr2 = "127.0.0.2".to_string();
    let host2 = "127.0.0.2".to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr1,
            &addr2,
            "--insecure",
            "--concurrency",
            "4",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run concurrent multi-target diagnose");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "concurrent multi-target diagnose should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p1 = stdout
        .find(&format!("DNS {host1}"))
        .expect("first target's report must render");
    let p2 = stdout
        .find(&format!("DNS {host2}"))
        .expect("second target's report must render");
    assert!(p1 < p2, "target order must be preserved under --concurrency: {stdout}");
}

#[test]
fn probe_sweep_preserves_input_order_under_concurrency() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr1 = fixture.tcp_addr().to_string();
    let host1 = "127.0.0.1".to_string();
    let addr2 = "127.0.0.2".to_string();
    let host2 = "127.0.0.2".to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["tcp", &addr1, &addr2, "--concurrency", "4", "--timeout", "1500"])
        .output()
        .expect("run concurrent tcp sweep");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "concurrent tcp sweep should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p1 = stdout
        .find(&format!("{host1}:"))
        .expect("first target's label must render");
    let p2 = stdout
        .find(&format!("{host2}:"))
        .expect("second target's label must render");
    assert!(
        p1 < p2,
        "probe sweep target order must be preserved under --concurrency: {stdout}"
    );
}

#[test]
fn diagnose_cli_strict_aggregates_across_targets() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr1 = fixture.tcp_addr().to_string();
    let closed = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let addr2 = closed.local_addr().expect("ephemeral addr").to_string();
    drop(closed);

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr1,
            &addr2,
            "--insecure",
            "--strict",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run multi-target diagnose --strict");
    assert!(
        !out.status.success(),
        "an unhealthy target must fail --strict: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn diagnose_surfaces_a_redirect_observation() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr.to_string(),
            "--sni",
            "redirect.invalid",
            "--insecure",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose against the redirect route");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose should not fail hard on a redirect: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("redirected"),
        "diagnose should raise a redirect diagnosis: {stdout}"
    );
    assert!(
        stdout.contains("redirect.invalid/landed"),
        "redirect diagnosis should name the Location target: {stdout}"
    );
}

#[test]
fn http_cli_sni_override_reaches_the_http_host_header() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &addr.to_string(), // an IP literal target
            "--sni",
            "redirect.invalid",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http --sni");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --sni should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("302"),
        "the fixture's redirect.invalid route (keyed on the Host header) must fire: {stdout}"
    );
    assert!(
        stdout.contains("redirect.invalid"),
        "output should show the presented SNI/host: {stdout}"
    );
}

#[test]
fn tls_cli_sni_override_presents_chosen_name_and_validates() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "tls",
            &addr.to_string(),
            "--sni",
            "localhost",
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run tls --sni");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "tls --sni should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"sni\": \"localhost\""),
        "observation must record the overridden SNI: {stdout}"
    );
    assert!(
        stdout.contains("\"success\": true"),
        "the handshake to the fixture IP presenting localhost must succeed: {stdout}"
    );
}

#[test]
fn probe_cli_sni_override_aggregates_under_presented_host() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "http",
            "--sni",
            "redirect.invalid",
            "--count",
            "3",
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run probe --protocol http --sni");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "probe http --sni should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("success:  3"),
        "all repeated probes under the presented host should succeed: {stdout}"
    );
}

#[test]
fn http_cli_path_requests_the_given_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &addr.to_string(),
            "--path",
            "/dns-query",
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http --path");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --path should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"path\": \"/dns-query\""),
        "observation must record the requested path: {stdout}"
    );
    assert!(
        stdout.contains("\"body_bytes\":"),
        "json must carry the body size: {stdout}"
    );
    assert!(
        !stdout.contains("\"body_bytes\": 2"),
        "the /dns-query route must be served (not the 2-byte plain body): {stdout}"
    );
}

#[test]
fn http_cli_default_path_is_root() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["http", &addr.to_string(), "--insecure", "--json", "--timeout", "2000"])
        .output()
        .expect("run http without --path");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"path\": \"/\""),
        "default observation path must be /: {stdout}"
    );
    assert!(
        stdout.contains("\"body_bytes\": 2"),
        "the default / route serves the 2-byte body: {stdout}"
    );
}

#[test]
fn http_cli_header_reaches_server_on_the_wire() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let tcp = fixture.tcp_addr();
    let udp = fixture.udp_addr();

    for protocol in ["http", "http2"] {
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([
                protocol,
                &tcp.to_string(),
                "--header",
                "x-fixture-marker: present",
                "--insecure",
                "--json",
                "--timeout",
                "2000",
            ])
            .output()
            .expect("run with --header");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{protocol} --header should exit 0: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("\"status\": 202"),
            "{protocol} must have sent the header (202 expected): {stdout}"
        );
    }

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http3",
            &udp.to_string(),
            "--header",
            "x-fixture-marker: present",
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http3 with --header");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http3 --header should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"status\": 202"),
        "http3 must have sent the header (202 expected): {stdout}"
    );
}

#[test]
fn http_cli_header_reads_from_file_and_stdin() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let path = std::env::temp_dir().join(format!("ip-x-header-test-{}.txt", std::process::id()));
    std::fs::write(&path, b"x-fixture-marker: present\n").expect("write header file");
    let file_arg = format!("@{}", path.display());
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &addr,
            "--header",
            &file_arg,
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http --header @file");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --header @file should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"status\": 202"),
        "the file header must reach the server (202 expected): {stdout}"
    );
    let _ = std::fs::remove_file(&path);

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &addr,
            "--header",
            "-",
            "--insecure",
            "--json",
            "--timeout",
            "2000",
        ])
        .write_stdin("x-fixture-marker: present\n")
        .output()
        .expect("run http --header -");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http --header - should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"status\": 202"),
        "the stdin header must reach the server (202 expected): {stdout}"
    );
}

#[test]
fn http_cli_rejects_malformed_header() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &addr.to_string(),
            "--header",
            "no-colon-here",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run http with a malformed --header");
    assert!(
        !out.status.success(),
        "a malformed --header must be rejected: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("NAME:VALUE"),
        "the error must explain the expected form: {stderr}"
    );
}

#[test]
fn http_probes_record_response_headers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let tcp = fixture.tcp_addr();

    for protocol in ["http", "http2"] {
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([protocol, &tcp.to_string(), "--insecure", "--json", "--timeout", "2000"])
            .output()
            .expect("run with header recording");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{protocol} should exit 0: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("\"server\""),
            "{protocol} JSON must carry the response headers: {stdout}"
        );
        assert!(
            stdout.contains("ip-x-fixture"),
            "{protocol} must record the server header value: {stdout}"
        );
    }
}

#[test]
fn http3_probe_records_response_headers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let udp = fixture.udp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["http3", &udp.to_string(), "--insecure", "--json", "--timeout", "2000"])
        .output()
        .expect("run http3 with header recording");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http3 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("\"server\""),
        "http3 JSON must carry the response headers: {stdout}"
    );
    assert!(
        stdout.contains("ip-x-fixture"),
        "http3 must record the server header value: {stdout}"
    );
}

#[test]
fn http3_json_reports_wire_sni_and_handshake_latency() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let udp = fixture.udp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["http3", &udp.to_string(), "--insecure", "--json", "--timeout", "2000"])
        .output()
        .expect("run http3 JSON");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "http3 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let as_value: serde_json::Value = serde_json::from_str(&stdout).expect("http3 JSON must parse");
    let obs = &as_value["targets"][0]["results"][0];
    let sni = obs["tls"]["sni"].as_str().expect("h3 JSON carries tls.sni");
    assert!(
        !sni.contains('[') && !sni.contains(']'),
        "h3 SNI must be bracket-stripped, got {sni:?}: {stdout}"
    );
    assert!(
        obs["tls"]["latency_ms"].as_u64().is_some(),
        "h3 TLS sub-observation must carry the handshake latency: {stdout}"
    );
    assert_eq!(
        obs["tls"]["version"].as_str(),
        Some("TLSv1.3"),
        "QUIC is TLS 1.3: {stdout}"
    );
}

#[test]
fn diagnose_cli_request_flags_scope_http_evidence() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr.to_string(),
            "--header",
            "x-fixture-marker: present",
            "--insecure",
            "--path",
            "/",
            "--method",
            "GET",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose with request flags");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --header should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("202"),
        "the HTTP phase must carry the marker header (202 expected): {stdout}"
    );
    assert!(stdout.contains("HTTPS"), "HTTP evidence missing: {stdout}");
    assert!(stdout.contains("Diagnosis"), "diagnoses missing: {stdout}");
}
