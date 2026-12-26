use crate::common::*;

#[test]
fn probe_command_resolves_through_doh_fixture_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let doh = format!("https://{}/dns-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            "host.example",
            "--doh",
            &doh,
            "--insecure",
            "--count",
            "1",
            "--timeout",
            "800",
        ])
        .output()
        .expect("run probe --doh");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("did not resolve") && !stderr.contains("did not resolve"),
        "probe --doh must resolve via DoH, not fail to resolve: {stdout}
{stderr}"
    );
    assert!(
        stdout.contains("192.0.2.77") || stderr.contains("192.0.2.77"),
        "probe --doh must probe the DoH-resolved A record: {stdout}
{stderr}"
    );
}

#[test]
fn dns_cli_doh_hostname_endpoint_works_at_concurrency_one() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let doh = format!("https://localhost:{}/dns-query", fixture.tcp_addr().port());
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &doh,
            "--insecure",
            "--concurrency",
            "1",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run dns --doh --concurrency 1");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "dns --doh must exit 0: {stdout}\n{stderr}");
    assert!(
        stdout.contains("192.0.2.77"),
        "the DoH hostname endpoint must resolve and answer at concurrency 1: {stdout}\n{stderr}"
    );
}

#[test]
fn probe_command_resolves_through_dot_fixture_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let dot = fixture.dot_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "probe",
            "host.example",
            "--dot",
            &dot,
            "--insecure",
            "--count",
            "1",
            "--timeout",
            "800",
        ])
        .output()
        .expect("run probe --dot");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("did not resolve") && !stderr.contains("did not resolve"),
        "probe --dot must resolve via DoT, not fail: {stdout}
{stderr}"
    );
    assert!(
        stdout.contains("192.0.2.77") || stderr.contains("192.0.2.77"),
        "probe --dot must probe the DoT-resolved A record: {stdout}
{stderr}"
    );
}

#[test]
fn dns_cli_doh_reports_error_from_a_non_dns_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh against a non-DNS endpoint");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh should still exit 0 (an error is an observation): {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("invalid response"),
        "expected a DoH parse-error observation: {stdout}"
    );
}

#[test]
fn dns_cli_doh_reports_nodata_as_an_empty_success() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-empty", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh against a NODATA endpoint");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("no A records found"),
        "a NODATA answer must report the empty answer: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--timeout",
            "2000",
            "--json",
        ])
        .output()
        .expect("run dns --doh --json against a NODATA endpoint");
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("dns JSON output");
    let rows = value["targets"][0]["observations"]
        .as_array()
        .expect("dns observations");
    let doh = rows
        .iter()
        .find(|row| row["resolver"].as_str() == Some(endpoint.as_str()) && row["record_type"] == "A")
        .expect("DoH A row");
    assert!(doh["error"].is_null(), "NODATA must not be an error: {doh}");
    assert!(doh["latency_ms"].is_number(), "NODATA carries a latency: {doh}");
    assert_eq!(doh["records"].as_array().map(Vec::len), Some(0));
}

#[test]
fn dns_cli_doh_distinguishes_a_cname_only_answer_from_nodata() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-cname", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh against a CNAME-only endpoint");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh should still exit 0 (an error is an observation): {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(
            "resolved only to a CNAME (the DoH endpoint did not follow the alias); no A record in its answer"
        ),
        "a CNAME-only answer must be named as an unfollowed alias, not NODATA: {stdout}"
    );
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh against a CNAME-only endpoint --json");
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("dns JSON output");
    let rows = value["targets"][0]["observations"]
        .as_array()
        .expect("dns observations");
    let doh = rows
        .iter()
        .find(|row| row["resolver"].as_str() == Some(endpoint.as_str()) && row["record_type"] == "A")
        .expect("DoH A row");
    let error = doh["error"]["message"].as_str().unwrap_or_default();
    assert!(
        error.contains("resolved only to a CNAME") && !error.contains("no A records found"),
        "the DoH row must report an unfollowed CNAME, not NODATA: {doh}"
    );
}

#[test]
fn dns_cli_doh_reports_nxdomain_as_a_failure_observation() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-nxdomain", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh against an NXDOMAIN endpoint");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("answered NXDomain"),
        "an NXDOMAIN DoH answer must name the rcode, not report success: {stdout}"
    );
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "A",
            "--json",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh NXDOMAIN --json");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("dns JSON output");
    let rows = value["targets"][0]["observations"]
        .as_array()
        .expect("dns observations");
    let doh = rows
        .iter()
        .find(|row| row["resolver"].as_str() == Some(endpoint.as_str()) && row["record_type"] == "A")
        .expect("DoH A row");
    let error = doh["error"]["message"].as_str().unwrap_or_default();
    assert!(
        error.contains("NXDomain") && !error.contains("no A records found"),
        "the DoH row must carry an NXDOMAIN error, not NODATA: {doh}"
    );
    assert!(!doh["error"].is_null(), "NXDOMAIN must remain a failure");
}

#[test]
fn dns_cli_doh_escapes_control_bytes_in_wire_decoded_names() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-escape", fixture.tcp_addr());

    for fmt in ["", "--csv", "--json"] {
        let mut args = vec![
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--record-type",
            "CNAME",
            "--timeout",
            "2000",
        ];
        if !fmt.is_empty() {
            args.push(fmt);
        }
        let out = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args(args)
            .output()
            .expect("run dns --doh against the ESC-laden CNAME endpoint");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{fmt:?} should exit 0: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !stdout.contains('\u{1b}'),
            "{fmt:?} output must not carry a raw ANSI ESC: {stdout:?}"
        );
        if fmt == "--json" {
            let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("dns escape JSON");
            let found = parsed["targets"][0]["observations"]
                .as_array()
                .expect("observations")
                .iter()
                .filter_map(|obs| obs["records"].as_array())
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .any(|record| record == "\\033\\[31mEVIL");
            assert!(found, "JSON record must carry the canonical escaped label: {stdout}");
        } else {
            assert!(
                stdout.contains("\\033\\[31mEVIL"),
                "{fmt:?} output must show the canonical escaped label: {stdout}"
            );
        }
    }
}

#[test]
fn dns_cli_queries_dot_fixture_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = fixture.dot_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--dot",
            &endpoint,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --dot");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --dot should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("192.0.2.77"), "DoT A record missing: {stdout}");
    assert!(stdout.contains("2001:db8::77"), "DoT AAAA record missing: {stdout}");
    assert!(
        stdout.contains(&format!("{endpoint} (DoT)")),
        "DoT endpoint should be labeled in output: {stdout}"
    );
}

#[test]
fn dns_cli_dot_repeat_aggregates() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = fixture.dot_addr().to_string();

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--dot",
            &endpoint,
            "--insecure",
            "--count",
            "3",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --dot --count");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --dot --count should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("{endpoint} (DoT)")) && stdout.contains("100.0%"),
        "expected a DoT repeat row with 100.0% success: {stdout}"
    );
}

#[test]
fn dns_cli_multiple_targets_render_each_and_emit_json_array() {
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["dns", "1.1.1.1", "8.8.8.8"])
        .output()
        .expect("run dns with two targets");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target dns should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("DNS 1.1.1.1") && stdout.contains("DNS 8.8.8.8"),
        "each target's report must render: {stdout}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["dns", "1.1.1.1", "8.8.8.8", "--json"])
        .output()
        .expect("run multi-target dns --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target dns --json should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("dns --json must parse");
    let reports = parsed["targets"].as_array().expect("targets array");
    assert_eq!(reports.len(), 2, "expected 2 reports: {stdout}");
    let targets: Vec<&str> = reports
        .iter()
        .filter_map(|r| r.get("target").and_then(serde_json::Value::as_str))
        .collect();
    assert!(targets.contains(&"1.1.1.1"), "report for 1.1.1.1 missing: {targets:?}");
    assert!(targets.contains(&"8.8.8.8"), "report for 8.8.8.8 missing: {targets:?}");
}

#[test]
fn dns_cli_concurrency_parallelizes_and_preserves_target_order() {
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["dns", "1.1.1.1", "8.8.8.8", "--concurrency", "2", "--json"])
        .output()
        .expect("run dns --concurrency 2 --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --concurrency should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("dns --json must parse");
    let reports = parsed["targets"].as_array().expect("targets array");
    assert_eq!(reports.len(), 2, "expected 2 reports: {stdout}");
    let targets: Vec<&str> = reports
        .iter()
        .filter_map(|r| r.get("target").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(
        targets,
        vec!["1.1.1.1", "8.8.8.8"],
        "concurrent dns must preserve input target order: {targets:?}"
    );

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["dns", "1.1.1.1", "8.8.8.8", "--concurrency", "0", "--json"])
        .output()
        .expect("run dns --concurrency 0");
    assert!(
        !out.status.success(),
        "dns --concurrency 0 must be rejected: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("must be at least 1"),
        "a zero concurrency must name the fix: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dns_cli_csv_export_renders_rows() {
    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args(["dns", "1.1.1.1", "8.8.8.8", "--csv"])
        .output()
        .expect("run multi-target dns --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "multi-target dns --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some(
            "host,resolver,record_type,attempts,success_rate,latency_mean_ms,latency_min_ms,latency_p50_ms,latency_p90_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,latency_jitter_ms,failures,failure_counts,ttl,records,failure_kind,failure_message"
        ),
        "CSV header: {stdout}"
    );
    assert!(
        stdout.lines().any(|l| l.starts_with("1.1.1.1,system,A,1,1.0000")),
        "expected an A row for 1.1.1.1: {stdout}"
    );
    assert!(
        stdout.lines().any(|l| l.starts_with("8.8.8.8,")),
        "expected rows for 8.8.8.8: {stdout}"
    );
}

#[test]
fn dns_cli_repeat_csv_carries_min_ttl() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "2000",
            "--count",
            "3",
            "--csv",
        ])
        .output()
        .expect("run dns --doh --count 3 --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh --count 3 --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.lines().any(|l| l.contains(",3,1.0000") && l.contains(",60,")),
        "the repeat CSV row should aggregate 3 attempts and carry ttl=60: {stdout}"
    );
}
