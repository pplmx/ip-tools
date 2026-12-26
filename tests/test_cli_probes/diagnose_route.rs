use crate::common::*;

#[test]
fn diagnose_cli_uses_custom_resolver_dns_observations() {
    let dns_server = local_dns_server(&["192.0.2.77"], &[]);
    let out = stdout(
        &cmd()
            .args([
                "diagnose",
                "host.example",
                "--server",
                &dns_server.to_string(),
                "--timeout",
                "400",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("192.0.2.77"), "custom-resolver DNS record missing: {out}");
    assert!(out.contains("Diagnosis"), "diagnoses missing: {out}");
}

#[test]
fn diagnose_unresolved_json_keeps_target_error_and_resolver_detail() {
    let closed = {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind closed udp port");
        socket.local_addr().expect("closed udp addr")
    };
    let assert = cmd()
        .args([
            "diagnose",
            "host.example",
            "--server",
            &closed.to_string(),
            "--timeout",
            "300",
            "--json",
        ])
        .assert()
        .failure();
    let stdout = stdout(&assert);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("diagnose JSON");
    let reports = parsed["targets"].as_array().expect("targets array");
    assert_eq!(reports.len(), 1, "unresolved target must remain in JSON: {parsed}");
    assert_eq!(reports[0]["target"], "host.example");
    let error = reports[0]["error"].as_str().expect("structured error");
    assert!(
        error.contains("did not resolve") && error.contains(&closed.to_string()),
        "error must preserve resolver detail: {error}"
    );
    assert!(
        reports[0]["diagnoses"]
            .as_array()
            .is_some_and(|ds| ds.iter().any(|d| d["rule"] == "dns_total_failure")),
        "unresolved DNS failure must carry its diagnosis: {parsed}"
    );
}

#[test]
fn diagnose_ipv4_scope_filters_out_of_scope_dns_errors_from_diagnoses_but_keeps_raw_json() {
    let listener = local_tcp_listener();
    let dns_server = servfail_aaaa_dns_server(&["127.0.0.1"]);
    let target = format!("host.example:{}", listener.port());
    let out = stdout(
        &cmd()
            .args([
                "diagnose",
                &target,
                "--server",
                &dns_server.to_string(),
                "--ipv4",
                "--json",
                "--timeout",
                "500",
            ])
            .assert()
            .success(),
    );
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("diagnose JSON");
    let report = &parsed["targets"][0];
    let raw_dns = report["dns"].as_array().expect("raw DNS observations");
    assert!(
        raw_dns
            .iter()
            .any(|o| { o["record_type"] == "AAAA" && o["error"].is_object() }),
        "raw JSON must keep the out-of-scope AAAA failure observation: {report}"
    );
    assert!(
        report["diagnoses"]
            .as_array()
            .is_some_and(|ds| ds.iter().all(|d| d["rule"] != "dns_partial_resolver_failure")),
        "--ipv4 must not surface an out-of-scope AAAA resolver diagnosis: {report}"
    );
}

#[test]
fn diagnose_unresolved_csv_includes_rule_and_error_columns() {
    let out = cmd()
        .args(["diagnose", "127.0.0.1", "--ipv6", "--csv", "--timeout", "300"])
        .assert()
        .failure();
    let stdout = stdout(&out);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("host,severity,category,confidence,rule,summary,evidence,possible_causes,error"),
        "diagnose CSV header: {stdout}"
    );
    let row = lines.next().expect("unresolved CSV row");
    assert!(row.starts_with("127.0.0.1,,,,,,,,"), "row: {row:?}");
    assert!(row.contains("scope leaves no IPv6 addresses"), "row: {row:?}");
}

#[test]
fn probe_flow_unresolved_target_is_kept_in_json() {
    let assert = cmd()
        .args(["tcp", "127.0.0.1", "--ipv6", "--json", "--timeout", "300"])
        .assert()
        .failure();
    let stdout = stdout(&assert);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("tcp JSON");
    let targets = parsed["targets"].as_array().expect("targets array");
    assert_eq!(targets.len(), 1, "unresolved target must remain in JSON: {parsed}");
    assert_eq!(targets[0]["target"], "127.0.0.1");
    assert_eq!(targets[0]["results"].as_array().map(Vec::len), Some(0));
    assert!(
        targets[0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("scope leaves no IPv6 addresses")),
        "unresolved target must carry its error: {parsed}"
    );
    let err = stderr(&assert);
    assert!(
        err.contains("scope leaves no IPv6 addresses") && err.contains("produced no address"),
        "stderr must keep the detailed and summary errors: {err}"
    );
}

#[test]
fn diagnose_cli_runs_full_pipeline_against_listener() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args(["diagnose", &addr.to_string(), "--timeout", "400"])
            .assert()
            .success(),
    );
    assert!(out.contains("TCP connect"), "diagnose should show TCP phase: {out}");
    assert!(out.contains("TLS handshake"), "diagnose should show TLS phase: {out}");
    assert!(out.contains("HTTPS"), "diagnose should show HTTP phases: {out}");
    assert!(
        out.contains("Repeated probes"),
        "diagnose should show probe phase: {out}"
    );
    assert!(out.contains("Diagnosis"), "diagnose should render diagnoses: {out}");
}

#[test]
fn route_csv_runtime_failure_emits_an_error_row() {
    let assert = cmd()
        .args(["route", "missing.invalid", "--csv", "--timeout", "300"])
        .assert()
        .failure();
    let out = stdout(&assert);
    let mut lines = out.lines();
    assert_eq!(lines.next(), Some("ttl,hostname,addr,rtt_ms,lost,error"));
    let row = lines.next().expect("route CSV error row");
    assert!(row.starts_with(",,,,,"), "error row must leave hop fields empty: {row}");
    assert!(
        row.to_ascii_lowercase().contains("resolve") || row.contains("missing.invalid"),
        "error row must explain the resolution failure: {row}"
    );
    assert!(lines.next().is_none(), "only one route CSV error row expected: {out}");
}

#[test]
fn route_cli_rejects_ipv6_target() {
    let err = stderr(
        &cmd()
            .args(["route", "::1", "--max-hops", "2", "--timeout", "300"])
            .assert()
            .failure(),
    );
    assert!(err.contains("IPv4"), "expected IPv4-only guard error: {err}");
}

#[test]
fn route_cli_runs_or_errors_gracefully_on_loopback() {
    let assert = cmd()
        .args([
            "route",
            "127.0.0.1",
            "--max-hops",
            "3",
            "--probes-per-hop",
            "1",
            "--timeout",
            "300",
        ])
        .assert();
    let code = assert.get_output().status.code().unwrap_or(-999);
    let text = format!("{}\n{}", stdout(&assert), stderr(&assert));
    let lower = text.to_lowercase();
    if code == 0 {
        assert!(text.contains("Traceroute"), "expected traceroute output: {text}");
    } else {
        assert!(
            lower.contains("icmp") || lower.contains("root") || lower.contains("linux"),
            "route must explain it needs ICMP/root (linux) or is unsupported: {text}"
        );
    }
}

#[test]
fn invalid_target_produces_clean_error() {
    let err = stderr(&cmd().args(["tcp", "1.2.3.4.5"]).assert().failure());
    assert!(err.contains("Error"), "invalid target must error: {err}");
}

#[test]
fn probe_cli_resolves_via_custom_dns_server() {
    let dns_server = local_dns_server(&["127.0.0.1"], &[]);
    let listener = local_tcp_listener();
    let target = format!("host.example:{}", listener.port());
    let out = stdout(
        &cmd()
            .args(["tcp", &target, "--server", &dns_server.to_string(), "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("PASS"), "tcp via custom resolver should PASS: {out}");

    let out = stdout(
        &cmd()
            .args([
                "probe",
                &target,
                "--server",
                &dns_server.to_string(),
                "--count",
                "2",
                "--timeout",
                "800",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("127.0.0.1") && out.contains("success:  2"),
        "probe via custom resolver should show 2 successes on the custom address: {out}"
    );
}

#[test]
fn probe_cli_rejects_invalid_server() {
    let err = stderr(
        &cmd()
            .args(["tcp", "example.com", "--server", "not-an-ip"])
            .assert()
            .failure(),
    );
    assert!(err.contains("invalid DNS server"), "invalid server must error: {err}");
}

#[test]
fn tcp_cli_probes_bracketed_ipv6_literal() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("skipping: no IPv6 loopback available");
        return;
    };
    let addr = listener.local_addr().expect("v6 listener address");
    std::thread::spawn(move || while listener.accept().is_ok() {});
    let out = stdout(
        &cmd()
            .args(["tcp", &addr.to_string(), "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("PASS"), "bracketed IPv6 target should PASS: {out}");

    let out = stdout(
        &cmd()
            .args(["tls", &addr.to_string(), "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("TLS handshake"), "tls CLI header missing: {out}");
}

#[test]
fn tcp_cli_ipv4_and_ipv6_filter_the_probed_family() {
    let addr = local_tcp_listener();

    let out = stdout(
        &cmd()
            .args(["tcp", &addr.to_string(), "--ipv4", "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("PASS"), "--ipv4 should probe the v4 loopback: {out}");

    let assert = cmd()
        .args(["tcp", &addr.to_string(), "--ipv6", "--timeout", "800"])
        .assert()
        .failure();
    let err = stderr(&assert);
    assert!(
        err.contains("scope leaves no IPv6 addresses"),
        "--ipv6 must report the scoped-empty pool, not quietly succeed: {err}"
    );

    cmd()
        .args(["tcp", &addr.to_string(), "--ipv4", "--ipv6"])
        .assert()
        .failure();
}

#[test]
fn strict_exits_nonzero_only_when_probe_fails() {
    let closed = closed_loopback_port();
    cmd()
        .args(["tcp", &closed.to_string(), "--timeout", "400"])
        .assert()
        .success();

    let err = stderr(
        &cmd()
            .args(["tcp", &closed.to_string(), "--timeout", "400", "--strict"])
            .assert()
            .failure(),
    );
    assert!(err.contains("failed"), "strict failure should be reported: {err}");

    let ok = local_tcp_listener();
    cmd()
        .args(["tcp", &ok.to_string(), "--timeout", "800", "--strict"])
        .assert()
        .success();

    cmd()
        .args([
            "probe",
            &closed.to_string(),
            "--strict",
            "--count",
            "2",
            "--timeout",
            "400",
        ])
        .assert()
        .failure();
    cmd()
        .args(["probe", &ok.to_string(), "--strict", "--count", "2", "--timeout", "800"])
        .assert()
        .success();
}

#[test]
fn dns_strict_exits_nonzero_only_when_a_lookup_fails() {
    let closed = {
        let s = UdpSocket::bind("127.0.0.1:0").expect("bind closed udp port");
        s.local_addr().expect("closed udp addr")
    };
    let base = [
        "dns",
        "host.example",
        "--server",
        &closed.to_string(),
        "--timeout",
        "400",
    ];
    cmd().args(base.iter().copied()).assert().success();

    let err = stderr(&cmd().args(base.iter().copied().chain(["--strict"])).assert().failure());
    assert!(err.contains("failed"), "dns --strict should report failures: {err}");
}

#[test]
fn diagnose_strict_exits_nonzero_only_when_anomaly_diagnosed() {
    let closed = closed_loopback_port();
    cmd()
        .args(["diagnose", &closed.to_string(), "--timeout", "400"])
        .assert()
        .success();

    let err = stderr(
        &cmd()
            .args(["diagnose", &closed.to_string(), "--timeout", "400", "--strict"])
            .assert()
            .failure(),
    );
    assert!(err.contains("anomaly diagnosis"), "diagnose --strict: {err}");
}
