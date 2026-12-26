use crate::common::*;

#[test]
fn tcp_cli_reports_pass_and_json() {
    let addr = local_tcp_listener();
    let out = stdout(&cmd().args(["tcp", &addr.to_string()]).assert().success());
    assert!(out.contains("PASS"), "tcp CLI should report PASS: {out}");

    let out = stdout(&cmd().args(["tcp", &addr.to_string(), "--json"]).assert().success());
    assert!(
        out.contains("\"success\": true"),
        "json output must carry success payload: {out}"
    );
}

#[test]
fn tcp_cli_csv_export_renders_rows() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args(["tcp", &addr.to_string(), "--csv", "--timeout", "800"])
            .assert()
            .success(),
    );
    let mut lines = out.lines();
    assert_eq!(
        lines.next(),
        Some("host,destination,success,latency_ms,failure_kind,failure_message,error")
    );
    assert!(
        lines.any(|l| l.starts_with(&format!("{addr},{addr},1,"))),
        "expected a reachable row with the non-default target port for {addr}: {out}"
    );
}

#[test]
fn probe_flow_family_scope_empty_pool_fails_cleanly() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let assert = cmd()
        .args([
            "tcp",
            "host.example",
            "--server",
            &server.to_string(),
            "--ipv6",
            "--timeout",
            "1200",
        ])
        .assert()
        .failure();
    let err = stderr(&assert);
    assert!(
        err.contains("scope leaves no IPv6 addresses"),
        "--ipv6 must name the family-scoped empty pool: {err}"
    );
    let out = stdout(
        &cmd()
            .args([
                "tcp",
                "host.example",
                "--server",
                &server.to_string(),
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("192.0.2.77"),
        "unscoped run must still show the resolved address: {out}"
    );
}

#[test]
fn probe_ipv4_scope_suppresses_out_of_scope_aaaa_resolver_failures() {
    let listener = local_tcp_listener();
    let dns_server = servfail_aaaa_dns_server(&["127.0.0.1"]);
    let target = format!("host.example:{}", listener.port());

    let scoped = cmd()
        .args([
            "tcp",
            &target,
            "--server",
            &dns_server.to_string(),
            "--ipv4",
            "--strict",
            "--timeout",
            "800",
        ])
        .assert()
        .success();
    let err = stderr(&scoped);
    assert!(
        !err.contains("AAAA"),
        "--ipv4 must not surface out-of-scope AAAA resolver failures: {err}"
    );

    let unscoped = cmd()
        .args([
            "tcp",
            &target,
            "--server",
            &dns_server.to_string(),
            "--strict",
            "--timeout",
            "800",
        ])
        .assert()
        .failure();
    let err = stderr(&unscoped);
    assert!(
        err.contains("Warning: resolver") && err.contains("AAAA"),
        "without a family scope the AAAA failure must remain visible: {err}"
    );
}

#[test]
fn probe_flow_keeps_non_default_target_ports_in_json_and_csv() {
    let dns_server = local_dns_server(&["127.0.0.1"], &[]);
    let listener = local_tcp_listener();
    let target = format!("host.example:{}", listener.port());
    let json = stdout(
        &cmd()
            .args([
                "tcp",
                &target,
                "--server",
                &dns_server.to_string(),
                "--json",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("tcp JSON");
    assert_eq!(
        parsed["targets"][0]["target"], target,
        "JSON target must keep the port: {parsed}"
    );

    let csv = stdout(
        &cmd()
            .args([
                "tcp",
                &target,
                "--server",
                &dns_server.to_string(),
                "--csv",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    let row = csv.lines().nth(1).expect("tcp CSV row");
    assert!(
        row.starts_with(&format!("{target},")),
        "CSV host column must keep the non-default port: {row}"
    );
}

#[test]
fn probe_flow_csv_rows_keep_input_order_across_resolved_and_unresolved_targets() {
    let dns_server = nxdomain_prefix_dns_server(&["127.0.0.1"], "missing.");
    let listener = local_tcp_listener();
    let resolved = format!("host.example:{}", listener.port());
    let assert = cmd()
        .args([
            "tcp",
            "missing.invalid",
            &resolved,
            "--server",
            &dns_server.to_string(),
            "--csv",
            "--timeout",
            "1200",
        ])
        .assert()
        .failure();
    let out = stdout(&assert);
    let rows: Vec<&str> = out.lines().skip(1).collect();
    assert_eq!(rows.len(), 2, "expected one row per target: {out}");
    assert!(
        rows[0].starts_with("missing.invalid,"),
        "the first input target must be the first CSV row: {rows:?}"
    );
    assert!(
        rows[1].starts_with(&format!("{resolved},")),
        "the resolved target must keep its position and port: {rows:?}"
    );
}

#[test]
fn probe_flow_unresolved_csv_emits_an_error_row() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let assert = cmd()
        .args([
            "tcp",
            "host.example",
            "--server",
            &server.to_string(),
            "--ipv6",
            "--csv",
            "--timeout",
            "1200",
        ])
        .assert()
        .failure();
    let out = stdout(&assert);
    let mut lines = out.lines();
    assert_eq!(
        lines.next(),
        Some("host,destination,success,latency_ms,failure_kind,failure_message,error")
    );
    let row = lines.next().expect("unresolved CSV row");
    assert!(
        row.starts_with("host.example,,,,,,"),
        "unresolved row must keep host first and observation columns empty: {row}"
    );
    assert!(
        row.contains("scope leaves no IPv6"),
        "the error column must carry the resolution/scope failure: {row}"
    );
    assert!(lines.next().is_none(), "only one unresolved row expected: {out}");
}

#[test]
fn tls_cli_reports_failure_against_plain_listener() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args(["tls", &addr.to_string(), "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("TLS handshake"), "tls CLI header missing: {out}");
}

#[test]
fn http_cli_probes_fail_against_plain_listener() {
    let addr = local_tcp_listener();
    let expected = [("http", "HTTP/1.1"), ("http2", "HTTP/2"), ("http3", "HTTP/3")];
    for (sub, protocol) in expected {
        let out = stdout(
            &cmd()
                .args([sub, &addr.to_string(), "--timeout", "800"])
                .assert()
                .success(),
        );
        assert!(
            out.contains("HTTPS") || out.contains("failed") || out.contains("timed out"),
            "{sub} CLI should render a probe report: {out}"
        );
        assert!(
            out.contains(protocol),
            "{sub} failure must keep its protocol label ({protocol}): {out}"
        );
    }
}

#[test]
fn stdin_conflict_fails_fast_without_consuming_stdin() {
    cmd()
        .args(["http", "-", "--header", "-"])
        .write_stdin("1.1.1.1\n")
        .assert()
        .failure()
        .stderr(contains("only one input may come from stdin"));
    cmd()
        .args(["probe", "-", "--body", "-"])
        .write_stdin("x\n")
        .assert()
        .failure()
        .stderr(contains("only one input may come from stdin"));
    cmd()
        .args(["http", "-", "-"])
        .write_stdin("1.1.1.1\n")
        .assert()
        .failure()
        .stderr(contains("only one input may come from stdin"));
    let addr = local_tcp_listener();
    cmd()
        .args(["http", "-"])
        .write_stdin(format!("{addr}\n"))
        .assert()
        .success();
    for sub in ["tcp", "tls", "dns"] {
        cmd()
            .args([sub, "-", "-"])
            .write_stdin("127.0.0.1\n")
            .assert()
            .code(2)
            .stderr(contains("only one input may come from stdin"));
    }
}

#[test]
fn probe_cli_repeats_and_aggregates() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args(["probe", &addr.to_string(), "--count", "3", "--timeout", "800"])
            .assert()
            .success(),
    );
    assert!(out.contains("Repeated probes"), "probe heading missing: {out}");
    assert!(out.contains("success:  3"), "expected 3 successes: {out}");
}

#[test]
fn probe_cli_protocol_tls_accepts_and_reports_failures_on_plain_listener() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--protocol",
                "tls",
                "--count",
                "2",
                "--timeout",
                "800",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("Repeated probes"), "probe heading missing: {out}");
    assert!(out.contains("attempts: 2"), "expected 2 attempts: {out}");
    assert!(out.contains("failure:  2"), "expected 2 failures: {out}");
}

#[test]
fn probe_cli_rejects_http_request_flags_for_non_http_protocols() {
    let addr = local_tcp_listener();
    let cases: &[(&str, &str, &str)] = &[
        ("tls", "--path", "/x"),
        ("tcp", "--method", "HEAD"),
        ("tls", "--header", "x-test: 1"),
        ("tcp", "--body", "x"),
        ("tcp", "--tls-version", "1.2"),
        ("tcp", "--method", "GET"),
        ("tls", "--path", "/"),
        ("tcp", "--tls-version", "auto"),
    ];
    for (protocol, flag, value) in cases {
        let assert = cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--protocol",
                protocol,
                "--count",
                "2",
                "--timeout",
                "800",
                flag,
                value,
            ])
            .assert()
            .failure();
        let err = stderr(&assert);
        assert!(
            err.contains("only apply to --protocol http|http2|http3")
                || err.contains("only applies to --protocol tls|http|http2|http3"),
            "{flag} with --protocol {protocol} must fail with a protocol-scope error: {err}"
        );
    }
    cmd()
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "http",
            "--count",
            "2",
            "--timeout",
            "800",
            "--path",
            "/",
            "--method",
            "GET",
        ])
        .assert()
        .success();
}

#[test]
fn probe_cli_rejects_tls_version_for_http3() {
    let addr = local_tcp_listener();
    for value in ["1.2", "1.3", "auto"] {
        let assert = cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--protocol",
                "http3",
                "--count",
                "2",
                "--timeout",
                "800",
                "--tls-version",
                value,
            ])
            .assert()
            .failure();
        let err = stderr(&assert);
        assert!(
            err.contains("--tls-version does not apply to --protocol http3"),
            "--tls-version {value} with --protocol http3 must be rejected: {err}"
        );
    }
}

#[test]
fn probe_cli_rejects_sni_for_a_tcp_repeat() {
    let addr = local_tcp_listener();
    cmd()
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "tcp",
            "--sni",
            "vhost.example",
            "--count",
            "2",
            "--timeout",
            "800",
        ])
        .assert()
        .failure()
        .stderr(contains("--sni does not apply to --protocol tcp"));
}

#[test]
fn probe_cli_rejects_insecure_for_a_tcp_repeat() {
    let addr = local_tcp_listener();
    cmd()
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "tcp",
            "--insecure",
            "--count",
            "2",
            "--timeout",
            "800",
        ])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--insecure does not apply to --protocol tcp"));
    cmd()
        .args(["tcp", &addr.to_string(), "--insecure"])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--insecure does not apply to tcp"));
}

#[test]
fn http_cli_rejects_an_invalid_path_at_parse() {
    let addr = local_tcp_listener();
    for (path, needle) in [
        ("", "non-empty request path"),
        ("/a b", "whitespace or control characters"),
        ("/healthz", ""),
    ] {
        let assert = cmd().args(["http", &addr.to_string(), "--path", path]).assert();
        if path == "/healthz" {
            assert.success().stderr(contains("request path").not());
        } else {
            assert.failure().stderr(contains(needle));
        }
    }
}

#[test]
fn http_cli_rejects_an_invalid_method_at_parse() {
    let addr = local_tcp_listener();
    cmd()
        .args(["http", &addr.to_string(), "--method", "FOO BAR"])
        .assert()
        .failure()
        .stderr(contains("'FOO BAR' is not a valid HTTP method"));
    cmd()
        .args(["http", &addr.to_string(), "--method", "PATCH"])
        .assert()
        .success()
        .stderr(contains("not a valid HTTP method").not());
}

#[test]
fn probe_cli_rejects_zero_count() {
    let addr = local_tcp_listener();
    cmd()
        .args(["probe", &addr.to_string(), "--count", "0", "--timeout", "800"])
        .assert()
        .failure()
        .stderr(contains("--count"));
}

#[test]
fn probe_cli_rejects_zero_timeout() {
    let addr = local_tcp_listener();
    cmd()
        .args(["probe", &addr.to_string(), "--count", "2", "--timeout", "0"])
        .assert()
        .failure()
        .stderr(contains("--timeout"));
    cmd()
        .args(["tcp", &addr.to_string(), "--timeout", "0"])
        .assert()
        .failure()
        .stderr(contains("--timeout"));
}

#[test]
fn http_cli_output_body_does_not_truncate_an_artifact_on_a_doomed_run() {
    let tmp = temp_path("ip-x-doomed-output", ".html");
    std::fs::write(&tmp, "PREVIOUS CAPTURE").expect("write prior artifact");
    cmd()
        .args([
            "http",
            "127.0.0.1",
            "--ipv6",
            "--output-body",
            tmp.to_str().unwrap(),
            "--timeout",
            "800",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(contains("scope leaves no IPv6 addresses"));
    assert_eq!(
        std::fs::read_to_string(&tmp).expect("artifact still readable"),
        "PREVIOUS CAPTURE",
        "a doomed run must leave the prior artifact untouched"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn http_cli_output_body_preserves_existing_capture_when_probe_fails() {
    let tmp = temp_path("ip-x-failed-output", ".html");
    std::fs::write(&tmp, "PREVIOUS CAPTURE").expect("write prior artifact");
    cmd()
        .args([
            "http",
            "127.0.0.1:1",
            "--insecure",
            "--output-body",
            tmp.to_str().unwrap(),
            "--timeout",
            "300",
        ])
        .assert()
        .success();
    assert_eq!(
        std::fs::read_to_string(&tmp).expect("artifact still readable"),
        "PREVIOUS CAPTURE",
        "a failed probe must leave the prior artifact untouched"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn http_cli_output_body_creates_no_empty_artifact_when_probe_fails() {
    let tmp = temp_path("ip-x-new-failed-output", ".html");
    let _ = std::fs::remove_file(&tmp);
    cmd()
        .args([
            "http",
            "127.0.0.1:1",
            "--insecure",
            "--output-body",
            tmp.to_str().unwrap(),
            "--timeout",
            "300",
        ])
        .assert()
        .success();
    assert!(
        !tmp.exists(),
        "a failed probe must not leave an empty pre-flight artifact behind"
    );
}

#[test]
fn probe_cli_surfaces_a_failed_configured_resolver_when_another_answers() {
    let listener = local_tcp_listener();
    let good = local_dns_server(&["127.0.0.1"], &[]);
    let silent = UdpSocket::bind("127.0.0.1:0").expect("bind silent dns");
    let bad = silent.local_addr().expect("silent dns address");
    let target = format!("resolver-warning.example:{}", listener.port());

    let success = cmd()
        .args([
            "tcp",
            &target,
            "--server",
            &good.to_string(),
            "--server",
            &bad.to_string(),
            "--timeout",
            "300",
        ])
        .assert()
        .success();
    let err = stderr(&success);
    assert!(
        err.contains("Warning: resolver") && err.contains(&bad.to_string()),
        "failed configured resolver must be surfaced: {err}"
    );

    let strict = cmd()
        .args([
            "tcp",
            &target,
            "--server",
            &good.to_string(),
            "--server",
            &bad.to_string(),
            "--timeout",
            "300",
            "--strict",
        ])
        .assert()
        .failure();
    let err = stderr(&strict);
    assert!(
        err.contains("configured resolver lookup(s) failed"),
        "strict mode must fail on a configured resolver failure: {err}"
    );
}

#[test]
fn http_cli_rejects_output_body_across_a_multi_target_sweep() {
    let tmp = temp_path("ip-x-multi-output", ".html");
    let _ = std::fs::remove_file(&tmp);
    cmd()
        .args([
            "http",
            "127.0.0.1",
            "127.0.0.2",
            "--output-body",
            tmp.to_str().unwrap(),
            "--timeout",
            "800",
        ])
        .assert()
        .failure()
        .stderr(contains("--output-body").and(contains("single target")));
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn http_cli_rejects_output_body_for_a_single_dual_address_target() {
    let dns = local_dns_server(&["127.0.0.1"], &["::1"]);
    let tmp = temp_path("ip-x-race", ".bin");
    let _ = std::fs::remove_file(&tmp);
    cmd()
        .args([
            "http",
            "dual.example",
            "--server",
            &dns.to_string(),
            "--output-body",
            tmp.to_str().unwrap(),
            "--timeout",
            "300",
        ])
        .assert()
        .failure()
        .stderr(contains("would race all bodies into one file"));
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn http_cli_rejects_unwritable_output_body_before_probing() {
    let addr = local_tcp_listener();
    let bad = temp_path("ip-x-nowhere", ".bin").join("body.bin");
    cmd()
        .args([
            "http",
            &addr.to_string(),
            "--output-body",
            bad.to_str().unwrap(),
            "--timeout",
            "800",
        ])
        .assert()
        .failure()
        .stderr(contains("--output-body cannot write"));
}

#[test]
fn probe_cli_expect_rate_passes_at_or_above_threshold() {
    let addr = local_tcp_listener();
    for rate in ["1", "0.97", "50%", "100%"] {
        cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--count",
                "3",
                "--timeout",
                "800",
                "--expect-rate",
                rate,
            ])
            .assert()
            .success();
    }
}

#[test]
fn probe_cli_expect_rate_fails_below_threshold() {
    cmd()
        .args([
            "probe",
            "127.0.0.1:1",
            "--count",
            "4",
            "--timeout",
            "800",
            "--expect-rate",
            "1",
        ])
        .assert()
        .failure()
        .stderr(contains("expectation violated:").and(contains("success rate")));
}

#[test]
fn probe_cli_rejects_invalid_expect_rate() {
    let addr = local_tcp_listener();
    for bad in ["0", "2", "abc", "0%"] {
        cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--count",
                "2",
                "--timeout",
                "800",
                "--expect-rate",
                bad,
            ])
            .assert()
            .failure()
            .stderr(contains("invalid --expect-rate"));
    }
}

#[test]
fn probe_cli_expect_status_requires_an_http_protocol() {
    let addr = local_tcp_listener();
    cmd()
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "tcp",
            "--count",
            "2",
            "--timeout",
            "800",
            "--expect-status",
            "200",
        ])
        .assert()
        .failure()
        .stderr(contains("--expect-status").and(contains("http")));
}

#[test]
fn expectation_validation_precedes_header_and_body_reads() {
    for sub in ["http", "http2", "http3"] {
        cmd()
            .args([
                sub,
                "127.0.0.1",
                "--expect-contains",
                "",
                "--header",
                "@/definitely/missing/headers",
            ])
            .assert()
            .code(2)
            .stderr(contains("--expect-contains cannot be an empty string"));
    }
    cmd()
        .args([
            "http",
            "127.0.0.1",
            "--expect-contains",
            "",
            "--body",
            "@/definitely/missing/body",
        ])
        .assert()
        .code(2)
        .stderr(contains("--expect-contains cannot be an empty string"));
}

#[test]
fn probe_cli_notes_ignored_resolvers_for_ip_literal_targets() {
    let out = cmd()
        .args([
            "tcp",
            "127.0.0.1:1",
            "--doh",
            "https://127.0.0.1/dns-query",
            "--timeout",
            "300",
        ])
        .output()
        .expect("probe an IP literal with --doh");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "a refused literal is an observation, exit 0: {stderr}"
    );
    assert!(
        stderr.contains("--server/--doh/--dot are ignored for an IP-literal target"),
        "the ignored-resolver note must appear: {stderr}"
    );
    let out = cmd()
        .args(["tcp", "127.0.0.1:1", "--timeout", "300"])
        .output()
        .expect("bare literal");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("ignored for an IP-literal target"),
        "no resolver configured -> no note: {stderr}"
    );
}

#[test]
fn diagnose_notes_ignored_resolver_once_for_a_literal_sweep() {
    let out = cmd()
        .args([
            "diagnose",
            "127.0.0.1:1",
            "127.0.0.1:2",
            "--server",
            "127.0.0.1:53",
            "--plain",
            "--timeout",
            "100",
            "--count",
            "1",
        ])
        .output()
        .expect("run literal diagnose sweep");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "diagnose without --strict exits 0: {stderr}");
    assert_eq!(
        stderr.matches("ignored for an IP-literal forward diagnosis").count(),
        1,
        "the sweep-level note must appear once, not per literal host: {stderr}"
    );
}
