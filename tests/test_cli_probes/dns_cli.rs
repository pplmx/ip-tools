use crate::common::*;

#[test]
fn dns_cli_rejects_unusable_record_types_for_ip_literals() {
    for rt in ["MX", "CNAME", "TXT", "SOA", "HTTPS", "SVCB"] {
        cmd()
            .args(["dns", "127.0.0.1", "--record-type", rt])
            .assert()
            .failure()
            .code(2)
            .stderr(contains("cannot be used with IP-literal"));
    }
    let out = stdout(
        &cmd()
            .args(["dns", "127.0.0.1", "--record-type", "A"])
            .assert()
            .success(),
    );
    assert!(
        out.contains("127.0.0.1"),
        "literal A record must remain available: {out}"
    );
}

#[test]
fn dns_cli_queries_https_and_svcb_service_binding_records() {
    let server = service_binding_dns_server();
    for record_type in ["HTTPS", "SVCB"] {
        let out = stdout(
            &cmd()
                .args([
                    "dns",
                    "host.example",
                    "--server",
                    &server.to_string(),
                    "--record-type",
                    record_type,
                    "--timeout",
                    "1200",
                ])
                .assert()
                .success(),
        );
        assert!(out.contains(record_type), "{record_type} label missing: {out}");
        assert!(
            out.contains("1 alt.example alpn=h3,h2 port=8443"),
            "{record_type} record missing: {out}"
        );
    }
}

#[test]
fn dns_cli_runs_a_and_aaaa_lookups_concurrently() {
    let server = barrier_dns_server(&["192.0.2.53"], &["2001:db8::53"]);
    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--timeout",
                "1000",
                "--json",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("192.0.2.53") && out.contains("2001:db8::53"),
        "A and AAAA lookups must reach the resolver concurrently: {out}"
    );
}

#[test]
fn dns_cli_resolves_via_custom_local_server() {
    let server = local_dns_server(&["192.0.2.77"], &["2001:db8::77"]);
    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("192.0.2.77"), "A record missing: {out}");
    assert!(out.contains("2001:db8::77"), "AAAA record missing: {out}");

    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--ipv6",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("2001:db8::77"), "AAAA with --ipv6 missing: {out}");
    assert!(!out.contains("192.0.2.77"), "--ipv6 must not include A: {out}");
}

#[test]
fn dns_cli_multi_server_rows_are_deterministically_ordered() {
    let server_a = local_dns_server(&["192.0.2.71"], &[]);
    let server_b = local_dns_server(&["192.0.2.72"], &[]);
    let run = || -> Vec<String> {
        let out = stdout(
            &cmd()
                .args([
                    "dns",
                    "host.example",
                    "--server",
                    &server_a.to_string(),
                    "--server",
                    &server_b.to_string(),
                    "--record-type",
                    "A",
                    "--json",
                    "--timeout",
                    "1200",
                ])
                .assert()
                .success(),
        );
        let value: serde_json::Value = serde_json::from_str(&out).expect("dns --json must parse");
        assert_eq!(value["schema_version"], 1);
        let rows = value["targets"][0]["observations"]
            .as_array()
            .expect("single DNS target observations");
        rows.iter().map(|r| r["resolver"].to_string()).collect()
    };
    assert_eq!(run(), run(), "multi-resolver rows must not flip between runs");
    let r = run();
    assert!(r.len() >= 2, "at least the two custom resolvers: {r:?}");
    for s in [&server_a.to_string(), &server_b.to_string()] {
        assert!(
            r.iter().any(|row| row.contains(s.as_str())),
            "missing resolver {s}: {r:?}"
        );
    }
}

#[test]
fn dns_cli_escapes_control_bytes_in_wire_decoded_names() {
    let server = cname_escape_server();
    let human = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--record-type",
                "CNAME",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        !human.contains('\u{1b}'),
        "human report must not carry a raw ESC: {human:?}"
    );
    assert!(
        human.contains("\\033\\[31mEVIL"),
        "ESC must render as hickory's octal escape: {human}"
    );

    let csv = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--record-type",
                "CNAME",
                "--csv",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(!csv.contains('\u{1b}'), "CSV must not carry a raw ESC: {csv:?}");
    assert!(csv.contains("\\033\\[31mEVIL"), "CSV records cell must escape: {csv}");
}

#[test]
fn dns_cli_nodata_is_a_successful_empty_answer() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let server_label = server.to_string();
    let base = [
        "dns",
        "host.example",
        "--server",
        server_label.as_str(),
        "--ipv6",
        "--timeout",
        "1200",
    ];
    let out = stdout(&cmd().args(base).assert().success());
    assert!(
        out.contains("no AAAA records found"),
        "the no-records answer should read as plain text: {out}"
    );
    assert!(
        !out.contains("Query {") && !out.contains("Name("),
        "hickory's internal Query/Name Debug must not leak into the report: {out}"
    );

    let json = stdout(&cmd().args(base).arg("--json").assert().success());
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("dns JSON output");
    let rows = parsed["targets"][0]["observations"]
        .as_array()
        .expect("DNS observations array");
    let custom = rows
        .iter()
        .find(|row| row["resolver"].as_str() == Some(server_label.as_str()) && row["record_type"] == "AAAA")
        .expect("custom resolver AAAA row");
    assert!(custom["error"].is_null(), "NODATA must not be an error: {custom}");
    assert!(
        custom["latency_ms"].is_number(),
        "NODATA still carries a latency: {custom}"
    );
    assert_eq!(custom["records"].as_array().map(Vec::len), Some(0));
}

#[test]
fn dns_cli_custom_resolver_nxdomain_is_a_failure_observation() {
    let server = nxdomain_dns_server();
    let server_label = server.to_string();
    let base = [
        "dns",
        "missing.example",
        "--server",
        server_label.as_str(),
        "--record-type",
        "A",
        "--timeout",
        "1200",
    ];
    let out = stdout(&cmd().args(base).assert().success());
    assert!(
        out.contains("does not exist (NXDOMAIN)"),
        "NXDOMAIN must render as a failure: {out}"
    );
    assert!(
        !out.contains("no A records found"),
        "NXDOMAIN must not be reported as NODATA: {out}"
    );

    let json = stdout(&cmd().args(base).arg("--json").assert().success());
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("dns JSON output");
    let rows = parsed["targets"][0]["observations"]
        .as_array()
        .expect("DNS observations array");
    let custom = rows
        .iter()
        .find(|row| row["resolver"].as_str() == Some(server_label.as_str()) && row["record_type"] == "A")
        .expect("custom resolver A row");
    assert!(
        custom["error"]["message"]
            .as_str()
            .is_some_and(|e| e.contains("NXDOMAIN")),
        "NXDOMAIN must remain a failure observation: {custom}"
    );
    assert_eq!(custom["records"].as_array().map(Vec::len), Some(0));

    cmd().args(base).arg("--strict").assert().code(1);
}

#[test]
fn dns_cli_notes_an_ignored_target_port_on_stderr() {
    let server = local_dns_server(&["192.0.2.77"], &["2001:db8::77"]);
    let err = stderr(
        &cmd()
            .args([
                "dns",
                "host.example:5353",
                "--server",
                &server.to_string(),
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        err.contains("ignoring the :5353 port of host.example"),
        "a non-default target port must be noted on stderr: {err}"
    );
    let err = stderr(
        &cmd()
            .args([
                "dns",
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
        !err.contains("ignoring the :"),
        "a bare hostname must not trigger the port note: {err}"
    );
    let err = stderr(
        &cmd()
            .args([
                "dns",
                "host.example:443",
                "--server",
                &server.to_string(),
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        err.contains("ignoring the :443 port of host.example"),
        "an explicit :443 target port is still ignored by DNS and must be noted: {err}"
    );
}

#[test]
fn dns_cli_record_type_selects_a_single_record_type() {
    let server = local_dns_server(&["192.0.2.77"], &["2001:db8::77"]);

    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--record-type",
                "A",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("192.0.2.77"), "A (via --record-type) missing: {out}");
    assert!(
        !out.contains("2001:db8::77"),
        "--record-type A must exclude AAAA: {out}"
    );

    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--record-type",
                "CNAME",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        !out.contains("192.0.2.77"),
        "--record-type CNAME must not show A: {out}"
    );

    for rt in ["CAA", "SRV"] {
        let out = stdout(
            &cmd()
                .args([
                    "dns",
                    "host.example",
                    "--server",
                    &server.to_string(),
                    "--record-type",
                    rt,
                    "--timeout",
                    "1200",
                ])
                .assert()
                .success(),
        );
        assert!(!out.contains("192.0.2.77"), "--record-type {rt} must not show A: {out}");
    }

    cmd()
        .args([
            "dns",
            "host.example",
            "--server",
            &server.to_string(),
            "--record-type",
            "BOGUS",
        ])
        .assert()
        .failure();
    cmd()
        .args([
            "dns",
            "host.example",
            "--server",
            &server.to_string(),
            "--record-type",
            "A",
            "--ipv6",
        ])
        .assert()
        .failure();
}

#[test]
fn dns_cli_ipv4_is_the_a_only_shorthand() {
    let server = local_dns_server(&["192.0.2.77"], &["2001:db8::77"]);

    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--ipv4",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("192.0.2.77"), "A (via --ipv4) missing: {out}");
    assert!(!out.contains("2001:db8::77"), "--ipv4 must exclude AAAA: {out}");

    cmd()
        .args(["dns", "host.example", "--ipv4", "--ipv6"])
        .assert()
        .failure();
    cmd()
        .args(["dns", "host.example", "--ipv4", "--record-type", "A"])
        .assert()
        .failure();
}

#[test]
fn dns_cli_count_repeats_and_aggregates_latency_stats() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--count",
                "5",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("Repeated DNS"), "repeat heading missing: {out}");
    assert!(out.contains("host.example"), "host label missing: {out}");
    assert!(
        out.contains("success:  5 (100.0%)"),
        "all five resolutions should aggregate as success: {out}"
    );
    assert!(out.contains("attempts: 5"), "attempt count wrong: {out}");
    assert!(out.contains("p50:"), "latency stats missing: {out}");
}

#[test]
fn dns_cli_repeat_json_serializes_success_rate() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--count",
                "3",
                "--record-type",
                "A",
                "--json",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("\"success_rate\": 1.0"),
        "the repeat JSON must serialize the success rate: {out}"
    );
    assert!(
        out.contains("\"attempts\": 3"),
        "the repeat JSON must still carry attempts: {out}"
    );
}

#[test]
fn dns_cli_rejects_count_zero() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let assert = cmd()
        .args(["dns", "host.example", "--server", &server.to_string(), "--count", "0"])
        .assert()
        .failure()
        .code(2);
    let err = stderr(&assert);
    assert!(
        err.contains("must be at least 1"),
        "dns --count 0 must fail with the shared parse message: {err}"
    );
}

#[test]
fn dns_cli_count_of_one_keeps_single_shot_output() {
    let server = local_dns_server(&["192.0.2.77"], &[]);
    let out = stdout(
        &cmd()
            .args([
                "dns",
                "host.example",
                "--server",
                &server.to_string(),
                "--count",
                "1",
                "--timeout",
                "1200",
            ])
            .assert()
            .success(),
    );
    assert!(out.contains("DNS host.example"), "single-shot header missing: {out}");
    assert!(out.contains("192.0.2.77"), "A record missing: {out}");
    assert!(!out.contains("Repeated DNS"), "--count 1 must stay single-shot: {out}");
}

#[test]
fn dns_cli_rejects_invalid_server() {
    let err = stderr(
        &cmd()
            .args(["dns", "example.com", "--server", "not-an-ip"])
            .assert()
            .failure(),
    );
    assert!(err.contains("invalid DNS server"), "invalid server must error: {err}");
}

#[test]
fn http2_and_http3_cli_reject_connection_specific_headers() {
    for sub in ["http2", "http3"] {
        let err = stderr(
            &cmd()
                .args([sub, "127.0.0.1:1", "--header", "connection: close", "--timeout", "100"])
                .assert()
                .failure()
                .code(2),
        );
        assert!(
            err.contains("connection-specific request header"),
            "{sub} must reject the header before probing: {err}"
        );
    }
}

#[test]
fn cli_rejects_malformed_encrypted_resolver_endpoints() {
    for (flag, value) in [
        ("--doh", "not-a-url"),
        ("--doh", "http://doh.example/dns-query"),
        ("--doh", "https://user@doh.example/dns-query"),
        ("--dot", "dns.example:notaport"),
        ("--dot", "dns.example/path:853"),
        ("--dot", "user@dns.example"),
    ] {
        let err = stderr(
            &cmd()
                .args(["tcp", "127.0.0.1:1", flag, value, "--timeout", "100"])
                .assert()
                .failure()
                .code(2),
        );
        assert!(!err.is_empty(), "{flag} {value} must fail at parse: {err}");
    }
}

#[test]
fn http_plain_with_insecure_requires_an_encrypted_resolver() {
    let addr = closed_loopback_port();
    let err = stderr(
        &cmd()
            .args(["http", &addr.to_string(), "--plain", "--insecure", "--timeout", "100"])
            .assert()
            .failure()
            .code(2),
    );
    assert!(err.contains("--plain cannot be combined with --insecure"), "{err}");
    let out = cmd()
        .args([
            "http",
            &addr.to_string(),
            "--plain",
            "--insecure",
            "--doh",
            "https://127.0.0.1/dns-query",
            "--timeout",
            "100",
        ])
        .output()
        .expect("run http --plain --insecure --doh");
    assert!(
        out.status.success(),
        "plain+insecure+doh must be accepted: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dns_cli_rejects_insecure_without_encrypted_resolvers() {
    let err = stderr(
        &cmd()
            .args(["dns", "127.0.0.1", "--insecure"])
            .assert()
            .failure()
            .code(2),
    );
    assert!(err.contains("--insecure has no effect without --doh or --dot"), "{err}");
}
