use crate::common::*;

#[test]
fn dns_cli_queries_doh_fixture_endpoint() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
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
        .expect("run dns --doh");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("192.0.2.77"), "DoH A record missing: {stdout}");
    assert!(stdout.contains("2001:db8::77"), "DoH AAAA record missing: {stdout}");
    assert!(
        stdout.contains(&endpoint),
        "DoH endpoint should be labeled in output: {stdout}"
    );
    assert!(
        stdout.contains("ttl 60s"),
        "the canned DoH answer's TTL (60s) should be surfaced: {stdout}"
    );
}

#[test]
fn dns_cli_doh_accepts_non_200_2xx_and_rejects_mismatched_id() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());

    let created = format!("https://{}/dns-created", fixture.tcp_addr());
    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "dns",
            "host.example",
            "--record-type",
            "A",
            "--doh",
            &created,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh 203");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "DoH 203 must be accepted: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("192.0.2.77"), "DoH 203 record missing: {stdout}");

    let wrong_id = format!("https://{}/dns-wrong-id", fixture.tcp_addr());
    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "dns",
            "host.example",
            "--record-type",
            "A",
            "--doh",
            &wrong_id,
            "--insecure",
            "--strict",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --doh mismatched id");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "mismatched DNS id must fail --strict");
    assert!(
        stdout.contains("invalid response") && stdout.contains("transaction id"),
        "mismatched DNS id must surface as an invalid response: {stdout}"
    );
}

#[test]
fn dns_cli_csv_carries_record_ttl() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "dns",
            "host.example",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "2000",
            "--csv",
        ])
        .output()
        .expect("run dns --doh --csv");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --doh --csv should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.lines().next()
            == Some(
                "host,resolver,record_type,attempts,success_rate,latency_mean_ms,latency_min_ms,latency_p50_ms,latency_p90_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,latency_jitter_ms,failures,failure_counts,ttl,records,failure_kind,failure_message"
            ),
        "CSV header should include ttl and records: {stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("host.example,") && l.contains(",60,")),
        "the single-shot DoH row should carry the 60s TTL field: {stdout}"
    );
    assert!(
        stdout.contains("192.0.2.77") && stdout.contains("2001:db8::77"),
        "the single-shot DoH rows should carry the resolved A and AAAA records: {stdout}"
    );
}

#[test]
fn dns_cli_ptr_reverse_lookup_uses_auto_built_reverse_zone() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-ptr-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "dns",
            "192.0.2.77",
            "--record-type",
            "PTR",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run dns --record-type PTR --doh");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --record-type PTR should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("host.example"),
        "the PTR record (host.example) should surface: {stdout}"
    );
    assert!(
        stdout.contains("192.0.2.77"),
        "the target IP should label the observation: {stdout}"
    );
    assert!(
        stdout.contains("PTR"),
        "the PTR record type should be labeled: {stdout}"
    );
}

#[test]
fn dns_cli_ptr_repeat_honors_count() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-ptr-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "dns",
            "192.0.2.77",
            "--record-type",
            "PTR",
            "--count",
            "3",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run dns --record-type PTR --count 3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "dns --record-type PTR --count 3 should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Repeated DNS 192.0.2.77"),
        "the repeat report must label the target IP: {stdout}"
    );
    assert!(
        stdout.contains(&endpoint) && stdout.contains("PTR"),
        "the DoH PTR repeat row must render: {stdout}"
    );
    assert!(
        stdout.contains("attempts: 3"),
        "--count 3 must be honored with 3 attempts: {stdout}"
    );
    assert!(
        stdout.contains("success:  3 (100.0%)"),
        "3 canned DoH PTR lookups should all succeed: {stdout}"
    );
}

#[test]
fn dns_cli_reads_targets_from_file_and_stdin() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("ip-tools-targets-{}.txt", std::process::id()));
    let mut f = std::fs::File::create(&path).expect("create target file");
    writeln!(f, "# fleet sweep\n1.1.1.1\n\n8.8.8.8\n").expect("write target file");

    let from_file = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["dns", &format!("@{}", path.display())])
        .output()
        .expect("run dns @file");
    let _ = std::fs::remove_file(&path);
    let file_out = String::from_utf8_lossy(&from_file.stdout);
    assert!(
        from_file.status.success(),
        "dns @file should exit 0: {file_out}\n{}",
        String::from_utf8_lossy(&from_file.stderr)
    );
    assert!(
        file_out.contains("1.1.1.1") && file_out.contains("8.8.8.8"),
        "both file targets must resolve (comments/blanks skipped): {file_out}"
    );

    let from_stdin = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["dns", "-"])
        .write_stdin("1.1.1.1\n8.8.8.8\n")
        .output()
        .expect("run dns - (stdin)");
    let stdin_out = String::from_utf8_lossy(&from_stdin.stdout);
    assert!(
        from_stdin.status.success(),
        "dns - (stdin) should exit 0: {stdin_out}\n{}",
        String::from_utf8_lossy(&from_stdin.stderr)
    );
    assert!(
        stdin_out.contains("1.1.1.1") && stdin_out.contains("8.8.8.8"),
        "both stdin targets must resolve: {stdin_out}"
    );
}

#[test]
fn diagnose_reverse_surfaces_ptr_evidence() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let endpoint = format!("https://{}/dns-ptr-query", fixture.tcp_addr());

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            "192.0.2.77",
            "--reverse",
            "--doh",
            &endpoint,
            "--insecure",
            "--timeout",
            "1500",
        ])
        .output()
        .expect("run diagnose --reverse");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose --reverse should exit 0 (absent PTR / probe failures are observations): {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("host.example"),
        "reverse PTR evidence (host.example) must surface: {stdout}"
    );
    assert!(
        stdout.contains("192.0.2.77") && stdout.contains("PTR"),
        "the PTR evidence should be labeled by the target IP and type: {stdout}"
    );
}

#[test]
fn diagnose_reverse_applies_to_hostname_targets() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr();
    let forward = format!("https://{addr}/dns-query");
    let rev = format!("https://{addr}/dns-ptr-query");

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "diagnose",
            "host.example",
            "--reverse",
            "--doh",
            &forward,
            "--doh",
            &rev,
            "--insecure",
            "--timeout",
            "2000",
        ])
        .output()
        .expect("run diagnose hostname --reverse");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose hostname --reverse should exit 0: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("PTR") && stdout.contains("host.example"),
        "hostname --reverse must surface the PTR evidence (not be silently ignored): {stdout}"
    );
    assert!(
        stdout.contains("192.0.2.77"),
        "the reversed address should be labeled: {stdout}"
    );
}

#[test]
fn output_body_respects_raised_max_body_bytes() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let dir = std::env::temp_dir();
    let p_default = dir.join(format!("ip-tools-max-default-{}.bin", std::process::id()));
    let p_raised = dir.join(format!("ip-tools-max-raised-{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&p_default);
    let _ = std::fs::remove_file(&p_raised);

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "http",
            &addr,
            "--insecure",
            "--sni",
            "big.invalid",
            "--output-body",
            p_default.to_str().unwrap(),
            "--timeout",
            "3000",
        ])
        .output()
        .expect("run http big.invalid default cap");
    assert!(
        out.status.success(),
        "http big.invalid default cap should exit 0: {}
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let def_len = std::fs::metadata(&p_default)
        .map(|m| m.len())
        .expect("default body file");
    assert!(
        ((1024 * 1024)..2 * 1024 * 1024).contains(&def_len),
        "default cap should write ~1 MiB (truncated), got {def_len}"
    );

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args([
            "http",
            &addr,
            "--insecure",
            "--sni",
            "big.invalid",
            "--output-body",
            p_raised.to_str().unwrap(),
            "--max-body-bytes",
            "3000000",
            "--timeout",
            "4000",
        ])
        .output()
        .expect("run http big.invalid raised cap");
    assert!(
        out.status.success(),
        "http big.invalid raised cap should exit 0: {}
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let raised_len = std::fs::metadata(&p_raised).map(|m| m.len()).expect("raised body file");
    assert_eq!(
        raised_len,
        2 * 1024 * 1024,
        "raised cap should write the full 2 MiB body"
    );

    let _ = std::fs::remove_file(&p_default);
    let _ = std::fs::remove_file(&p_raised);
}

#[test]
fn diagnose_max_body_bytes_bounds_http_phase() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let run = |max: Option<&str>| {
        let mut args = vec![
            "diagnose".to_string(),
            addr.clone(),
            "--insecure".to_string(),
            "--sni".to_string(),
            "big.invalid".to_string(),
            "--timeout".to_string(),
            "4000".to_string(),
            "--json".to_string(),
        ];
        if let Some(m) = max {
            args.push("--max-body-bytes".to_string());
            args.push(m.to_string());
        }
        Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run diagnose big.invalid: {e}"))
    };

    let out = run(None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose big.invalid default cap should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("body_bytes"),
        "default diagnose JSON must carry http body_bytes: {stdout}"
    );
    let default_bytes: Option<u64> = parse_body_bytes(&stdout);
    let default_bytes = default_bytes.expect("default body_bytes present");
    assert!(
        ((1024 * 1024)..2 * 1024 * 1024).contains(&default_bytes),
        "default cap should bound the body under 2 MiB, got {default_bytes}"
    );

    let out = run(Some("3000000"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "diagnose big.invalid raised cap should exit 0: {stdout}
{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raised_bytes = parse_body_bytes(&stdout).expect("raised body_bytes present");
    assert_eq!(
        raised_bytes,
        2 * 1024 * 1024,
        "raised cap should yield the full 2 MiB body_bytes: {stdout}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn doh_oversized_response_reports_a_body_cap_error() {
    let fixture = FixtureServer::start().await;
    let endpoint = format!("https://localhost:{}/dns-oversized", fixture.tcp_addr().port());
    let obs = ip_tools::dns::doh_query(&endpoint, "host.example", ip_tools::DnsRecordType::A, timeout(), true).await;
    let failure = obs.error.expect("oversized DoH body must fail");
    assert_eq!(failure.kind, ip_tools::FailureKind::Dns);
    assert!(
        failure.message.contains("wire-response cap"),
        "expected the explicit body-cap message, got: {}",
        failure.message
    );
}
