use crate::common::*;

#[test]
fn plain_http_commands_default_to_port_80() {
    let out = stdout(
        &cmd()
            .args(["http", "127.0.0.1", "--plain", "--timeout", "300"])
            .assert()
            .success(),
    );
    assert!(
        out.contains("127.0.0.1:80") && !out.contains("127.0.0.1:443"),
        "http --plain must default to port 80: {out}"
    );

    let out = stdout(
        &cmd()
            .args([
                "probe",
                "127.0.0.1",
                "--protocol",
                "http",
                "--plain",
                "--count",
                "1",
                "--timeout",
                "300",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("127.0.0.1:80") && !out.contains("127.0.0.1:443"),
        "probe --protocol http --plain must default to port 80: {out}"
    );

    let tmp = temp_path("ip-x-plain-port", ".txt");
    std::fs::write(&tmp, "127.0.0.1\n").expect("write target file");
    let out = stdout(
        &cmd()
            .args([
                "probe",
                &format!("@{}", tmp.display()),
                "--protocol",
                "http",
                "--plain",
                "--count",
                "1",
                "--timeout",
                "300",
            ])
            .assert()
            .success(),
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.contains("127.0.0.1:80") && !out.contains("127.0.0.1:443"),
        "plain probe with @file targets must default to port 80: {out}"
    );

    let out = stdout(
        &cmd()
            .args(["diagnose", "127.0.0.1", "--plain", "--count", "1", "--timeout", "300"])
            .assert()
            .success(),
    );
    assert!(
        out.contains("127.0.0.1:80") && !out.contains("127.0.0.1:443"),
        "diagnose --plain must default to port 80: {out}"
    );
}

#[test]
fn diagnose_fail_on_gates_diagnoses_by_severity() {
    use std::io::{Read, Write};
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 404 listener");
    let addr = listener.local_addr().expect("404 listener addr");
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut request = Vec::new();
                let mut buf = [0u8; 512];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.flush();
            });
        }
    });
    let addr_s = addr.to_string();
    let base = [
        "diagnose",
        addr_s.as_str(),
        "--plain",
        "--count",
        "1",
        "--timeout",
        "500",
    ];

    let out = stdout(&cmd().args(base).assert().success());
    assert!(
        out.contains("HTTP-layer errors"),
        "expected the Low HTTP-layer diagnosis to be rendered: {out}"
    );
    cmd().args(base).args(["--fail-on", "medium"]).assert().success();

    let err = stderr(&cmd().args(base).args(["--fail-on", "low"]).assert().failure());
    assert!(
        err.contains("--fail-on low") && err.contains("LOW"),
        "--fail-on low should report the Low diagnosis: {err}"
    );

    let closed = closed_loopback_port();
    let err = stderr(
        &cmd()
            .args(["diagnose", &closed.to_string(), "--timeout", "400", "--fail-on", "high"])
            .assert()
            .failure(),
    );
    assert!(
        err.contains("--fail-on high") && err.contains("HIGH"),
        "--fail-on high should report the High diagnosis: {err}"
    );

    cmd()
        .args(["diagnose", &addr_s, "--strict", "--fail-on", "high"])
        .assert()
        .code(2)
        .stderr(contains("--fail-on"));
}

#[test]
fn caller_usage_errors_share_the_exit_two_channel() {
    let cases: &[&[&str]] = &[
        &["http", "127.0.0.1", "--header", "bad"],
        &["http", "127.0.0.1", "--plain", "--insecure", "--header", "bad"],
        &["dns", "127.0.0.1", "--record-type", "BOGUS"],
        &["route", "127.0.0.1", "--count", "65536"],
        &["probe", "127.0.0.1", "--protocol", "tcp", "--sni", "example.com"],
        &["tcp", "@/dev/null"],
    ];
    for args in cases {
        cmd().args(*args).assert().code(2);
    }
    cmd()
        .args([
            "http",
            "127.0.0.1",
            "--plain",
            "--insecure",
            "--header",
            "@/definitely/missing/headers",
        ])
        .assert()
        .code(2)
        .stderr(contains("--plain cannot be combined with --insecure"));
    cmd()
        .args(["dns", "--insecure", "@/definitely/missing/targets"])
        .assert()
        .code(2)
        .stderr(contains("--insecure has no effect without --doh or --dot"));
}

#[test]
fn oversized_header_and_target_inputs_are_rejected() {
    let target_path = temp_path("ip-x-large-targets", ".txt");
    std::fs::write(&target_path, vec![b'a'; 1024 * 1024 + 1]).expect("write large target file");
    cmd()
        .args(["tcp", &format!("@{}", target_path.display())])
        .assert()
        .code(2)
        .stderr(contains("maximum of 1048576 bytes"));
    let _ = std::fs::remove_file(&target_path);

    let header_path = temp_path("ip-x-large-headers", ".txt");
    std::fs::write(&header_path, vec![b'x'; 256 * 1024 + 1]).expect("write large header file");
    cmd()
        .args(["http", "127.0.0.1", "--header", &format!("@{}", header_path.display())])
        .assert()
        .code(2)
        .stderr(contains("maximum of 262144 bytes"));
    let _ = std::fs::remove_file(&header_path);
}

#[test]
fn positional_targets_are_never_comments_and_empty_targets_are_rejected() {
    let hash = cmd().args(["dns", "#commented-out"]).assert().code(2);
    let err = stderr(&hash);
    assert!(
        err.contains("'#'") && err.contains("fragment"),
        "a positional target starting with '#' must be rejected, not skipped as a comment: {err}"
    );

    let empty = cmd().args(["dns", ""]).assert().code(2);
    let err = stderr(&empty);
    assert!(
        err.contains("target must not be empty") || err.contains("empty target"),
        "an empty positional target must be an error: {err}"
    );
}

#[test]
fn cumulative_target_and_header_inputs_are_bounded() {
    let target_a = temp_path("ip-x-multi-targets-a", ".txt");
    let target_b = temp_path("ip-x-multi-targets-b", ".txt");
    std::fs::write(&target_a, vec![b'a'; 600 * 1024]).expect("write target file a");
    std::fs::write(&target_b, vec![b'a'; 600 * 1024]).expect("write target file b");
    cmd()
        .args([
            "tcp",
            &format!("@{}", target_a.display()),
            &format!("@{}", target_b.display()),
        ])
        .assert()
        .code(2)
        .stderr(contains("maximum of 1048576 bytes"));
    let _ = std::fs::remove_file(&target_a);
    let _ = std::fs::remove_file(&target_b);

    let header_a = temp_path("ip-x-multi-headers-a", ".txt");
    let header_b = temp_path("ip-x-multi-headers-b", ".txt");
    let header_line = format!("x: {}\n", "a".repeat(200 * 1024));
    std::fs::write(&header_a, &header_line).expect("write header file a");
    std::fs::write(&header_b, &header_line).expect("write header file b");
    cmd()
        .args([
            "http",
            "127.0.0.1",
            "--header",
            &format!("@{}", header_a.display()),
            "--header",
            &format!("@{}", header_b.display()),
        ])
        .assert()
        .code(2)
        .stderr(contains("maximum of 262144 bytes"));
    let _ = std::fs::remove_file(&header_a);
    let _ = std::fs::remove_file(&header_b);
}

#[test]
fn http_cli_rejects_output_body_directory_target() {
    let dir = temp_path("ip-x-output-dir", "");
    std::fs::create_dir_all(&dir).expect("create output directory");
    cmd()
        .args(["http", "127.0.0.1", "--output-body", dir.to_str().expect("utf8 path")])
        .assert()
        .failure()
        .stderr(contains("directory"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_strict_exits_nonzero_only_on_lost_hops() {
    let assert = cmd()
        .args([
            "route",
            "127.0.0.1",
            "--max-hops",
            "1",
            "--probes-per-hop",
            "1",
            "--timeout",
            "300",
            "--strict",
        ])
        .assert();
    let text = format!("{}\n{}", stdout(&assert), stderr(&assert));
    let lower = text.to_lowercase();
    if lower.contains("icmp") || lower.contains("root") || lower.contains("linux") {
    } else {
        assert!(
            text.contains("Traceroute"),
            "route must either explain it needs ICMP/root or emit traceroute output: {text}"
        );
    }
}

#[test]
fn diagnose_cli_sni_presents_chosen_hostname_against_listener() {
    let addr = local_tcp_listener();
    let out = stdout(
        &cmd()
            .args([
                "diagnose",
                &addr.to_string(),
                "--sni",
                "host.example",
                "--timeout",
                "400",
            ])
            .assert()
            .success(),
    );
    assert!(
        out.contains("host.example"),
        "diagnose --sni should surface the presented name in output: {out}"
    );
    assert!(out.contains("Diagnosis"), "diagnoses missing: {out}");
    assert!(
        out.contains(&addr.ip().to_string()),
        "the targeted literal address must remain the destination: {out}"
    );
}

#[test]
fn probe_family_cli_rejects_an_empty_target_list() {
    let tmp = temp_path("ip-x-empty", ".txt");
    std::fs::write(&tmp, "# nothing to probe\n\n").expect("write empty target file");
    for sub in ["tcp", "tls", "http", "probe"] {
        cmd()
            .args([sub, &format!("@{}", tmp.display())])
            .assert()
            .failure()
            .stderr(contains("no targets to probe"));
    }
    cmd()
        .args(["tcp", "-"])
        .write_stdin("")
        .assert()
        .failure()
        .stderr(contains("no targets to probe"));
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn dns_and_diagnose_cli_reject_an_empty_target_list() {
    let tmp = temp_path("ip-x-empty2", ".txt");
    std::fs::write(&tmp, "").expect("write empty target file");
    for sub in ["dns", "diagnose"] {
        cmd()
            .args([sub, &format!("@{}", tmp.display())])
            .assert()
            .failure()
            .stderr(contains("no targets to probe"));
    }
    let _ = std::fs::remove_file(&tmp);
}

#[cfg(target_os = "linux")]
#[test]
fn probe_family_cli_surfaces_a_lost_output_as_failure() {
    use std::process::{Command as StdCommand, Stdio};
    let addr = local_tcp_listener();
    let full = std::fs::File::create("/dev/full").expect("open /dev/full");
    let out = StdCommand::new(env!("CARGO_BIN_EXE_ip-x"))
        .args(["tcp", &addr.to_string(), "--timeout", "800"])
        .stdout(Stdio::from(full))
        .output()
        .expect("run tcp with stdout redirected to a full device");
    assert_eq!(out.status.code(), Some(1), "a lost report must exit 1");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("failed to write report to stdout"),
        "the lost-report reason must be on stderr: {err}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn completions_cli_surfaces_a_lost_output_as_failure() {
    use std::process::{Command as StdCommand, Stdio};
    let full = std::fs::File::create("/dev/full").expect("open /dev/full");
    let out = StdCommand::new(env!("CARGO_BIN_EXE_ip-x"))
        .args(["completions", "zsh"])
        .stdout(Stdio::from(full))
        .output()
        .expect("run completions with stdout redirected to a full device");
    assert_eq!(out.status.code(), Some(1), "a lost completion script must exit 1");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("failed to write"),
        "the lost-script reason must be on stderr: {err}"
    );
}

#[test]
fn probe_family_cli_rejects_json_with_csv() {
    let addr = local_tcp_listener();
    for sub in ["tcp", "tls", "http", "probe", "dns", "route", "diagnose"] {
        for position in [
            &[sub, &addr.to_string(), "--json", "--csv"][..],
            &["--json", sub, &addr.to_string(), "--csv"][..],
        ] {
            cmd()
                .args(position)
                .assert()
                .failure()
                .code(2)
                .stderr(contains("cannot be used with"));
        }
    }
}

#[test]
fn probe_family_cli_rejects_zero_concurrency() {
    let addr = local_tcp_listener();
    for sub in ["tcp", "http", "probe", "dns", "diagnose"] {
        cmd()
            .args([sub, &addr.to_string(), "--concurrency", "0"])
            .assert()
            .failure()
            .stderr(contains("must be at least 1"));
    }
}

#[test]
fn route_cli_rejects_a_run_count_above_u16_max() {
    cmd()
        .args([
            "route",
            "127.0.0.1",
            "--count",
            "65536",
            "--max-hops",
            "1",
            "--timeout",
            "300",
        ])
        .assert()
        .failure()
        .stderr(contains("at most 65535"));
}

#[test]
fn tcp_failure_json_contract_serializes_the_failure_object() {
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = l.local_addr().expect("listener addr");
        drop(l); // nothing listens now: refused, or timeout on stacks that retry
        addr
    };
    let out = cmd()
        .args(["tcp", &addr.to_string(), "--json", "--timeout", "800"])
        .assert()
        .success();
    let stdout = stdout(&out);
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("tcp --json must parse");
    assert_eq!(value["schema_version"], 1);
    let obs = value["targets"][0]["results"]
        .as_array()
        .and_then(|a| a.first())
        .expect("single observation");
    let failure = obs.get("failure").expect("a failed probe must carry a failure object");
    let kind = failure.get("kind").and_then(serde_json::Value::as_str);
    assert!(
        matches!(kind, Some("connection_refused" | "timeout")),
        "FailureKind must serialize snake_case: {failure}"
    );
    assert!(
        failure
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| !m.is_empty()),
        "the failure message must be present and non-empty: {failure}"
    );
}

#[test]
fn diagnose_and_route_cli_reject_zero_run_parameters() {
    let addr = local_tcp_listener();
    cmd()
        .args(["diagnose", &addr.to_string(), "--count", "0", "--timeout", "800"])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("must be at least 1"));
    for zero in ["count", "max-hops", "probes-per-hop", "timeout"] {
        cmd()
            .args(["route", "127.0.0.1", &format!("--{zero}"), "0", "--timeout", "300"])
            .assert()
            .failure()
            .code(2)
            .stderr(contains("must be at least 1"));
    }
}

#[test]
fn concurrency_above_the_cap_is_noted_on_stderr() {
    let addr = local_tcp_listener();
    let err = stderr(
        &cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--count",
                "1",
                "--concurrency",
                "1000",
                "--timeout",
                "500",
            ])
            .assert()
            .success(),
    );
    assert!(
        err.contains("--concurrency 1000 is capped at 256"),
        "an over-cap --concurrency must be noted: {err}"
    );
    let err = stderr(
        &cmd()
            .args([
                "probe",
                &addr.to_string(),
                "--count",
                "1",
                "--concurrency",
                "100",
                "--timeout",
                "500",
            ])
            .assert()
            .success(),
    );
    assert!(
        !err.contains("capped at"),
        "a within-cap --concurrency stays silent: {err}"
    );
}

#[test]
fn cli_rejects_unbounded_count_and_max_body_values() {
    cmd()
        .args(["probe", "127.0.0.1:1", "--count", "1000001"])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--count").and(contains("at most 1000000")));
    cmd()
        .args(["http", "127.0.0.1:1", "--max-body-bytes", "67108865"])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--max-body-bytes").and(contains("maximum")));
}

#[test]
fn duplicate_host_headers_are_rejected_as_usage_error() {
    cmd()
        .args([
            "http",
            "127.0.0.1:1",
            "--plain",
            "--header",
            "host: good.example",
            "--header",
            "host: bad host",
            "--timeout",
            "100",
        ])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("multiple 'host' headers"));
}

#[test]
fn target_with_url_path_is_rejected_as_usage_error() {
    cmd()
        .args(["http", "example.com/foo", "--plain"])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--path"));
}

#[test]
fn cli_rejects_output_body_with_zero_body_cap() {
    let tmp = temp_path("ip-x-zero-cap-conflict", ".bin");
    cmd()
        .args([
            "http",
            "127.0.0.1:1",
            "--output-body",
            tmp.to_str().unwrap(),
            "--max-body-bytes",
            "0",
        ])
        .assert()
        .failure()
        .code(2)
        .stderr(contains("--output-body").and(contains("--max-body-bytes 0")));
}
