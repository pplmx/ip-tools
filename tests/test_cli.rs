//! Integration tests for top-level CLI dispatch, help, completions and output handling.

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

#[test]
fn test_get_subcommand_outputs_ip() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.arg("get")
        .assert()
        .success()
        .stdout(contains(".").or(contains(":")));
}

#[test]
fn test_list_subcommand_outputs_interfaces() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.arg("list")
        .assert()
        .success()
        .stdout(contains(":").and(contains(" ")));
}

#[test]
fn test_no_subcommand_exits_with_error() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.assert().failure();
}

#[test]
fn test_get_json_output() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    let output = cmd.arg("get").arg("--json").assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert!(value["ip"].is_string(), "JSON output should contain 'ip' string field");
}

#[test]
fn test_list_json_output() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    let output = cmd.arg("list").arg("--json").assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    let interfaces = value["interfaces"].as_array().expect("interfaces array");
    assert!(!interfaces.is_empty(), "at least one interface in JSON output");
    for iface in interfaces {
        assert!(iface["name"].is_string(), "each entry should have 'name' string");
        assert!(iface["ip"].is_string(), "each entry should have 'ip' string");
    }
}

#[test]
fn test_get_json_global_flag() {
    // --json as a global flag before the subcommand should also work
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    let output = cmd.args(["--json", "get"]).assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert!(value["ip"].is_string());
}

#[test]
fn test_global_flags_without_subcommand_are_usage_errors() {
    for args in [["--json"], ["--no-color"]] {
        Command::cargo_bin("ip-x")
            .unwrap()
            .args(args)
            .assert()
            .code(2)
            .stderr(contains("subcommand is required"));
    }
}

#[test]
fn test_help_flag_shows_usage() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(contains("list").and(contains("get")));
}

#[test]
fn diagnose_help_documents_reverse_for_hostnames() {
    Command::cargo_bin("ip-x")
        .unwrap()
        .args(["diagnose", "--help"])
        .assert()
        .success()
        .stdout(contains("IP literals and hostname addresses"));
}

#[test]
fn test_help_lists_diagnostic_subcommands() {
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.arg("--help").assert().success().stdout(
        contains("dns")
            .and(contains("tcp"))
            .and(contains("tls"))
            .and(contains("http"))
            .and(contains("http2"))
            .and(contains("http3"))
            .and(contains("probe"))
            .and(contains("route"))
            .and(contains("diagnose")),
    );
}

#[test]
fn test_each_diagnostic_subcommand_rejects_missing_target() {
    for sub in [
        "dns", "tcp", "tls", "http", "http2", "http3", "probe", "route", "diagnose",
    ] {
        let mut cmd = Command::cargo_bin("ip-x").unwrap();
        cmd.arg(sub).assert().failure();
    }
}

#[test]
fn test_dns_literal_target_reports_the_address_itself() {
    // `dns 1.1.1.1` must not ask the resolver to look up a *name* "1.1.1.1."
    // (which answers "no records found"): an IP literal is already an address,
    // so its identity is reported directly and deterministically (no network).
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.args(["dns", "1.1.1.1"])
        .assert()
        .success()
        .stdout(contains("1.1.1.1 (0 ms)").and(contains("no records found").not()));
}

#[test]
fn test_dns_literal_target_with_strict_exits_zero() {
    // A literal target is trivially "resolved" (it is its own address), so
    // `--strict` must not treat it as a failed lookup.
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.args(["dns", "1.1.1.1", "--strict"]).assert().success();
}

#[test]
fn test_dns_bracketed_ipv6_literal_reports_the_address_itself() {
    // Bracket-form IPv6 literals (`[::1]`, as accepted by target parsing) are
    // addresses too, not names to resolve.
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.args(["dns", "[::1]"])
        .assert()
        .success()
        .stdout(contains("::1 (0 ms)"));
}

#[test]
fn test_targets_with_control_characters_are_rejected() {
    // `Target::parse` checks raw input before trimming, so a trailing tab must
    // not be silently normalized away by the CLI target list parser either.
    for target in ["127.0.0.1:1\t", "127.0.0.1:1\n", "exa\x1bmple.com"] {
        let mut cmd = Command::cargo_bin("ip-x").unwrap();
        let output = cmd.args(["tcp", target, "--timeout", "100"]).assert().code(2);
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("control characters"),
            "control characters must be rejected at usage: {stderr:?}"
        );
    }
}

#[test]
fn test_dns_literal_forward_lookup_notes_an_ignored_resolver() {
    // `dns 1.1.1.1 --server …` reports the literal straight from the address
    // and never touches the configured resolver — but the PTR branch *does*
    // use it, so the same flags do opposite things by record type. The note
    // (mirroring the `--count`-literal and `host:port`-port notes) must
    // surface on stderr while the forward lookup still succeeds, and stay
    // absent when no resolver is configured.
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.args(["dns", "1.1.1.1", "--server", "127.0.0.1:53"])
        .assert()
        .success()
        .stdout(contains("1.1.1.1 (0 ms)"))
        .stderr(contains(
            "--server/--doh/--dot are ignored for an IP-literal forward lookup",
        ));
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    cmd.args(["dns", "1.1.1.1"])
        .assert()
        .success()
        .stderr(contains("ignored for an IP-literal forward lookup").not());
}

#[test]
fn test_piped_human_output_has_no_ansi_escapes() {
    // assert_cmd pipes stdout, so this exercises the non-TTY gate: the human
    // renderer must color only for a terminal and never leak escapes into a
    // pipe (a failure token like "connection refused" would be red on a TTY).
    let mut cmd = Command::cargo_bin("ip-x").unwrap();
    let output = cmd.args(["tcp", "127.0.0.1:1"]).assert().success();
    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        !stdout.contains('\u{1b}'),
        "piped human output must be plain (no ANSI escapes): {stdout:?}"
    );
    assert!(
        stdout.contains("connection refused"),
        "refused row expected: {stdout:?}"
    );
}

#[test]
fn test_json_and_csv_output_never_carry_ansi_escapes() {
    // JSON and CSV go through their own serializers, which must never be
    // touched by the color gate even when a failure is being reported.
    for (format, args) in [
        ("--json", vec!["tcp", "--json", "127.0.0.1:1"]),
        ("--csv", vec!["probe", "--csv", "--count", "1", "127.0.0.1:1"]),
    ] {
        let mut cmd = Command::cargo_bin("ip-x").unwrap();
        let output = cmd.args(&args).assert().success();
        let stdout = String::from_utf8_lossy(&output.get_output().stdout);
        assert!(
            !stdout.contains('\u{1b}'),
            "{format} output must never carry ANSI escapes: {stdout:?}"
        );
    }
}

#[test]
fn completions_subcommand_generates_for_each_supported_shell() {
    // `completions <shell>` must emit a real script that names every
    // subcommand — the generated output is the user-visible contract, and it
    // is driven off the live clap tree so a new flag/subcommand shows up
    // automatically. Missing or unknown shells are clean errors.
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = Command::cargo_bin("ip-x")
            .unwrap()
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{shell} completions must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            text.len() > 200,
            "{shell} completions look empty ({len} bytes)",
            len = text.len()
        );
        for sub in ["dns", "tcp", "tls", "http", "probe", "route", "diagnose"] {
            assert!(text.contains(sub), "{shell} completions must name the {sub} subcommand");
        }
    }
    Command::cargo_bin("ip-x")
        .unwrap()
        .arg("completions")
        .assert()
        .failure();
    Command::cargo_bin("ip-x")
        .unwrap()
        .args(["completions", "tcsh"])
        .assert()
        .failure();
}

#[test]
fn completions_rejects_json_output_flag() {
    for args in [
        vec!["completions", "bash", "--json"],
        vec!["--json", "completions", "bash"],
    ] {
        Command::cargo_bin("ip-x")
            .unwrap()
            .args(args)
            .assert()
            .code(2)
            .stderr(contains("not supported for completions"));
    }
}

#[test]
fn completions_output_survives_an_early_closing_pipe() {
    // A `completions zsh | head` (a pager, a preview) closes stdout early;
    // that must not panic with a BrokenPipe backtrace — the script is
    // disposable output. Close the read end mid-stream while the child may
    // still be writing, then require a clean exit.
    use std::io::Read;
    // powershell generates the largest script (~38 KiB), keeping the child
    // likely to still be writing when the read end is closed.
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ip-x"));
    command
        .args(["completions", "powershell"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // A 39 KiB write fits in Linux's default 64 KiB pipe buffer, so the child
    // can exit before the reader closes and the test would never exercise
    // EPIPE. Shrink the pipe in the child before exec so the script exceeds
    // the buffer and must block until the reader closes.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: the closure runs in the child after fork and calls only the
        // async-signal-safe `fcntl(2)` system call before returning / exec.
        unsafe {
            command.pre_exec(|| {
                let page_size = libc::sysconf(libc::_SC_PAGESIZE);
                let min_size = if page_size > 4096 {
                    i32::try_from(page_size).unwrap_or(i32::MAX)
                } else {
                    4096
                };
                // Shrinking the pipe is best-effort: containers may forbid
                // F_SETPIPE_SZ or have a page size larger than the requested
                // minimum, and the exit-status assertion remains valid without it.
                let _ = libc::fcntl(1, libc::F_SETPIPE_SZ, min_size);
                Ok(())
            });
        }
    }
    let mut child = command.spawn().expect("spawn completions");
    let mut buf = [0u8; 1];
    {
        let mut out = child.stdout.take().expect("piped stdout");
        // Read a little of the script, then drop the pipe while the child is
        // (very likely) still writing — the pre-BrokenPipe behavior panicked.
        let _ = out.read(&mut buf);
        drop(out);
    }
    let status = child.wait().expect("wait for completions");
    assert_eq!(
        status.code(),
        Some(0),
        "an early-closing pipe must leave completions exit 0, not panic: {status}"
    );
}
