//! Command-line interface.
//!
//! This module is intentionally thin: it owns the clap argument tree, the
//! top-level dispatch, and a few shared helpers. Each subcommand's handler
//! lives in its own file under [`crate::cli`] (e.g. [`crate::cli::dns`]).

mod diagnose;
mod dns;
mod http;
mod http2;
mod http3;
mod probe;
mod progress;
mod route;
mod tcp;
mod tls;

use clap::{Arg, ArgAction, ArgMatches, Command, command, crate_authors};
use ip_tools::dns::DnsClient;
use ip_tools::model::{DnsObservation, DnsRecord, DnsRecordType, ResolverKind};
use ip_tools::report::to_json;
use ip_tools::style::Style;
use ip_tools::target::Target;
use ip_tools::text::escape_control_chars;
use ip_tools::{get_local_ip, list_net_ifs};
use progress::Progress;
use serde::Serialize;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

/// Hard upper bound on concurrency to avoid resource exhaustion.
const MAX_CONCURRENCY: usize = 256;
/// Upper bound on `--timeout` (24 hours). A larger value is an almost
/// certainly mistaken unit (e.g. passing nanoseconds) and can overflow
/// deadline arithmetic on some platforms.
const MAX_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;
/// Cap on the response-body snippet the library keeps in each observation
/// (mirrors `http::common::BODY_SNIPPET_BYTES` — the library module is crate
/// private, so the CLI names the same bound for its `--expect-contains`
/// caveat rather than importing it).
const SNIPPET_BODY_BYTES: u64 = 1024;
/// Default port for `tcp`/`tls`/HTTPS probes when none is given.
pub const DEFAULT_PORT: u16 = 443;
/// Default port for cleartext HTTP (`--plain`) probes when none is given.
pub const DEFAULT_PLAIN_HTTP_PORT: u16 = 80;

/// Report an invalid invocation (bad/missing/incompatible argument value)
/// through clap's exit-2 usage-error channel.
pub fn usage_error(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("Error: {message}");
    ExitCode::from(2)
}

/// Whether any encrypted DNS resolver endpoint (`--doh`/`--dot`) is present.
pub fn has_encrypted_resolver(sub_m: &ArgMatches) -> bool {
    sub_m.get_many::<String>("doh").is_some() || sub_m.get_many::<String>("dot").is_some()
}

/// Reject `--plain --insecure` before any stdin/file parsing unless an
/// encrypted resolver is configured (where `--insecure` has an effect).
pub fn check_plain_insecure(sub_m: &ArgMatches) -> Option<ExitCode> {
    (sub_m.get_flag("plain") && sub_m.get_flag("insecure") && !has_encrypted_resolver(sub_m)).then(|| {
        usage_error(
            "--plain cannot be combined with --insecure unless --doh or --dot is configured (--insecure then only skips the encrypted resolver's certificate check)",
        )
    })
}

pub fn run() -> ExitCode {
    let matches = parse_args();
    dispatch(&matches)
}

/// Build the clap [`Command`] tree. Factored out of [`parse_args`] so the
/// `completions` subcommand can hand the same live tree to `clap_complete` —
/// the generated scripts can never drift from the real argument surface.
#[allow(clippy::too_many_lines)] // clap subcommand declarations
fn build_command() -> Command {
    command!()
        .arg_required_else_help(true)
        .author(crate_authors!("\n"))
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("output in JSON format"),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("disable colored human output, and the live TTY progress counter, on a terminal (also set by the NO_COLOR env var)"),
        )
        .subcommand(Command::new("get").about("get the local IP address"))
        .subcommand(Command::new("list").about("list all network interfaces"))
        .subcommand(
            Command::new("dns")
                .about("resolve a hostname and inspect DNS results")
                .arg(positional_target("hostname to resolve (repeatable for a DNS sweep)").num_args(1..))
                .arg(server_arg())
                .arg(doh_arg())
                .arg(dot_arg())
                .arg(insecure_arg())
                .arg(dns_ipv4_arg())
                .arg(dns_ipv6_arg())
                .arg(dns_record_type_arg())
                .arg(dns_count_arg())
                .arg(strict_arg())
                .arg(timeout_arg("5000"))
                .arg(dns_concurrency_arg())
                .arg(csv_arg()),
        )
        .subcommand(probe_command(
            "tcp",
            "test TCP connectivity to a host:port across its addresses",
            &[insecure_arg(), strict_arg(), ipv4_arg(), ipv6_arg(), csv_arg()],
        ))
        .subcommand(probe_command(
            "tls",
            "perform TLS handshake to a host:port across its addresses",
            &[
                insecure_arg(),
                strict_arg(),
                sni_arg(),
                ipv4_arg(),
                ipv6_arg(),
                csv_arg(),
                tls_version_arg(),
            ],
        ))
        .subcommand(probe_command(
            "http",
            "perform an HTTPS/HTTP1.1 request to a host:port across its addresses",
            &[
                method_arg(),
                plain_arg(),
                insecure_arg(),
                strict_arg(),
                sni_arg(),
                path_arg(),
                header_arg(),
                body_arg(),
                output_body_arg(),
                max_body_bytes_arg(true),
                expect_status_arg(),
                expect_contains_arg(),
                ipv4_arg(),
                ipv6_arg(),
                csv_arg(),
                tls_version_arg(),
            ],
        ))
        .subcommand(probe_command(
            "probe",
            "repeatedly probe connectivity and report latency statistics",
            &[
                count_arg(),
                strict_arg(),
                protocol_arg(),
                method_arg(),
                plain_arg(),
                insecure_arg(),
                sni_arg(),
                path_arg(),
                header_arg(),
                body_arg(),
                csv_arg(),
                expect_status_repeat_arg(),
                expect_rate_arg(),
                ipv4_arg(),
                ipv6_arg(),
                tls_version_arg(),
            ],
        ))
        .subcommand(probe_command(
            "http2",
            "perform an HTTPS/HTTP2 request to a host:port across its addresses",
            &[
                method_arg(),
                insecure_arg(),
                strict_arg(),
                sni_arg(),
                path_arg(),
                header_arg(),
                body_arg(),
                output_body_arg(),
                max_body_bytes_arg(true),
                expect_status_arg(),
                expect_contains_arg(),
                ipv4_arg(),
                ipv6_arg(),
                csv_arg(),
                tls_version_arg(),
            ],
        ))
        .subcommand(probe_command(
            "http3",
            "perform an HTTPS/HTTP3 (QUIC) request to a host:port across its addresses",
            &[
                method_arg(),
                insecure_arg(),
                strict_arg(),
                sni_arg(),
                path_arg(),
                header_arg(),
                body_arg(),
                output_body_arg(),
                max_body_bytes_arg(true),
                expect_status_arg(),
                expect_contains_arg(),
                ipv4_arg(),
                ipv6_arg(),
                csv_arg(),
            ],
        ))
        .subcommand(
            Command::new("route")
                .about("trace the network path (hops) to a host (Linux, requires root)")
                .arg(positional_target("host to trace"))
                .arg(
                    Arg::new("max-hops")
                        .long("max-hops")
                        .value_name("N")
                        .value_parser(nonzero_u8)
                        .default_value("30")
                        .help("maximum number of hops"),
                )
                .arg(
                    Arg::new("probes-per-hop")
                        .long("probes-per-hop")
                        .value_name("N")
                        .value_parser(nonzero_u8)
                        .default_value("3")
                        .help("maximum probes per silent hop (a responding hop stops after one reply)"),
                )
                .arg(strict_arg())
                // Per-probe ICMP wait for traceroute: the generic 5 s default
                // (fine for connect probes) turns a lost hop into a 15 s stall
                // (3 probes x timeout); the library default is 1 s and a
                // responsive trace is the whole point.
                .arg(timeout_arg("1000"))
                .arg(csv_arg())
                .arg(route_count_arg()),
        )
        .subcommand(probe_command(
            "diagnose",
            "run the full probe pipeline and produce evidence-based diagnoses",
            &[
                insecure_arg(),
                strict_arg(),
                fail_on_arg(),
                sni_arg(),
                method_arg(),
                path_arg(),
                header_arg(),
                body_arg(),
                diagnose_count_arg(),
                csv_arg(),
                ipv4_arg(),
                ipv6_arg(),
                tls_version_arg(),
                max_body_bytes_arg(false),
                reverse_arg(),
                plain_arg(),
            ],
        ))
        .subcommand(completions_subcommand())
}

/// Parse the CLI arguments (dispatch is in [`dispatch`]; the argument tree is
/// built by [`build_command`] so the `completions` generator and the real
/// parser can never drift).
fn parse_args() -> ArgMatches {
    build_command().get_matches()
}

/// The `completions` subcommand: emit a shell tab-completion script. Generation
/// is driven off the live [`build_command`] tree, so a flag added to any
/// subcommand automatically appears in the scripts. The accepted shells are
/// `clap_complete`'s own `Shell` set (bash, zsh, fish, elvish, powershell).
fn completions_subcommand() -> Command {
    Command::new("completions")
        .about("generate a tab-completion script for your shell (bash, zsh, fish, elvish or powershell)")
        .arg(
            Arg::new("shell")
                .value_name("SHELL")
                .required(true)
                .value_parser(clap::value_parser!(clap_complete::Shell))
                .help("which shell to generate completions for"),
        )
}

/// An `io::Write` that treats a closed pipe (`completions zsh | head`, a pager)
/// as success. Rust ignores `SIGPIPE` and surfaces `EPIPE` as an error, and
/// panicking on a downstream consumer closing early is the worst exit for
/// output that is, by definition, disposable shell script.
struct PipeTolerant(std::io::Stdout);

impl std::io::Write for PipeTolerant {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.write(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(buf.len()),
            other => other,
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.flush() {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        }
    }
}

/// Write a report to stdout treating a closed pipe (`tcp -L | head`, a pager)
/// as success — the universal form of the [`PipeTolerant`] rule above: Rust
/// ignores `SIGPIPE` and surfaces `EPIPE` as an error, so a report piped into
/// `head`/`jq`/a pager that closes early would otherwise panic with a
/// backtrace and exit 101, the worst exit for output that is, by definition,
/// disposable shell script.
///
/// A *genuine* write failure (ENOSPC redirecting to a full disk, an `EIO`) is
/// the opposite case: the report is lost, and returning success would be a
/// false green for a capture-enabled health check. Returns `false` (having
/// printed the reason to stderr) on any non-EPIPE error so the caller turns
/// it into exit 1.
pub fn print_stdout(s: &str) -> bool {
    use std::io::Write as _;
    let mut out = PipeTolerant(std::io::stdout());
    match out.write_all(s.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("Error: failed to write report to stdout: {e}");
            false
        }
    }
}

/// Render the `completions` output to stdout from the live [`build_command`]
/// tree (the same one the parser uses).
fn handle_completions(sub_m: &ArgMatches) -> ExitCode {
    if sub_m.get_flag("json") {
        eprintln!("Error: --json is not supported for completions (the output is a shell script)");
        return ExitCode::from(2);
    }
    let Some(&shell) = sub_m.get_one::<clap_complete::Shell>("shell") else {
        return usage_error("completions requires a shell (bash, zsh, fish, elvish or powershell)");
    };
    // `completions zsh | head` must stay success and a *lost* script (ENOSPC
    // redirecting to a full disk) must be exit 1 — the same broken-pipe-vs-
    // failure contract the report commands follow. `clap_complete::generate`
    // panics on ANY writer error (`.expect("failed to write completion
    // file")`), so the script is generated into an infallible in-memory
    // buffer first and then emitted through [`print_stdout`], which draws the
    // EPIPE-vs-genuine-error distinction.
    let mut cmd = build_command();
    let mut buf = Vec::new();
    clap_complete::generate(shell, &mut cmd, "ip-tools", &mut buf);
    if print_stdout(&String::from_utf8_lossy(&buf)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Common repeatable `--server` DNS-server argument.
fn server_arg() -> Arg {
    Arg::new("server")
        .long("server")
        .value_name("IP[:PORT]")
        .action(ArgAction::Append)
        .value_parser(server_arg_value)
        .help("additional DNS server to query (repeatable); port defaults to 53")
}

/// `--doh` DNS-over-HTTPS endpoint argument (repeatable).
fn doh_arg() -> Arg {
    Arg::new("doh")
        .long("doh")
        .value_name("URL")
        .action(ArgAction::Append)
        .value_parser(doh_arg_value)
        .help("DNS-over-HTTPS endpoint to query (repeatable), e.g. https://1.1.1.1/dns-query (use --insecure for IP-literal endpoints)")
}

/// `--dot` DNS-over-TLS endpoint argument (repeatable).
fn dot_arg() -> Arg {
    Arg::new("dot")
        .long("dot")
        .value_name("HOST[:PORT]")
        .action(ArgAction::Append)
        .value_parser(dot_arg_value)
        .help("DNS-over-TLS endpoint to query (repeatable), e.g. 1.1.1.1 (port defaults to 853; use --insecure for IP-literal endpoints)")
}

/// Build a per-address probe subcommand: positional target plus the shared
/// `--timeout`/`--concurrency` flags, and subcommand-specific flags (e.g.
/// `--method`, `--insecure`) inserted after the target.
fn probe_command(name: &'static str, about: &'static str, extras: &[Arg]) -> Command {
    // Every per-address probe subcommand accepts many targets (a fleet/health
    // sweep): `run_probe_flow` resolves and probes each in turn.
    let positional = positional_target("host[:port] to probe (repeatable for a sweep)").num_args(1..);
    let mut cmd = Command::new(name).about(about).arg(positional);
    for extra in extras {
        cmd = cmd.arg(extra.clone());
    }
    // Every probe subcommand can resolve the target through explicit DNS
    // servers (`--server`) or encrypted resolvers (`--doh`/`--dot`, as in
    // `dns` and `diagnose`) — useful when the system resolver may be steered
    // or unhealthy; encrypted endpoints make steering detection tamper-proof.
    cmd.arg(server_arg())
        .arg(doh_arg())
        .arg(dot_arg())
        .arg(timeout_arg("5000"))
        .arg(concurrency_arg())
}

/// Common `--timeout` argument (milliseconds).
///
/// Zero is rejected up front (`0` renders as a nonsense "timed out after 0ns"
/// and can never mean "no timeout" — every consumer converts it straight into
/// a `Duration` bound), matching the `--count 0` fail-fast across the probe
/// commands.
/// Reject a non-numeric `--timeout` with a clean message, and make `0` fail at
/// argument parse with the same "at least 1" phrasing the in-code `--count 0`
/// guards use — instead of leaking the typed range bound (`0 is not in
/// 1..18446744073709551615`), which is noise for an operator who just passed 0.
fn nonzero_u64(s: &str) -> Result<u64, String> {
    let n: u64 = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else if n > MAX_TIMEOUT_MS {
        Err(format!("must be at most {MAX_TIMEOUT_MS} milliseconds (24 hours)"))
    } else {
        Ok(n)
    }
}

/// [`nonzero_u64`] for `usize`-typed options (`--concurrency`).
fn nonzero_usize(s: &str) -> Result<usize, String> {
    let n: usize = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else {
        Ok(n)
    }
}

/// [`nonzero_u64`] for the `u8`-typed route options (`--max-hops`,
/// `--probes-per-hop`). Same "0 is invalid" channel as every sibling so a
/// zero-run guard is one exit code (2) across the whole subcommand.
fn nonzero_u8(s: &str) -> Result<u8, String> {
    let n: u8 = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else {
        Ok(n)
    }
}

fn timeout_arg(default_ms: &'static str) -> Arg {
    Arg::new("timeout")
        .long("timeout")
        .value_name("MILLIS")
        .value_parser(nonzero_u64)
        .default_value(default_ms)
        .help("per-operation timeout in milliseconds")
}

/// Common `--concurrency` argument. `0` is rejected at parse — like every
/// sibling option's fail-fast — rather than silently clamped to 1.
fn concurrency_arg() -> Arg {
    Arg::new("concurrency")
        .long("concurrency")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("32")
        .help("maximum number of parallel probes")
}

/// `--concurrency` for the `dns` health sweep: parallelize resolving many
/// targets. Defaults to 1 (sequential) to preserve the original single-target
/// ordering and DNS semantics; raising it parallelizes a multi-target sweep.
fn dns_concurrency_arg() -> Arg {
    Arg::new("concurrency")
        .long("concurrency")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("1")
        .help("maximum number of target hosts to resolve in parallel; 1 runs a sweep sequentially (default)")
}

/// `--ipv4` argument: probe only the IPv4 addresses of each target.
fn ipv4_arg() -> Arg {
    Arg::new("ipv4")
        .long("ipv4")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv6")
        .help("probe only the IPv4 addresses of each target")
}

/// `--ipv6` argument: probe only the IPv6 addresses of each target.
fn ipv6_arg() -> Arg {
    Arg::new("ipv6")
        .long("ipv6")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv4")
        .help("probe only the IPv6 addresses of each target")
}

/// `--count` argument for repeated probing.
///
/// A zero repeat would render a vacuous "0 attempts, 0.0% success" report as
/// success, so `0` is rejected at argument parse — the same `must be at
/// least 1` channel (and exit 2) the sibling `--timeout`/`--concurrency`
/// nonzero parsers use, so identical mistakes exit identically.
fn count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("10")
        .help("number of repeated attempts per address")
}

/// `--count` for the `dns` subcommand: repeat each resolution that many
/// times and aggregate latency/failure statistics (default 1 = single query).
fn dns_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("1")
        .help("number of repeated resolutions to aggregate")
}

/// `--count` for the `diagnose` subcommand: how many repeated attempts the
/// stability phase makes per address (both the TCP transport repeat and the
/// HTTP status repeat). Default 3 keeps the flapping / latency-instability /
/// intermittent rules tuned to the sample they were validated with; a larger
/// count gives a longer observation window for subtler instability.
fn diagnose_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("3")
        .help("number of repeated attempts per address in the stability phase")
}

/// `--count` for the `route` subcommand: repeat the traceroute that many
/// times and aggregate per-hop latency + router addresses (default 1 = the
/// single current trace, unchanged). Rejecting `0` at parse (the shared
/// nonzero parsers, `--max-hops`/`--probes-per-hop` included) keeps every
/// zero-run guard on the same exit-2 channel.
fn route_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("1")
        .help("number of traceroute runs to aggregate (1 = single trace)")
}

/// `--protocol` argument selecting which transport/protocol to repeat-probe.
fn protocol_arg() -> Arg {
    Arg::new("protocol")
        .long("protocol")
        // Lowercase to match the accepted values exactly — an uppercase value
        // name (TCP|TLS|…) invited the uppercase spelling the parser rejects.
        .value_name("tcp|tls|http|http2|http3")
        .value_parser(["tcp", "tls", "http", "http2", "http3"])
        .default_value("tcp")
        .help("protocol to repeatedly probe (tcp, tls, http, http2 or http3)")
}

/// Shared `--method` argument.
///
/// Any valid HTTP method token is accepted (GET, HEAD, POST, PUT, DELETE,
/// PATCH, OPTIONS, TRACE, CONNECT or a custom extension method), consistent
/// with the README's POST-with-body and HEAD examples.
fn method_arg() -> Arg {
    Arg::new("method")
        .long("method")
        .value_name("METHOD")
        .default_value("GET")
        .value_parser(http_method_token)
        .help("HTTP method to send (any valid method: GET, HEAD, POST, PUT, DELETE, PATCH, ...)")
}

/// Parse and validate an HTTP method: methods are `token`s (RFC 9110 §9.1), so
/// a value with spaces/control characters — a paste accident, a shell-quote
/// slip — is rejected here at argument parse instead of failing deep inside
/// the probe (where it would surface as a bogus "could not build http request"
/// observation and exit 0, looking like a network failure).
fn http_method_token(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must be a non-empty HTTP method".to_string());
    }
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
    }) {
        return Err(format!(
            "'{s}' is not a valid HTTP method (methods are tokens: letters, digits, or ! # $ % & ' * + - . ^ _ ` | ~)"
        ));
    }
    Ok(s.to_string())
}

/// `--sni` argument: present a chosen hostname as SNI (and HTTP `Host`
/// header) instead of the target host, while still connecting to the target's
/// resolved addresses.
///
/// This is the "connect to this IP as if it were that hostname" pattern — for
/// example, probing a specific CDN edge or `--server` result with the real
/// hostname, so the certificate for the hostname validates even though the
/// destination is an IP literal.
fn sni_arg() -> Arg {
    Arg::new("sni")
        .long("sni")
        .value_name("NAME")
        .value_parser(validate_sni)
        .help("present this hostname as SNI (and HTTP Host) instead of the target host")
}

/// Validate a `--doh` / `--dot` endpoint value: non-empty and free of
/// whitespace/control characters. Both are hostname/URL-shaped, so whitespace
/// is malformed and control bytes would otherwise flow into resolver labels
/// and error text in reports.
fn endpoint_arg(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must be a non-empty endpoint".to_string());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{s:?} must not contain whitespace or control characters"));
    }
    Ok(s.to_string())
}

/// Validate the `host[:port]` / `[v6][:port]` syntax used by both encrypted
/// resolver flags (without resolving or opening a socket).
fn endpoint_authority_arg(authority: &str, flag: &str) -> Result<(), String> {
    if authority.is_empty() {
        return Err(format!("{flag} endpoint has an empty host"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return Err(format!("{flag} endpoint has an unterminated '['"));
        };
        if addr.is_empty() {
            return Err(format!("{flag} endpoint has an empty host"));
        }
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("{flag} endpoint bracketed host must be an IPv6 literal"));
        }
        if !tail.is_empty() {
            let port = tail
                .strip_prefix(':')
                .ok_or_else(|| format!("{flag} endpoint has a malformed bracket authority"))?;
            endpoint_port_arg(port, flag)?;
        }
    } else if authority.matches(':').count() > 1 {
        return Err(format!(
            "{flag} endpoint has an unbracketed IPv6 authority (use [addr]:port)"
        ));
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        endpoint_host_arg(host, flag)?;
        endpoint_port_arg(port, flag)?;
    } else {
        endpoint_host_arg(authority, flag)?;
    }
    Ok(())
}

fn endpoint_host_arg(host: &str, flag: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err(format!("{flag} endpoint has an empty host"));
    }
    if rustls_pki_types::ServerName::try_from(host.to_string()).is_err() {
        return Err(format!(
            "{flag} endpoint host {host:?} is not a valid DNS name or IP literal"
        ));
    }
    Ok(())
}

fn endpoint_port_arg(port: &str, flag: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{flag} endpoint has a non-numeric port"));
    }
    let value = port
        .parse::<u16>()
        .map_err(|_| format!("{flag} endpoint has a port outside 1..=65535"))?;
    if value == 0 {
        return Err(format!("{flag} endpoint port must be in 1..=65535"));
    }
    Ok(value)
}

fn doh_arg_value(s: &str) -> Result<String, String> {
    let s = endpoint_arg(s)?;
    let rest = s
        .strip_prefix("https://")
        .ok_or_else(|| format!("DoH endpoint {s:?} must be an https:// URL"))?;
    let rest = rest.split_once(['?', '#']).map_or(rest, |(before, _)| before);
    let authority = rest.split_once('/').map_or(rest, |(authority, _)| authority);
    endpoint_authority_arg(authority, "DoH")?;
    Ok(s)
}

fn dot_arg_value(s: &str) -> Result<String, String> {
    let s = endpoint_arg(s)?;
    endpoint_authority_arg(&s, "DoT")?;
    Ok(s)
}

fn server_arg_value(s: &str) -> Result<String, String> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(format!("invalid DNS server {s:?}; port must be in 1..=65535"));
        }
        return Ok(s.to_string());
    }
    if s.parse::<IpAddr>().is_ok() {
        Ok(s.to_string())
    } else {
        Err(format!("invalid DNS server {s:?}; expected IP or IP:port"))
    }
}

fn status_spec_arg(s: &str) -> Result<String, String> {
    parse_status_spec(s)?;
    Ok(s.to_string())
}

fn rate_spec_arg(s: &str) -> Result<String, String> {
    probe::parse_expect_rate(s)?;
    Ok(s.to_string())
}

/// Validate a `--sni` value as a DNS name or IP literal. A typo (empty,
/// whitespace, URL scheme, userinfo) previously reached the TLS layer and
/// surfaced as a per-address `Protocol` failure with exit 0, looking like a
/// network problem; reject it at argument parse like `--method`/`--path`.
fn validate_sni(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must be a non-empty DNS name or IP literal".to_string());
    }
    let bare = s.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(s);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return Ok(s.to_string());
    }
    if rustls_pki_types::ServerName::try_from(s.to_string()).is_err() {
        return Err(format!("'{s}' is not a valid DNS name or IP literal for --sni"));
    }
    Ok(s.to_string())
}

/// `--tls-version` argument for `tls`: offer only the given protocol version.
fn tls_version_arg() -> Arg {
    Arg::new("tls-version")
        .long("tls-version")
        .value_name("1.2|1.3|auto")
        .value_parser(["auto", "1.2", "1.3"])
        .default_value("auto")
        .help("offer only this TLS protocol version (auto = rustls defaults)")
}

/// Map the `--tls-version` CLI value to a [`ip_tools::tls::TlsProtocol`].
pub fn parse_tls_protocol(sub_m: &ArgMatches) -> ip_tools::tls::TlsProtocol {
    match sub_m.get_one::<String>("tls-version").map(String::as_str) {
        Some("1.2") => ip_tools::tls::TlsProtocol::Tls12,
        Some("1.3") => ip_tools::tls::TlsProtocol::Tls13,
        _ => ip_tools::tls::TlsProtocol::Auto,
    }
}

/// `--path` argument: the HTTP request path to probe (e.g. `/`, `/healthz`).
fn path_arg() -> Arg {
    Arg::new("path")
        .long("path")
        .value_name("PATH")
        .value_parser(http_path_token)
        .default_value("/")
        .help("HTTP request path to probe")
}

/// Validate a `--path` value: the request-target must be a non-empty
/// origin-form path (RFC 9110 §3.2) — starting with `/` and free of
/// whitespace / control characters hyper cannot put on the wire. An empty or
/// malformed path otherwise sinks into the probe and surfaces as a bogus
/// "could not build http request" observation that exits 0 — a caller
/// mistake masquerading as a network failure (the exact class `--method`
/// already guards at parse via [`http_method_token`]).
fn http_path_token(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must be a non-empty request path (e.g. '/' or '/healthz')".to_string());
    }
    if !s.starts_with('/') {
        return Err(format!(
            "'{s}' does not start with '/' — a request-target is origin-form (RFC 9110 §3.2)"
        ));
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        let shown: String = s.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
        return Err(format!(
            "'{shown}' contains whitespace or control characters that cannot appear in a request-target"
        ));
    }
    if s.contains('#') {
        return Err(format!(
            "'{s}' contains '#': a fragment is not sent in an HTTP request-target (hyper would silently truncate it)"
        ));
    }
    if s.parse::<hyper::Uri>().is_err() {
        return Err(format!("'{s}' is not a valid HTTP origin-form request-target"));
    }
    Ok(s.to_string())
}

/// `--header` argument: an extra HTTP request header (repeatable).
fn header_arg() -> Arg {
    Arg::new("header")
        .long("header")
        .value_name("NAME:VALUE|@FILE|-")
        .action(ArgAction::Append)
        .help("extra HTTP request header; '--header @file' reads NAME:VALUE lines from a file, '--header -' reads them from stdin (repeatable)")
}

/// `--body` argument: an HTTP request body to send (e.g. for POST/PUT/API
/// endpoints that require one). Content-type is not set automatically; add a
/// `--header 'content-type: ...'` when needed.
fn body_arg() -> Arg {
    Arg::new("body")
        .long("body")
        .value_name("TEXT|@FILE|-")
        .action(ArgAction::Set)
        .help("HTTP request body to send verbatim; '--body @file' reads a file, '--body -' reads stdin")
}

/// `--output-body` argument: write the bounded response body verbatim to a
/// file, so the actual bytes of a WAF block page, JS challenge, captive-portal
/// prompt or API error are inspectable without a re-run in curl.
fn output_body_arg() -> Arg {
    Arg::new("output-body")
        .long("output-body")
        .value_name("FILE")
        .action(ArgAction::Set)
        .help("write the bounded response body verbatim to FILE")
}

/// `--max-body-bytes` argument: bound the HTTP response-body read (and the
/// `--output-body` write, when the command defines it). Defaults to the
/// crate's 1 MiB cap. `with_output_body` names whether the command also
/// accepts `--output-body`, so the help text only advertises the coupling
/// where the flag actually exists (diagnose bounds the read but has no
/// `--output-body`; http/http2/http3 have both).
fn max_body_bytes_arg(with_output_body: bool) -> Arg {
    let help = if with_output_body {
        "bound the HTTP response-body read (default 1048576; 0 reads headers only) and any --output-body write"
    } else {
        "bound the HTTP response-body read (default 1048576; 0 reads headers only)"
    };
    Arg::new("max-body-bytes")
        .long("max-body-bytes")
        .value_name("BYTES")
        .value_parser(clap::value_parser!(u64))
        .default_value("1048576")
        .help(help)
}

/// `--csv` argument for `diagnose`: emit per-diagnosis rows in CSV.
///
/// `--json` (global) and `--csv` conflict at parse (exit 2), on the same
/// channel as every other contradictory-flag pair (`--ipv4`+`--ipv6`,
/// `--plain`+`--insecure`): asking for two output formats is the same
/// caller-mistake class, and the runtime guard it used to exercise (exit 1)
/// is gone.
fn csv_arg() -> Arg {
    Arg::new("csv")
        .long("csv")
        .action(ArgAction::SetTrue)
        // The post-subcommand position (`dns host --json --csv`) is rejected
        // here at parse; the global `--json` given *before* the subcommand
        // name resolves outside the subcommand match, so that position is
        // caught by [`ensure_json_csv_not_both`] in the handlers instead.
        .conflicts_with("json")
        .help("output the results as CSV rows instead of human text")
}

/// `--json` (global) may precede the subcommand name (`ip-tools --json dns
/// host --csv`), where clap evaluates the subcommand-local `--csv` conflict
/// only against the subcommand match and the render chain would silently
/// honor CSV and drop the requested JSON (exit 0 — a false green). A
/// global-side `conflicts_with` cannot be declared (clap's build validation
/// rejects a name that exists only in subcommands), so the handlers re-check
/// with clap's own `ArgumentConflict` error: both flag positions then fail
/// identically to the parse conflict (exit 2, the same message formatting).
pub fn ensure_json_csv_not_both(sub_m: &ArgMatches) -> Result<(), clap::Error> {
    if sub_m.get_flag("json") && sub_m.get_flag("csv") {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "the argument '--json' cannot be used with '--csv'",
        ));
    }
    Ok(())
}

/// `--reverse` argument for `diagnose`: include reverse-DNS (PTR) evidence
/// for an IP-literal target in the DNS stack, so the hostname rDNS maps to it
/// surfaces alongside the forward records.
fn reverse_arg() -> Arg {
    Arg::new("reverse")
        .long("reverse")
        .action(ArgAction::SetTrue)
        .help("add reverse-DNS (PTR) evidence for an IP-literal target")
}

/// Shared `--insecure` argument (skip TLS/QUIC certificate validation).
fn insecure_arg() -> Arg {
    Arg::new("insecure")
        .long("insecure")
        .action(ArgAction::SetTrue)
        .help("skip TLS/QUIC certificate validation (e.g. for self-signed or private-PKI endpoints)")
}

/// `--plain`: probe cleartext HTTP (no TLS handshake). Mutually exclusive
/// with `--tls-version`; `--insecure` is accepted with `--plain` only when an
/// encrypted `--doh`/`--dot` resolver is configured (the handler rejects the
/// no-op combination).
fn plain_arg() -> Arg {
    Arg::new("plain")
        .long("plain")
        .action(ArgAction::SetTrue)
        .conflicts_with("tls-version")
        .help("probe cleartext HTTP (no TLS handshake; default port 80 when no port is given)")
}

/// `--fail-on <SEVERITY>` for `diagnose`: exit non-zero only when a diagnosis
/// at or above the requested severity is present. Complements `--strict`,
/// which fails on every non-`Healthy` diagnosis (including Low findings such
/// as a host that simply does not serve QUIC).
fn fail_on_arg() -> Arg {
    Arg::new("fail-on")
        .long("fail-on")
        .value_name("SEVERITY")
        .value_parser(["low", "medium", "high"])
        .conflicts_with("strict")
        .help("exit non-zero when any non-Healthy diagnosis is at least this severity (low, medium or high); cannot be combined with --strict")
}

/// `--strict` argument (exit non-zero when the run found failures).
///
/// Per subcommand's meaning: a failed address probe, a failed DNS lookup,
/// a lost route hop, or any non-`Healthy` diagnosis. Observations are still
/// rendered in full; only the exit status becomes non-zero.
fn strict_arg() -> Arg {
    Arg::new("strict")
        .long("strict")
        .action(ArgAction::SetTrue)
        .help("exit non-zero when the run found failures (probes, lookups, lost hops, diagnoses); for scripting/CI")
}

/// `--expect-status SPEC` argument: assert the response status of every
/// probed address (an exact code like `200` or a class like `2xx`).
fn expect_status_arg() -> Arg {
    Arg::new("expect-status")
        .long("expect-status")
        .value_name("SPEC")
        .value_parser(status_spec_arg)
        .help("assert that every probed response has this status (e.g. 200) or status class (e.g. 2xx); the run exits non-zero when any response violates it")
}

/// `--expect-contains NEEDLE` argument: assert a substring of every probed
/// response body (checked against the bounded snippet).
fn expect_contains_arg() -> Arg {
    Arg::new("expect-contains")
        .long("expect-contains")
        .value_name("NEEDLE")
        .help("assert that every probed response body contains this text (checked against the bounded snippet); the run exits non-zero when any response violates it")
}

/// `--expect-status SPEC` argument on the repeated probe: assert that every
/// observed HTTP status across the `--count` attempts is within the accepted
/// set (an exact code like `200` or a class like `2xx`). Unlike the
/// single-shot variant, this gates the aggregate status *distribution* — the
/// repeat probes surface status flapping (`200` on most attempts, `503`
/// occasionally), which a single response could never reveal.
fn expect_status_repeat_arg() -> Arg {
    Arg::new("expect-status")
        .long("expect-status")
        .value_name("SPEC")
        .value_parser(status_spec_arg)
        .help("assert that every observed HTTP status across the repeated attempts is in this set (e.g. 200) or class (e.g. 2xx); the run exits non-zero when any address violates it (--protocol http/http2/http3)")
}

/// `--expect-rate RATE` argument (repeated probe only): assert the minimum
/// aggregate success rate over the `--count` attempts. Accepts a fraction
/// (`0.97`, `1`) or a percent (`97%`); a zero threshold is rejected as a
/// caller mistake that would make every run pass vacuously.
fn expect_rate_arg() -> Arg {
    Arg::new("expect-rate")
        .long("expect-rate")
        .value_name("RATE")
        .value_parser(rate_spec_arg)
        .help("assert that the aggregate success rate over the repeated attempts meets this threshold (e.g. 0.97, 1, or 97%); the run exits non-zero when any address falls below it")
}

/// `--ipv4` argument for `dns`: query A records only (the AAAA-side twin of
/// `--ipv6`, mirroring the address-family pair every probe command offers).
fn dns_ipv4_arg() -> Arg {
    Arg::new("ipv4")
        .long("ipv4")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv6")
        .help("query A records only (default: both A and AAAA)")
}

/// `--ipv6` argument for `dns`: query AAAA records only (default: both A and AAAA).
fn dns_ipv6_arg() -> Arg {
    Arg::new("ipv6")
        .long("ipv6")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv4")
        .help("query AAAA records only (default: both A and AAAA)")
}

/// `--record-type` argument for `dns`: query a single specific record type.
fn dns_record_type_arg() -> Arg {
    Arg::new("record-type")
        .long("record-type")
        .value_name("TYPE")
        .value_parser(record_type_arg)
        .conflicts_with("ipv4")
        .conflicts_with("ipv6")
        .help("query a single record type (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, PTR); default both A and AAAA")
}

fn record_type_arg(s: &str) -> Result<String, String> {
    if dns::parse_record_type(s).is_some() {
        Ok(s.to_string())
    } else {
        Err(format!(
            "unsupported record type {s:?} (try A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV or PTR)"
        ))
    }
}

fn positional_target(help: &'static str) -> Arg {
    Arg::new("target").required(true).value_name("TARGET").help(help)
}

/// A per-observation expectation checker: returns the violation reason, or
/// `None` when the observation satisfies the asserted `--expect-*` shape
/// (bytes are used only after the concurrent sweep has finished, so it just
/// needs to tolerate being held across the await points).
type ExpectCheck<O> = Box<dyn Fn(&O) -> Option<String> + Send + Sync>;

/// A parsed `--expect-status` spec: either an exact HTTP status code (`200`)
/// or a status class (`2xx`) that every status in that class matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusSpec {
    /// An exact status code, e.g. `200`.
    Exact(u16),
    /// A status class, e.g. `2xx` — the hundreds digit (100..=599 / 100).
    Class(u16),
}

impl StatusSpec {
    const fn matches(self, status: u16) -> bool {
        match self {
            Self::Exact(code) => code == status,
            Self::Class(hundred) => status / 100 == hundred,
        }
    }

    /// The spec as the user wrote it, for violation messages (`200` / `2xx`).
    fn describes(self) -> String {
        match self {
            Self::Exact(code) => code.to_string(),
            Self::Class(hundred) => format!("{hundred}xx"),
        }
    }
}

/// The user-asserted response expectations of a run (`--expect-status` /
/// `--expect-contains`), parsed from the subcommand.
#[derive(Clone, Debug, Default)]
struct Expectation {
    status: Option<StatusSpec>,
    contains: Option<String>,
}

impl Expectation {
    /// The reason this observation violates the asserted expectations, or
    /// `None` when it satisfies them all. A probe that failed to complete
    /// carries no response to assert on, so it can never satisfy a
    /// `--expect-*` — that is itself the violation.
    fn violation(
        &self,
        destination: &std::net::SocketAddr,
        status: Option<u16>,
        body: Option<&str>,
        body_bytes: Option<u64>,
        failed: bool,
    ) -> Option<String> {
        if failed {
            return Some(format!(
                "{destination}: probe failed to complete (no response to assert on)"
            ));
        }
        let mut reasons = Vec::new();
        if let Some(spec) = &self.status {
            match status {
                Some(code) if spec.matches(code) => {}
                Some(code) => reasons.push(format!("status {code} (expected {})", spec.describes())),
                None => reasons.push(format!("no status observed (expected {})", spec.describes())),
            }
        }
        if let Some(needle) = &self.contains {
            let found = body.is_some_and(|b| b.contains(needle.as_str()));
            if !found {
                let shown = body.map_or_else(|| "none".to_string(), escape_control_chars);
                let mut reason = format!("body missing {needle:?} (snippet {shown})");
                // The needle is matched against the captured snippet (up to
                // 1 KiB, or less when the body-read cap is lower), so a
                // "missing" needle on a truncated body only means "not in the
                // snippet". The snippet's trailing ellipsis also catches a
                // capped body smaller than 1 KiB.
                let snippet_truncated =
                    body_bytes.is_some_and(|n| n > SNIPPET_BODY_BYTES) || body.is_some_and(|b| b.ends_with('…'));
                if snippet_truncated {
                    reason.push_str(" (the needle may lie beyond the captured body snippet)");
                }
                reasons.push(reason);
            }
        }
        if reasons.is_empty() {
            None
        } else {
            Some(format!("{destination}: {}", reasons.join(", ")))
        }
    }
}

/// Parse the `--expect-status` / `--expect-contains` args of an HTTP-family
/// subcommand into an [`Expectation`]. Returns `Ok(None)` when neither flag is
/// present (a no-op run), and a clear error for malformed specs so an
/// operator catches a typo at the CLI instead of a silently vacuously-passing
/// or always-failing check.
fn parse_expectation(sub_m: &ArgMatches) -> Result<Option<Expectation>, String> {
    let status = match sub_m.try_get_one::<String>("expect-status").ok().flatten() {
        Some(spec) => Some(parse_status_spec(spec)?),
        None => None,
    };
    let contains = match sub_m.try_get_one::<String>("expect-contains").ok().flatten() {
        Some(needle) if needle.is_empty() => {
            return Err("--expect-contains cannot be an empty string (an empty needle matches every body)".into());
        }
        Some(needle) => Some(needle.clone()),
        None => None,
    };
    if status.is_none() && contains.is_none() {
        Ok(None)
    } else {
        Ok(Some(Expectation { status, contains }))
    }
}

/// Parse a single `--expect-status` spec: `200` (exact) or `2xx` (class).
fn parse_status_spec(spec: &str) -> Result<StatusSpec, String> {
    let s = spec.trim();
    let decimal = |part: &str| -> Option<u16> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse::<u16>().ok()
    };
    if let Some(class) = s.strip_suffix("xx") {
        let hundred = decimal(class).ok_or_else(|| {
            format!("invalid --expect-status '{spec}': expected an exact code like 200 or a class like 2xx")
        })?;
        if !(1..=5).contains(&hundred) {
            return Err(format!("invalid --expect-status '{spec}': status classes run 1xx..5xx"));
        }
        return Ok(StatusSpec::Class(hundred));
    }
    let code = decimal(s).ok_or_else(|| {
        format!("invalid --expect-status '{spec}': expected an exact code like 200 or a class like 2xx")
    })?;
    if !(100..=599).contains(&code) {
        return Err(format!("invalid --expect-status '{spec}': status codes run 100..599"));
    }
    Ok(StatusSpec::Exact(code))
}

fn dispatch(app_m: &ArgMatches) -> ExitCode {
    // Decide once whether the human output is colored: only when stdout is a
    // terminal, with `NO_COLOR` unset and without the `--no-color` flag (see
    // [`Style::auto`]). `get`/`list` print bare values and stay uncolored.
    let style = Style::auto(app_m.get_flag("no-color"));
    match app_m.subcommand() {
        Some(("get", sub_m)) => handle_get(sub_m),
        Some(("list", sub_m)) => handle_list(sub_m),
        Some(("completions", sub_m)) => handle_completions(sub_m),
        Some((name @ ("dns" | "tcp" | "tls" | "http" | "http2" | "http3" | "probe" | "route" | "diagnose"), sub_m)) => {
            run_tokio(name, sub_m, style)
        }
        _ => {
            eprintln!("Error: unknown subcommand");
            ExitCode::FAILURE
        }
    }
}

/// Build a Tokio runtime and run the given async subcommand handler.
fn run_tokio(name: &str, sub_m: &ArgMatches, style: Style) -> ExitCode {
    // Reject --json/--csv before any handler reads stdin or validates
    // subcommand-specific input, so the conflict always takes the same exit-2
    // path regardless of which flags are malformed.
    if let Err(e) = ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: failed to start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match name {
        "dns" => rt.block_on(dns::run_dns(sub_m, style)),
        "tcp" => rt.block_on(tcp::run_tcp(sub_m, style)),
        "tls" => rt.block_on(tls::run_tls(sub_m, style)),
        "http" => rt.block_on(http::run_http(sub_m, style)),
        "http2" => rt.block_on(http2::run_http2(sub_m, style)),
        "http3" => rt.block_on(http3::run_http3(sub_m, style)),
        "probe" => rt.block_on(probe::run_probe(sub_m, style)),
        "route" => rt.block_on(route::run_route(sub_m, style)),
        "diagnose" => rt.block_on(diagnose::run_diagnose(sub_m, style)),
        _ => unreachable!(),
    }
}

/// Shared pipeline for the per-address probe subcommands (`tcp`, `tls`,
/// `http`, `http2`, `http3`, `probe`): parse the target, resolve its
/// addresses, probe each in parallel (bounded by `--concurrency`), then emit
/// sorted human or JSON output.
///
/// `probe` is invoked once per destination with `(host, destination,
/// timeout)`; subcommand-specific state (e.g. `--method`, `--count`) is
/// captured by the caller's closure.
/// A whole-sweep CSV renderer (host + per-destination results); only `probe`
/// supplies one.
type CsvRenderer<O> = fn(&[(String, Vec<O>)]) -> String;

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)] // one small per-concern callback (render/sort/failed/csv/expect/probe)
pub async fn run_probe_flow<O, Fut>(
    sub_m: &ArgMatches,
    style: Style,
    render: fn(&Style, &[O]) -> String,
    sort_key: fn(&O) -> SocketAddr,
    failed: fn(&O) -> bool,
    csv_render: Option<CsvRenderer<O>>,
    expect: Option<ExpectCheck<O>>,
    probe: impl Fn(String, SocketAddr, Duration) -> Fut + Send + Sync + Clone + 'static,
) -> ExitCode
where
    O: Sized + serde::Serialize + Send + 'static,
    Fut: Future<Output = O> + Send + 'static,
{
    // Per-target sweep result tagged with its input index so a concurrent
    // sweep can be re-sorted back to the caller's target order.
    type IndexedTarget<O> = (usize, Option<(String, Vec<O>)>);
    // Per-target resolution result (phase 1 of the two-phase sweep): the
    // destination index, the probe addresses (or `None` when the target
    // produced no address: unresolvable or emptied by the family scope), and
    // any configured resolver failures that must be surfaced to the operator.
    type ResolvedTarget = (usize, Option<(String, Vec<SocketAddr>)>, Vec<String>);

    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    // `--json` before the subcommand name escapes the clap conflict (the
    // global is matched at the top level); reject that position identically.
    if let Err(e) = ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
    let strict = sub_m.get_flag("strict");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");
    let concurrency = *sub_m.get_one::<usize>("concurrency").expect("concurrency has default");
    note_concurrency_cap(sub_m);
    let timeout = Duration::from_millis(timeout_ms);
    // `--ipv4`/`--ipv6` restrict a sweep to one address family; with neither,
    // every resolved address is probed (the default).
    let ipv4_only = sub_m.get_flag("ipv4");
    let ipv6_only = sub_m.get_flag("ipv6");

    let servers = match parse_custom_servers(sub_m) {
        Ok(v) => v,
        Err(e) => return usage_error(e),
    };
    // `--doh`/`--dot` endpoints resolve the target through an encrypted
    // resolver (parity with `dns`/`diagnose`); the per-address probe commands
    // that have `--insecure` pass it through so IP-literal endpoints validate.
    let doh_endpoints: Vec<String> = sub_m
        .get_many::<String>("doh")
        .map_or_default(|vals| vals.cloned().collect());
    let dot_eps: Vec<String> = sub_m
        .get_many::<String>("dot")
        .map_or_default(|vals| vals.cloned().collect());
    let insecure = sub_m
        .try_get_one::<bool>("insecure")
        .ok()
        .flatten()
        .copied()
        .unwrap_or_default();
    let plain = sub_m
        .try_get_one::<bool>("plain")
        .ok()
        .flatten()
        .copied()
        .unwrap_or_default();
    if plain && insecure && doh_endpoints.is_empty() && dot_eps.is_empty() {
        eprintln!(
            "Error: --plain cannot be combined with --insecure unless --doh or --dot is configured (--insecure then only skips the encrypted resolver's certificate check)"
        );
        return ExitCode::from(2);
    }
    // A `--sni` override presents a chosen hostname as SNI (and HTTP `Host`)
    // instead of each target's host, applied to every target in a sweep.
    let sni = sub_m.try_get_one::<String>("sni").ok().flatten().cloned();

    let default_port = if plain { DEFAULT_PLAIN_HTTP_PORT } else { DEFAULT_PORT };
    let targets = match parse_targets_with_port(sub_m, default_port) {
        Ok(t) => t,
        Err(e) => return usage_error(e),
    };
    let single = targets.len() == 1;
    // An IP-literal target is probed directly — no resolver is consulted —
    // but an operator may have configured one (`--server`/`--doh`/`--dot`).
    // Say so once (mirroring `dns`'s literal note) rather than silently
    // letting an encrypted-resolver health check believe its resolver was in
    // play for a literal it never sent anywhere.
    if (!servers.is_empty() || !doh_endpoints.is_empty() || !dot_eps.is_empty())
        && targets.iter().any(|t| {
            t.host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok()
        })
    {
        eprintln!(
            "Note: --server/--doh/--dot are ignored for an IP-literal target (the address is probed directly, nothing is resolved)"
        );
    }
    // A target list that parsed to zero entries (`@empty-file`, empty stdin,
    // a file of blank/comment lines) is a caller mistake, not a valid sweep:
    // probing nothing would render an empty report and exit `0` — a silent
    // false-pass for a script/CI fleet sweep. Fail fast like `--count 0` and
    // the family-scope-empty case.
    if targets.is_empty() {
        return usage_error("no targets to probe (the target list is empty)");
    }
    // `--output-body` writes one file per probe, so a multi-target sweep would
    // race every host's body onto the same path (last finisher wins, silently).
    // That is a caller mistake, not a meaningful request — reject it up front
    // like the other contradictory flag combinations.
    if let Some(path) = sub_m.try_get_one::<String>("output-body").ok().flatten()
        && targets.len() > 1
    {
        return usage_error(format!(
            "--output-body with {} targets would race all bodies into one file ({path}); use a single target or drop the flag",
            targets.len()
        ));
    }

    // Probe targets concurrently (bounded by `--concurrency`; 1 keeps the
    // per-host sequential behavior), re-sorting back to the given target order
    // so the human/JSON/CSV output stays deterministic across a fleet sweep.
    // A TTY-gated per-host progress counter is shown on stderr while the
    // sweep runs (silent when piped, quieted, or a single target).
    //
    // `--concurrency` is a true bound on concurrent probes. The sweep is two
    // flat phases — resolve every target, then probe every (target, address)
    // pair — drawing from ONE shared semaphore, so a fleet of multi-address
    // targets cannot fan out to concurrency × (addresses per target)
    // simultaneous sockets (a nested-map design would, and could deadlock when
    // the outer task holds a permit waiting on an inner map's fresh one).
    // Build the system/custom resolver set once per sweep: every target can
    // share the same hickory resolver pools instead of re-reading system
    // resolver configuration and rebuilding pools per hostname. Constructed
    // only after all argument/target validation succeeds.
    let dns_client = std::sync::Arc::new(DnsClient::new(&servers, timeout, 1));
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, MAX_CONCURRENCY)));
    let target_count = targets.len();
    let progress = std::sync::Arc::new(Progress::new(target_count, sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    // Phase 1: resolve each target to its (family-filtered) destinations.
    let mut resolved: Vec<ResolvedTarget> =
        parallel_map_with_limit(targets_with_index, limit.clone(), move |(idx, target)| {
            let dns_client = dns_client.clone();
            let doh_endpoints = doh_endpoints.clone();
            let dot_eps = dot_eps.clone();
            let progress = progress_for_tasks.clone();
            async move {
                let result = resolve_for_tcp_servers_detailed_with_client(
                    &target.host,
                    &dns_client,
                    &doh_endpoints,
                    &dot_eps,
                    insecure,
                    timeout,
                )
                .await;
                let (output, warnings) = match result {
                    Ok(resolution) => {
                        let warnings = resolution.warnings;
                        let destinations: Vec<SocketAddr> = resolution
                            .addresses
                            .into_iter()
                            .filter(|ip| match (ipv4_only, ipv6_only) {
                                (true, _) => ip.is_ipv4(),
                                (_, true) => ip.is_ipv6(),
                                _ => true,
                            })
                            .map(|ip| SocketAddr::new(ip, target.port))
                            .collect();
                        // The target resolved, but the --ipv4/--ipv6 scope
                        // emptied its address pool (e.g. `--ipv6` on an
                        // IPv4-only host). Reporting an empty success would
                        // silently exit 0 with zero probes; say so and treat
                        // the target as unresolved instead.
                        if destinations.is_empty() && (ipv4_only || ipv6_only) {
                            let fam = if ipv4_only { "IPv4" } else { "IPv6" };
                            eprintln!(
                                "Error: target {} resolves, but the --ipv4/--ipv6 scope leaves no {fam} addresses to probe",
                                target.host
                            );
                            (None, warnings)
                        } else {
                            (Some((target.host.clone(), destinations)), warnings)
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        (None, Vec::new())
                    }
                };
                progress.step(&target.host);
                (idx, output, warnings)
            }
        })
        .await;
    resolved.sort_by_key(|(idx, _, _)| *idx);
    let resolver_warnings: Vec<String> = resolved
        .iter()
        .flat_map(|(_, _, warnings)| warnings.iter().cloned())
        .collect();
    for warning in &resolver_warnings {
        eprintln!("Warning: {warning}");
    }
    let resolver_failure_count = resolver_warnings.len();
    // `--output-body` is one file per probe, so even a SINGLE target whose
    // name resolves to several destinations (dual-stack `localhost` → ::1 and
    // 127.0.0.1) would race the destinations' bodies onto the one path — the
    // pre-resolution `targets.len() > 1` guard above cannot see that, it only
    // counts targets. Fail fast once the destination count is known and before
    // any probe writes.
    if let Some(path) = sub_m.try_get_one::<String>("output-body").ok().flatten() {
        let dest_count: usize = resolved
            .iter()
            .filter_map(|(_, r, _)| r.as_ref().map(|(_, dests)| dests.len()))
            .sum();
        if dest_count > 1 {
            return usage_error(format!(
                "--output-body with {dest_count} destination address(es) would race all bodies into one file ({path}); use a single destination or drop the flag"
            ));
        }
        // Pre-flight the artifact: an `--output-body` path the probe cannot
        // write (missing directory, no permission) used to surface only as a
        // stderr `Warning:` while the run still exited 0 — a capture-enabled
        // health check silently losing its file with a green exit. Check the
        // path up front without truncating an existing capture: the file is
        // only written once a probe actually produces a body. A mid-write
        // failure (disk full) stays best-effort with the warning above.
        //
        // Only pre-flight when a probe could actually write: with `dest_count
        // == 0` the target failed to resolve (or the `--ipv4/--ipv6` scope
        // emptied its pool) and the run below already fails loudly with "no
        // address to probe" — touching the artifact now would destroy a
        // previous valid capture for a run that never produces a body.
        if dest_count == 1
            && let Err(e) = preflight_output_body(path)
        {
            eprintln!("Error: --output-body cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    // Phase 2: probe every (host, destination) pair, bounded by the same limit.
    //
    // The probe phase is where a sweep actually spends its wall-clock time (a
    // `--count N` repeat against a blackholed address burns N×timeout in
    // silence, and even the per-host resolve counter above freezes once the
    // probes start). Finish the resolve counter's line, then run a second
    // per-destination counter over the probe tasks so a long sweep shows live
    // movement instead of looking hung. TTY-gated exactly like the resolve
    // display (`Progress` writes nothing when piped/quieted/single-task).
    progress.finish();
    let probe_items: Vec<(usize, String, SocketAddr)> = resolved
        .iter()
        .flat_map(|(idx, output, _)| {
            output
                .as_ref()
                .map(|(host, dests)| dests.iter().map(move |d| (*idx, host.clone(), *d)))
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        })
        .collect();
    let probe_tasks = probe_items.len();
    let probe_progress = std::sync::Arc::new(Progress::new(probe_tasks, sub_m.get_flag("no-color")));
    let probe_progress_for_tasks = probe_progress.clone();
    let probed: Vec<(usize, String, SocketAddr, O)> =
        parallel_map_with_limit(probe_items, limit.clone(), move |(idx, host, dest)| {
            let probe = probe.clone();
            let sni = sni.clone();
            let probe_progress = probe_progress_for_tasks.clone();
            let presented = sni.unwrap_or_else(|| host.clone());
            async move {
                let result = probe(presented, dest, timeout).await;
                probe_progress.step(&format!("{host} {dest}"));
                (idx, host, dest, result)
            }
        })
        .await;
    probe_progress.finish();
    // Group per-target results back into the deterministic target order, each
    // destination list sorted as before.
    let mut per_target: Vec<Option<Vec<O>>> = (0..target_count).map(|_| None).collect();
    for (idx, _host, _dest, result) in probed {
        per_target[idx].get_or_insert_with(Vec::new).push(result);
    }
    let mut indexed: Vec<IndexedTarget<O>> = Vec::with_capacity(probe_tasks);
    for (idx, output, _) in resolved {
        match output {
            Some((target_host, _)) => {
                let mut results = per_target[idx].take().unwrap_or_default();
                results.sort_by_key(sort_key);
                indexed.push((idx, Some((target_host, results))));
            }
            None => indexed.push((idx, None)),
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let mut per_target: Vec<(String, Vec<O>)> = Vec::with_capacity(indexed.len());
    let mut unresolved = 0usize;
    for (_, result) in indexed {
        match result {
            Some(rt) => per_target.push(rt),
            None => unresolved += 1,
        }
    }

    let out_ok = if csv {
        if let Some(renderer) = csv_render {
            print_stdout(&renderer(&per_target))
        } else {
            return usage_error("--csv is not supported for this subcommand");
        }
    } else if json {
        if single {
            if let Some((_, results)) = per_target.first() {
                print_stdout(&format!("{}\n", to_json(results)))
            } else {
                true
            }
        } else {
            let items: Vec<serde_json::Value> = per_target
                .iter()
                .map(|(host, results)| serde_json::json!({ "target": host, "results": results }))
                .collect();
            print_stdout(&format!("{}\n", to_json(&items)))
        }
    } else {
        let mut text = String::new();
        for (host, results) in &per_target {
            // In a sweep, label each target block so per-host results are
            // unambiguous (the observations themselves only name destinations).
            if !single {
                use std::fmt::Write as _;
                let _ = writeln!(text, "{host}:");
            }
            text.push_str(&render(&style, results));
        }
        print_stdout(&text)
    };
    if !out_ok {
        // The report could not be delivered (e.g. a full disk): the run
        // completed but its result was lost, so this is failure, not success.
        return ExitCode::FAILURE;
    }

    if unresolved > 0 {
        eprintln!(
            "Error: {unresolved} target(s) produced no address to probe (unresolvable, or emptied by the --ipv4/--ipv6 scope)"
        );
        return ExitCode::FAILURE;
    }
    // `--expect-status`/`--expect-contains`: an asserted response shape is a
    // verdict on the whole run, independent of `--strict` (which only gates
    // probes that failed to complete). Each violating observation is named on
    // stderr; the full report above stays on stdout untouched.
    if let Some(check) = &expect {
        let mut violated = false;
        for (_, results) in &per_target {
            for o in results {
                if let Some(reason) = check(o) {
                    eprintln!("expectation violated: {reason}");
                    violated = true;
                }
            }
        }
        if violated {
            return ExitCode::FAILURE;
        }
    }
    // `--strict`: a failed probe is an observation, not an error, but for
    // scripting/CI a caller often wants a non-zero exit when any address
    // could not be reached. Output above is still rendered in full either way.
    if strict {
        let failed_count: usize = per_target
            .iter()
            .flat_map(|(_, results)| results.iter().filter(|o| failed(o)))
            .count();
        let strict_failed = if failed_count > 0 {
            eprintln!("Error: {failed_count} probe(s) failed to complete (--strict)");
            true
        } else {
            false
        };
        let resolver_failed = if resolver_failure_count > 0 {
            eprintln!("Error: {resolver_failure_count} configured resolver lookup(s) failed (--strict)");
            true
        } else {
            false
        };
        if strict_failed || resolver_failed {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn handle_get(sub_m: &ArgMatches) -> ExitCode {
    let json = sub_m.get_flag("json");
    match get_local_ip() {
        Ok(ip) => {
            let out_ok = if json {
                print_stdout(&format!("{}\n", to_json(&IpOutput { ip })))
            } else {
                print_stdout(&format!("{ip}\n"))
            };
            if out_ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn handle_list(sub_m: &ArgMatches) -> ExitCode {
    let json = sub_m.get_flag("json");
    match list_net_ifs() {
        Ok(net_ifs) => {
            let out_ok = if json {
                let interfaces: Vec<InterfaceOutput> = net_ifs
                    .iter()
                    .map(|(name, ip)| InterfaceOutput {
                        name: name.clone(),
                        ip: *ip,
                    })
                    .collect();
                print_stdout(&format!("{}\n", to_json(&interfaces)))
            } else {
                use std::fmt::Write as _;
                let mut text = String::new();
                for (name, ip) in &net_ifs {
                    let _ = writeln!(text, "{name}: {ip}");
                }
                print_stdout(&text)
            };
            if out_ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Print a stderr `Note:` when `--concurrency` exceeds the [`MAX_CONCURRENCY`]
/// cap, so an operator who asked for parallelism 1000 is told the run actually
/// uses 256 instead of discovering the clamp from a slower-than-expected
/// sweep. Reads the value from `sub_m`; silent when the flag is absent or
/// within the cap.
pub fn note_concurrency_cap(sub_m: &ArgMatches) {
    if let Some(concurrency) = sub_m.get_one::<usize>("concurrency")
        && *concurrency > MAX_CONCURRENCY
    {
        eprintln!(
            "Note: --concurrency {concurrency} is capped at {MAX_CONCURRENCY} (a hard bound against socket exhaustion)"
        );
    }
}

/// Apply `f` to `items` concurrently, bounded by `concurrency` (capped at
/// [`MAX_CONCURRENCY`]).
///
/// A task that panics is reported on stderr and dropped: for a diagnostics
/// tool, silently missing an address would make the report look complete when
/// it is not. Well-behaved probe closures capture failures into observations,
/// so this only fires on programming errors.
pub async fn parallel_map<I, T, F, Fut>(items: Vec<I>, concurrency: usize, f: F) -> Vec<T>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    parallel_map_with_limit(items, shared_semaphore(concurrency), f).await
}

/// A [`Semaphore`] permitting `concurrency` concurrent jobs, clamped to
/// `1..=MAX_CONCURRENCY` like [`parallel_map`]. Callers that run probe work
/// from several `parallel_map` sites over the same sweep share **one** such
/// semaphore through [`parallel_map_with_limit`], so `--concurrency N` is a
/// true bound on concurrent probes rather than a per-site level (which would
/// let a fleet sweep fan out to `N × sites` simultaneous sockets).
#[must_use]
pub fn shared_semaphore(concurrency: usize) -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, MAX_CONCURRENCY)))
}

/// Apply `f` to `items` concurrently, bounded by a caller-provided [`Semaphore`]
/// instead of a fresh one. This is the concurrency primitive the probe sweep
/// and the `diagnose` pipeline share across their two levels: the outer
/// `parallel_map` bounds how many *targets* run at once, and every inner
/// per-address `parallel_map` draws from this *same* limit — so
/// `--concurrency N` is a true bound on concurrent probes, not a per-nesting
/// level bound that would let a fleet sweep fan out to N × (addresses per
/// target) simultaneous sockets.
pub async fn parallel_map_with_limit<I, T, F, Fut>(
    items: Vec<I>,
    limit: std::sync::Arc<tokio::sync::Semaphore>,
    f: F,
) -> Vec<T>
where
    I: Send + 'static,
    T: Send + 'static,
    F: Fn(I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let f = std::sync::Arc::new(f);
    let mut tasks = tokio::task::JoinSet::new();
    for item in items {
        let permit = limit.clone().acquire_owned().await.expect("semaphore not closed");
        let f = std::sync::Arc::clone(&f);
        tasks.spawn(async move {
            let result = f(item).await;
            drop(permit);
            result
        });
    }
    let mut out = Vec::with_capacity(tasks.len());
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(value) => out.push(value),
            Err(err) => eprintln!("Error: a parallel probe task failed and its result was dropped: {err}"),
        }
    }
    out
}

/// Result of resolving one target, including failures from explicitly
/// configured resolvers (`--server`/`--doh`/`--dot`) that did not answer even
/// though another resolver supplied addresses.
struct TargetResolution {
    addresses: Vec<IpAddr>,
    warnings: Vec<String>,
}

/// Record one DNS observation: collect addresses from successes, and track
/// whether each explicitly configured resolver ever succeeded. The system
/// resolver is not warned about when a custom resolver supplies an internal
/// name the system resolver cannot see (that is normal split-horizon DNS).
fn record_resolution_observation(
    obs: &DnsObservation,
    addrs: &mut Vec<IpAddr>,
    explicit: &mut std::collections::BTreeMap<(String, String), (bool, Option<String>)>,
) {
    let explicit_resolver = !matches!(&obs.resolver, ResolverKind::System);
    let key = (obs.resolver.label(), obs.record_type.to_string());
    if let Some(error) = &obs.error {
        if explicit_resolver {
            let entry = explicit.entry(key).or_insert((false, None));
            if entry.1.is_none() {
                entry.1 = Some(error.message.clone());
            }
        }
    } else {
        // NODATA is a successful empty answer (records empty): it never
        // marks a resolver as healthy/failed for another record type and
        // must not trigger a warning on its own.
        if explicit_resolver && !obs.records.is_empty() {
            explicit.entry(key).or_insert((false, None)).0 = true;
        }
        addrs.extend(obs.records.iter().filter_map(DnsRecord::address));
    }
}

/// Resolve `host` for every requested record type against the system/custom
/// resolver client plus all `--doh`/`--dot` endpoints. Independent lookups run
/// concurrently, but observations are returned in the historical deterministic
/// order: per record type, then system/custom, `DoH` endpoint order, `DoT`
/// endpoint order.
pub async fn resolve_dns_sources(
    client: &std::sync::Arc<DnsClient>,
    host: &str,
    record_types: &[DnsRecordType],
    doh_endpoints: &[String],
    dot_eps: &[String],
    timeout: Duration,
    insecure: bool,
) -> Vec<DnsObservation> {
    let slots = record_types.len() * (1 + doh_endpoints.len() + dot_eps.len());
    if slots == 0 {
        return Vec::new();
    }
    let host_owned = host.to_owned();
    let mut tasks = tokio::task::JoinSet::new();
    let mut slot = 0usize;
    for &record_type in record_types {
        let current = slot;
        slot += 1;
        let client = std::sync::Arc::clone(client);
        let task_host = host_owned.clone();
        tasks.spawn(async move { (current, client.resolve(&task_host, record_type).await) });

        for endpoint in doh_endpoints {
            let current = slot;
            slot += 1;
            let endpoint = endpoint.clone();
            let task_host = host_owned.clone();
            tasks.spawn(async move {
                (
                    current,
                    vec![ip_tools::dns::doh_query(&endpoint, &task_host, record_type, timeout, insecure).await],
                )
            });
        }
        for endpoint in dot_eps {
            let current = slot;
            slot += 1;
            let endpoint = endpoint.clone();
            let task_host = host_owned.clone();
            tasks.spawn(async move {
                (
                    current,
                    vec![ip_tools::dns::dot_query(&endpoint, &task_host, record_type, timeout, insecure).await],
                )
            });
        }
    }
    let mut ordered: Vec<Vec<DnsObservation>> = vec![Vec::new(); slots];
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((current, observations)) => ordered[current] = observations,
            Err(error) => eprintln!("Error: DNS resolution task failed and its result was dropped: {error}"),
        }
    }
    ordered.into_iter().flatten().collect()
}

/// Resolve a hostname using a prebuilt [`DnsClient`] plus any explicit
/// `--doh`/`--dot` endpoints, retaining warnings for configured resolvers that
/// failed while another source answered. Bracket-form IPv6 literals are
/// recognized before any resolver call.
async fn resolve_for_tcp_servers_detailed_with_client(
    host: &str,
    client: &std::sync::Arc<DnsClient>,
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<TargetResolution, String> {
    // Bracket-form IPv6 literals (`[::1]`, as parsed from `[::1]:443`) must be
    // recognized as literals here, not sent to a resolver.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(TargetResolution {
            addresses: vec![ip],
            warnings: Vec::new(),
        });
    }
    let observations = resolve_dns_sources(
        client,
        host,
        &[DnsRecordType::A, DnsRecordType::Aaaa],
        doh_endpoints,
        dot_eps,
        timeout,
        insecure,
    )
    .await;
    let mut addrs = Vec::new();
    let mut explicit: std::collections::BTreeMap<(String, String), (bool, Option<String>)> =
        std::collections::BTreeMap::new();
    for obs in &observations {
        record_resolution_observation(obs, &mut addrs, &mut explicit);
    }
    let warnings: Vec<String> = explicit
        .into_iter()
        .filter_map(|((label, _record_type), (had_success, error))| {
            (!had_success)
                .then_some(error)
                .flatten()
                .map(|error| format!("resolver {label} failed for {host}: {error}"))
        })
        .collect();
    // De-duplicate while preserving order.
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(*a));
    if addrs.is_empty() {
        let detail = if warnings.is_empty() {
            String::new()
        } else {
            format!(" ({})", warnings.join("; "))
        };
        return Err(format!(
            "hostname {host} did not resolve to any address via the configured resolvers{detail}"
        ));
    }
    Ok(TargetResolution {
        addresses: addrs,
        warnings,
    })
}

/// Resolve a hostname to its addresses via the system resolver plus any
/// explicit `--server` and `--doh`/`--dot` resolvers (A + AAAA,
/// de-duplicated, order-preserving), retaining warnings for configured
/// resolvers that failed while another source answered. `insecure` is passed
/// through to the encrypted (`--doh`/`--dot`) resolvers so IP-literal
/// endpoints validate.
async fn resolve_for_tcp_servers_detailed(
    host: &str,
    servers: &[SocketAddr],
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<TargetResolution, String> {
    let client = std::sync::Arc::new(DnsClient::new(servers, timeout, 1));
    resolve_for_tcp_servers_detailed_with_client(host, &client, doh_endpoints, dot_eps, insecure, timeout).await
}

/// Resolve a hostname to its addresses via the system resolver plus any
/// explicit `--server` and `--doh`/`--dot` resolvers (A + AAAA,
/// de-duplicated, order-preserving). `insecure` is passed through to the
/// encrypted (`--doh`/`--dot`) resolvers so IP-literal endpoints validate.
///
/// If `host` is already an IP literal, it is used directly. `timeout` bounds
/// each individual lookup so a slow resolver cannot outlive the probe.
pub async fn resolve_for_tcp_servers(
    host: &str,
    servers: &[SocketAddr],
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    resolve_for_tcp_servers_detailed(host, servers, doh_endpoints, dot_eps, insecure, timeout)
        .await
        .map(|resolution| resolution.addresses)
}

/// Verify that `path` can be written without altering an existing file.
///
/// An existing path is opened write-only with no truncate; a missing path is
/// created and immediately removed (proving the parent directory and filename
/// are writable while leaving no empty artifact behind if the probe fails
/// before producing a body).
fn preflight_output_body(path: &str) -> std::io::Result<()> {
    let path = std::path::Path::new(path);
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
            drop(file);
            std::fs::remove_file(path)
        }
        Err(e) => Err(e),
    }
}

/// Parse repeatable `--server` values as DNS server socket addresses.
pub fn parse_custom_servers(sub_m: &ArgMatches) -> Result<Vec<SocketAddr>, String> {
    let mut servers = Vec::new();
    if let Some(values) = sub_m.get_many::<String>("server") {
        for raw in values {
            let parsed = if let Ok(addr) = raw.parse::<SocketAddr>() {
                addr
            } else if let Ok(ip) = raw.parse::<IpAddr>() {
                SocketAddr::new(ip, 53)
            } else {
                return Err(format!("invalid DNS server {raw:?}; expected IP or IP:port"));
            };
            if parsed.port() == 0 {
                return Err(format!("invalid DNS server {raw:?}; port must be in 1..=65535"));
            }
            servers.push(parsed);
        }
    }
    Ok(servers)
}

/// Quote a value for a CSV field per RFC 4180: quote when it contains a
/// comma, quote, CR or LF, doubling embedded quotes. The CR case matters
/// because Excel and Python's csv (unlike a naive line-splitter) treat a bare
/// `\r` as a record terminator even when the field is not quoted — a
/// server-controlled body snippet carrying a bare CR would otherwise split the
/// row into two records.
///
/// Other control characters (ESC, TAB, NUL, C1, ...) are escaped to visible
/// escapes so a hostile response body or header cannot inject ANSI sequences
/// or corrupt a terminal when the CSV is viewed directly. CR/LF remain quoted
/// verbatim because RFC 4180 allows multi-line cells. A text cell beginning
/// with a spreadsheet formula sigil (`=`, `+`, `-`, `@`) is neutralized with
/// a leading apostrophe so server-controlled bodies/headers cannot execute as
/// formulas when the CSV is opened in Excel/Calc/Sheets.
pub fn csv_field(value: &str) -> String {
    use std::fmt::Write as _;
    let mut cleaned = String::with_capacity(value.len() + 1);
    if value.chars().next().is_some_and(|c| matches!(c, '=' | '+' | '-' | '@')) {
        cleaned.push('\'');
    }
    let mut needs_quote = false;
    for ch in value.chars() {
        match ch {
            ',' | '"' | '\r' | '\n' => {
                needs_quote = true;
                cleaned.push(ch);
            }
            '\x1b' => cleaned.push_str("\\x1b"),
            '\t' => cleaned.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(cleaned, "\\x{:02x}", u32::from(c));
            }
            c => cleaned.push(c),
        }
    }
    if needs_quote {
        format!("\"{}\"", cleaned.replace('"', "\"\""))
    } else {
        cleaned
    }
}

/// Whether `name` is a valid HTTP header name (RFC 7230 `token`).
fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Parse one `NAME:VALUE` header line into a (name, value) pair.
///
/// A malformed header is a caller mistake and fails fast here — before any
/// probe spins up — rather than surfacing per-address as an HTTP-protocol
/// observation. A name must be a valid HTTP token (a space or a `:` makes it
/// invalid) and a value must contain no control character (which the wire
/// would reject anyway).
fn parse_header_line(line: &str) -> Result<(String, String), String> {
    let Some((name, value)) = line.split_once(':') else {
        return Err(format!(
            "invalid header {line:?}; expected NAME:VALUE, e.g. --header 'authorization: Bearer abc'"
        ));
    };
    let name = name.trim();
    let value = value.trim();
    if !valid_header_name(name) {
        return Err(format!(
            "invalid header {line:?}: the name must be a valid HTTP token (e.g. 'authorization', not 'foo bar')"
        ));
    }
    // Control characters are rejected at the boundary (HTAB is a legal field
    // vchar); the wire would refuse the same value mid-probe otherwise.
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(format!(
            "invalid header {line:?}: the value contains a control character"
        ));
    }
    if !value.is_ascii() {
        return Err(format!(
            "invalid header {line:?}: the value must be ASCII (HTTP/2 field values are visible ASCII or HTAB)"
        ));
    }
    Ok((name.to_string(), value.to_string()))
}

/// Append every non-empty header line of `text` (from a file or stdin) to
/// `headers`, failing on a malformed line.
fn push_header_lines(headers: &mut Vec<(String, String)>, text: &str, source: &str) -> Result<(), String> {
    for line in text.lines() {
        let line = line.trim();
        if !line.is_empty() {
            headers.push(parse_header_line(line).map_err(|e| format!("{e} (from {source})"))?);
        }
    }
    Ok(())
}

/// Parse repeatable `--header` values into (name, value) pairs ready for the
/// HTTP probes. A value equal to `-` reads header lines from stdin and a value
/// prefixed with `@` reads them from a file (`NAME:VALUE` per line); anything
/// else is a single inline `NAME:VALUE` header.
pub fn parse_custom_headers(sub_m: &ArgMatches) -> Result<Vec<(String, String)>, String> {
    let mut headers = Vec::new();
    if let Some(values) = sub_m.get_many::<String>("header") {
        for raw in values {
            if raw == "-" {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                    .map_err(|e| format!("could not read headers from stdin: {e}"))?;
                push_header_lines(&mut headers, &text, "stdin")?;
            } else if let Some(path) = raw.strip_prefix('@') {
                if path.is_empty() {
                    return Err("--header @<file> requires a file path after '@'".to_string());
                }
                let text =
                    std::fs::read_to_string(path).map_err(|e| format!("could not read header file {path:?}: {e}"))?;
                push_header_lines(&mut headers, &text, &format!("file {path:?}"))?;
            } else {
                headers.push(parse_header_line(raw)?);
            }
        }
    }
    validate_host_header_override(&headers)?;
    Ok(headers)
}

/// Reject request headers forbidden in HTTP/2 and HTTP/3 (RFC 9113 §8.2.2,
/// RFC 9114 §4.2), matching the library-side guard in the probes. Validating
/// here turns a protocol-invalid flag combination into a fail-fast CLI error
/// instead of a per-destination `Protocol` observation that exits 0 unless
/// `--strict` is also passed.
fn validate_h2_h3_headers(headers: &[(String, String)]) -> Result<(), String> {
    const FORBIDDEN: [&str; 5] = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ];
    for (name, value) in headers {
        if FORBIDDEN.iter().any(|forbidden| name.eq_ignore_ascii_case(forbidden)) {
            return Err(format!(
                "connection-specific request header {name:?} is not allowed in HTTP/2 or HTTP/3"
            ));
        }
        if name.eq_ignore_ascii_case("te") && !value.trim().eq_ignore_ascii_case("trailers") {
            return Err(format!(
                "HTTP/2 and HTTP/3 only allow TE: trailers, got {name:?}: {value:?}"
            ));
        }
    }
    Ok(())
}

/// Validate an explicit `host` header override as a URI authority before any
/// probe runs. The HTTP/2 and HTTP/3 paths build `https://<host>/...` from
/// this value; a bad override (space, invalid port, empty value, userinfo)
/// otherwise surfaces as a per-address `Protocol` failure with exit 0, looking
/// like a network problem. A bare IPv6 literal is accepted because the wire
/// helpers re-bracket it; every other value must round-trip as an authority.
fn validate_host_header_override(headers: &[(String, String)]) -> Result<(), String> {
    let Some((_, value)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("host")) else {
        return Ok(());
    };
    let bad = || format!("invalid 'host' header {value:?}: expected host[:port] (IPv6 literals in brackets)");
    if value.is_empty() {
        return Err("invalid 'host' header: the value must not be empty".to_string());
    }
    if value.contains('@') {
        return Err(format!(
            "invalid 'host' header {value:?}: userinfo is not allowed in a host authority"
        ));
    }
    if value.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    // `http::uri::Authority` accepts a non-numeric port textually (its
    // `port()` accessor just returns None), so validate the port grammar here
    // before the URI round-trip.
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(bad());
        };
        if addr.is_empty() || addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or_else(bad)?),
        };
        (addr, port)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(bad());
        }
        (host, Some(port))
    } else {
        (value.as_str(), None)
    };
    let valid_port =
        |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok();
    if host.is_empty() || port.is_some_and(|p| !valid_port(p)) {
        return Err(bad());
    }
    let candidate = format!("https://{value}/");
    if candidate
        .parse::<hyper::Uri>()
        .is_ok_and(|uri| uri.authority().is_some_and(|authority| authority.as_str() == value))
    {
        return Ok(());
    }
    Err(bad())
}

/// Parse a sweep command's positional `target` list (each `host[:port]`),
/// expanding a leading `@path` to the file's lines and `-` to stdin lines —
/// parity with `--header`/`--body`, so a large fleet sweep can come from a
/// file instead of the shell command line. Blank lines and `#` comments in a
/// list file are skipped.
/// A stderr hint for the classic IPv6-with-port mistake: `2001:db8::1:443`
/// (no brackets) parses as the IP literal `2001:db8::1:443` on the *default*
/// port, when the user almost certainly meant `[2001:db8::1]:443`. Fires only
/// when the part before the last colon is itself a complete IPv6 literal and
/// the trailing part is all decimal digits — a genuine bare IPv6 never trips
/// it (its prefix up to the last colon is not a complete literal), so the
/// pattern is unambiguous.
fn ipv6_port_hint(input: &str) -> Option<String> {
    let (addr, port) = input.rsplit_once(':')?;
    if addr.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if addr.parse::<std::net::Ipv6Addr>().is_err() {
        return None;
    }
    Some(format!(
        "hint: IPv6 literals with a port need brackets — did you mean [{addr}]:{port}? ({input} parsed as the address {input} on the default port)"
    ))
}

/// Reject using `-` (stdin) for more than one input source in one invocation.
///
/// `target -`, `--header -` and `--body -` all read the same stdin; when two
/// are requested, the source parsed first consumes the other's bytes (the
/// header parser, which runs before the target list in the http-family
/// handlers, would eat the user's target lines and report them as malformed
/// headers). Fail fast at the start of a run instead.
pub fn check_stdin_conflict(sub_m: &ArgMatches) -> Result<(), String> {
    let stdin_uses = |vals: Option<clap::parser::ValuesRef<'_, String>>| -> usize {
        vals.map_or(0, |v| v.filter(|s| s.as_str() == "-").count())
    };
    let count = stdin_uses(sub_m.get_many::<String>("target"))
        + stdin_uses(sub_m.get_many::<String>("header"))
        + stdin_uses(sub_m.get_many::<String>("body"));
    if count > 1 {
        return Err(
            "only one input may come from stdin ('-'): the target list, --header, and --body all read the same stdin"
                .into(),
        );
    }
    Ok(())
}

pub fn parse_targets(sub_m: &ArgMatches) -> Result<Vec<Target>, String> {
    parse_targets_with_port(sub_m, DEFAULT_PORT)
}

/// Parse targets using an explicit default port for inputs that omit `:port`.
/// Cleartext `--plain` HTTP probes use port 80 instead of the TLS default.
pub fn parse_targets_with_port(sub_m: &ArgMatches, default_port: u16) -> Result<Vec<Target>, String> {
    fn parse_line(raw: &str, default_port: u16) -> Result<Option<Target>, String> {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        if let Some(hint) = ipv6_port_hint(line) {
            eprintln!("{hint}");
        }
        Target::parse(line, default_port).map(Some).map_err(|e| e.to_string())
    }

    let mut targets = Vec::new();
    if let Some(values) = sub_m.get_many::<String>("target") {
        for raw in values {
            if raw == "-" {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                    .map_err(|e| format!("could not read targets from stdin: {e}"))?;
                for line in text.lines() {
                    if let Some(t) = parse_line(line, default_port)? {
                        targets.push(t);
                    }
                }
            } else if let Some(path) = raw.strip_prefix('@') {
                if path.is_empty() {
                    return Err("target @<file> requires a file path after '@'".to_string());
                }
                let text =
                    std::fs::read_to_string(path).map_err(|e| format!("could not read target file {path:?}: {e}"))?;
                for line in text.lines() {
                    if let Some(t) = parse_line(line, default_port)? {
                        targets.push(t);
                    }
                }
            } else if let Some(t) = parse_line(raw, default_port)? {
                targets.push(t);
            }
        }
    }
    Ok(targets)
}

/// Resolve the `--body` value into request-body bytes: `-` reads all of
/// stdin, a leading `@` reads the named file, and anything else is the literal
/// body text.
pub fn parse_body(sub_m: &ArgMatches) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = sub_m.get_one::<String>("body") else {
        return Ok(None);
    };
    if raw == "-" {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("could not read request body from stdin: {e}"))?;
        return Ok(Some(buf));
    }
    if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err("--body @<file> requires a file path after '@'".to_string());
        }
        let bytes = std::fs::read(path).map_err(|e| format!("could not read request body file {path:?}: {e}"))?;
        return Ok(Some(bytes));
    }
    Ok(Some(raw.as_bytes().to_vec()))
}

/// Output structure for `get --json`.
#[derive(Serialize)]
struct IpOutput {
    ip: IpAddr,
}

/// Output structure for a single interface in `list --json`.
#[derive(Serialize)]
struct InterfaceOutput {
    name: String,
    ip: IpAddr,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parallel_map_drops_panicking_tasks_without_propagating() {
        // A panicking probe future must not bubble up; its result is dropped
        // (and reported on stderr), so the caller still gets a Vec.
        let results = parallel_map(vec![1u8, 2u8], 1, |_| async move { panic!("probe task panicked") }).await;
        assert!(results.is_empty(), "panicking tasks must not be propagated");
    }

    #[tokio::test]
    async fn parallel_map_returns_all_values_in_any_order() {
        let mut results = parallel_map(vec![1u8, 2, 3], 2, |n| async move { n * 2 }).await;
        results.sort_unstable();
        assert_eq!(results, vec![2, 4, 6]);
    }

    #[tokio::test]
    async fn resolve_recognizes_ip_literals_bracketed_or_bare() {
        // Bracket-form IPv6 (`[::1]`, as parsed from `[::1]:443`) must resolve
        // to itself rather than being sent to a DNS resolver.
        let short = Duration::from_millis(50);
        let want: Vec<IpAddr> = vec!["::1".parse().unwrap()];
        assert_eq!(
            resolve_for_tcp_servers("[::1]", &[], &[], &[], false, short)
                .await
                .unwrap(),
            want
        );
        assert_eq!(
            resolve_for_tcp_servers("::1", &[], &[], &[], false, short)
                .await
                .unwrap(),
            want
        );
        let v4: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        assert_eq!(
            resolve_for_tcp_servers("127.0.0.1", &[], &[], &[], false, short)
                .await
                .unwrap(),
            v4
        );
        assert_eq!(
            resolve_for_tcp_servers("[127.0.0.1]", &[], &[], &[], false, short)
                .await
                .unwrap(),
            v4
        );
    }

    #[test]
    fn parse_status_spec_accepts_exact_codes_and_classes() {
        assert_eq!(parse_status_spec("200").unwrap(), StatusSpec::Exact(200));
        assert_eq!(parse_status_spec(" 302 ").unwrap(), StatusSpec::Exact(302));
        assert_eq!(parse_status_spec("2xx").unwrap(), StatusSpec::Class(2));
        assert_eq!(parse_status_spec("5xx").unwrap(), StatusSpec::Class(5));
    }

    #[test]
    fn parse_status_spec_rejects_malformed_specs() {
        for bad in [
            "",
            "20",
            "20x",
            "2X",
            "999",
            "0xx",
            "6xx",
            "two-hundred",
            "-200",
            "200xx",
        ] {
            assert!(parse_status_spec(bad).is_err(), "spec {bad:?} must be rejected");
        }
    }

    #[test]
    fn status_spec_matches_exact_and_class() {
        let exact = StatusSpec::Exact(200);
        assert!(exact.matches(200));
        assert!(!exact.matches(201));
        let class = StatusSpec::Class(2);
        assert!(class.matches(200));
        assert!(class.matches(299));
        assert!(!class.matches(300));
        assert_eq!(exact.describes(), "200");
        assert_eq!(class.describes(), "2xx");
    }

    #[test]
    fn expectation_violation_is_none_when_everything_satisfied() {
        let e = Expectation {
            status: Some(StatusSpec::Class(2)),
            contains: Some("ok".into()),
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        assert!(e.violation(&dest, Some(200), Some("ok"), None, false).is_none());
    }

    #[test]
    fn expectation_violation_names_status_and_body_reasons() {
        let e = Expectation {
            status: Some(StatusSpec::Exact(200)),
            contains: Some("ready".into()),
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let reason = e.violation(&dest, Some(503), Some("ok"), None, false).unwrap();
        assert!(
            reason.contains("status 503 (expected 200)") && reason.contains("body missing \"ready\""),
            "both reasons must be named: {reason}"
        );
        assert!(reason.starts_with("192.0.2.1:443:"));
    }

    #[test]
    fn expectation_violation_treats_failed_probe_as_violation() {
        let e = Expectation {
            status: Some(StatusSpec::Class(2)),
            contains: None,
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let reason = e.violation(&dest, None, None, None, true).unwrap();
        assert!(reason.contains("failed to complete"), "{reason}");
    }

    #[test]
    fn expectation_violation_with_no_expected_status_only_checks_needle() {
        let e = Expectation {
            status: None,
            contains: Some("ok".into()),
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        // Status irrelevant (not asserted), body satisfies the needle.
        assert!(e.violation(&dest, Some(503), Some("it is ok"), None, false).is_none());
        // Missing needle is the only violation.
        let reason = e.violation(&dest, Some(200), Some("nope"), None, false).unwrap();
        assert!(reason.contains("body missing \"ok\""), "{reason}");
    }

    #[test]
    fn expectation_violation_reports_no_status_observed() {
        let e = Expectation {
            status: Some(StatusSpec::Exact(200)),
            contains: None,
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let reason = e.violation(&dest, None, None, None, false).unwrap();
        assert!(reason.contains("no status observed (expected 200)"), "{reason}");
    }

    #[test]
    fn expectation_missing_needle_names_when_the_body_was_larger_than_the_snippet() {
        // The `--expect-contains` needle is matched against the bounded
        // first-1-KiB snippet, so a "missing" needle on a larger body only
        // means "not in the prefix" — the reason must say so, or a needle past
        // the cap would be indistinguishable from a genuinely absent one. A
        // body within the snippet cap carries no caveat.
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let e = Expectation {
            status: None,
            contains: Some("needle".into()),
        };
        let reason = e.violation(&dest, Some(200), Some("small"), Some(5), false).unwrap();
        assert!(reason.contains("body missing \"needle\""), "{reason}");
        assert!(!reason.contains("beyond the 1 KiB snippet"), "{reason}");

        let reason = e
            .violation(&dest, Some(200), Some("prefix"), Some(2048), false)
            .unwrap();
        assert!(
            reason.contains("the needle may lie beyond the captured body snippet"),
            "a body past the snippet cap must not claim the needle is truly absent: {reason}"
        );
        // A lower --max-body-bytes cap can truncate below 1 KiB; the snippet
        // ellipsis still marks the missing needle as potentially beyond it.
        let reason = e
            .violation(&dest, Some(200), Some("prefix…"), Some(512), false)
            .unwrap();
        assert!(
            reason.contains("the needle may lie beyond the captured body snippet"),
            "a small capped snippet must carry the caveat: {reason}"
        );
        // No body bytes observed (a bodyless response): no caveat either.
        let reason = e.violation(&dest, Some(200), None, None, false).unwrap();
        assert!(!reason.contains("beyond the captured body snippet"), "{reason}");
    }

    #[test]
    fn host_header_override_must_be_a_valid_authority() {
        for good in [
            "example.com",
            "example.com:8443",
            "1.2.3.4",
            "[::1]",
            "[::1]:8443",
            "::1",
        ] {
            let headers = vec![("host".to_string(), good.to_string())];
            assert!(
                validate_host_header_override(&headers).is_ok(),
                "{good:?} should be accepted as a host override"
            );
        }
        for bad in [
            "",
            "bad host",
            "example.com/path",
            "example.com:notaport",
            "example.com:+443",
            "example.com?x",
            "user@example.com",
            "[example.com]",
            "[::1]:+443",
        ] {
            let headers = vec![("host".to_string(), bad.to_string())];
            assert!(
                validate_host_header_override(&headers).is_err(),
                "{bad:?} should be rejected as a host override"
            );
        }
        // No host override is fine.
        assert!(validate_host_header_override(&[("accept".into(), "*/*".into())]).is_ok());
    }

    #[test]
    fn endpoint_arg_rejects_empty_whitespace_and_control_input() {
        assert!(endpoint_arg("https://1.1.1.1/dns-query").is_ok());
        assert!(endpoint_arg("[::1]:853").is_ok());
        for bad in ["", "https://1.1.1.1/a b", "1.1.1.1\n:853", "https://1.1.1.1/\x1b[31m"] {
            assert!(endpoint_arg(bad).is_err(), "endpoint {bad:?} must be rejected");
        }
    }

    #[test]
    fn resolver_option_parsers_reject_malformed_syntax() {
        assert!(doh_arg_value("https://1.1.1.1:+443/dns-query").is_err());
        assert!(dot_arg_value("1.1.1.1:+853").is_err());
        assert!(status_spec_arg("+200").is_err());
        assert!(nonzero_u64(&(MAX_TIMEOUT_MS + 1).to_string()).is_err());
        assert!(nonzero_u64(&MAX_TIMEOUT_MS.to_string()).is_ok());
        assert!(doh_arg_value("https://1.1.1.1/dns-query").is_ok());
        assert!(doh_arg_value("https://[::1]:8443/dns-query?x=1").is_ok());
        assert!(doh_arg_value("https://doh.example").is_ok());
        assert!(doh_arg_value("https://[doh.example]/dns-query").is_err());
        assert!(doh_arg_value("https://user@doh.example/dns-query").is_err());
        assert!(dot_arg_value("dns.example/path:853").is_err());
        assert!(dot_arg_value("user@dns.example").is_err());
        assert!(doh_arg_value("https://dns.example/dns-query").is_ok());
        assert!(server_arg_value("1.1.1.1:0").is_err());
        assert!(server_arg_value("[::1]:0").is_err());
        assert!(server_arg_value("1.1.1.1:53").is_ok());
        assert!(server_arg_value("1.1.1.1").is_ok());
        for bad in [
            "not-a-url",
            "http://doh.example/dns-query",
            "https://::1/dns-query",
            "https://host:bad/",
        ] {
            assert!(doh_arg_value(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
        }
        assert!(dot_arg_value("1.1.1.1").is_ok());
        assert!(dot_arg_value("[::1]:853").is_ok());
        assert!(dot_arg_value("dns.example:853").is_ok());
        for bad in ["1.1.1.1:notaport", "::1", "[::1", "host:70000"] {
            assert!(dot_arg_value(bad).is_err(), "DoT endpoint {bad:?} must be rejected");
        }
        assert!(server_arg_value("1.1.1.1").is_ok());
        assert!(server_arg_value("[::1]:53").is_ok());
        assert!(server_arg_value("not-a-server").is_err());
        assert!(status_spec_arg("2xx").is_ok());
        assert!(status_spec_arg("999").is_err());
        assert!(rate_spec_arg("97%").is_ok());
        assert!(rate_spec_arg("0").is_err());
        assert!(record_type_arg("ptr").is_ok());
        assert!(record_type_arg("BOGUS").is_err());
    }

    #[test]
    fn header_line_validation_rejects_malformed_names_and_values() {
        // Well-formed headers parse, including punctuation-heavy tokens and
        // values with spaces/tabs.
        assert_eq!(
            parse_header_line("authorization: Bearer abc").unwrap(),
            ("authorization".into(), "Bearer abc".into())
        );
        assert_eq!(
            parse_header_line("x-api-key:v").unwrap(),
            ("x-api-key".into(), "v".into())
        );
        // A name with a space/other non-token char is a caller mistake that
        // must fail here, before any probe runs.
        assert!(parse_header_line("foo bar: baz").unwrap_err().contains("HTTP token"));
        assert!(parse_header_line(": v").unwrap_err().contains("HTTP token"));
        // A control character in the value (CR/LF/NUL, DEL) is rejected.
        assert!(parse_header_line("x: a\nb").unwrap_err().contains("control character"));
        assert!(
            parse_header_line("x: a\x7fb")
                .unwrap_err()
                .contains("control character")
        );
        // Non-ASCII Unicode cannot be put on the wire as a `HeaderValue`;
        // reject it at parse instead of producing a per-address Protocol
        // failure observation with exit 0.
        let err = parse_header_line("x: café").unwrap_err();
        assert!(err.contains("ASCII"), "non-ASCII header must fail clearly: {err}");
        // HTAB is the one legal sub-0x20 byte in a field value.
        assert_eq!(parse_header_line("x: a\tb").unwrap(), ("x".into(), "a\tb".into()));
    }

    #[test]
    fn ipv6_port_hint_fires_only_on_the_bracket_mistake() {
        // `2001:db8::1:443` (no brackets) is the classic host:port typo for an
        // IPv6 literal — the hint names the corrected bracketed form.
        let h = ipv6_port_hint("2001:db8::1:443").expect("typo should get a hint");
        assert!(h.contains("[2001:db8::1]:443"), "{h}");
        // Genuine bare IPv6 literals (with or without a trailing digit group)
        // never trip it.
        assert!(ipv6_port_hint("2001:db8::1").is_none());
        assert!(ipv6_port_hint("::1").is_none());
        assert!(ipv6_port_hint("2001:db8::443").is_none());
        // Bracketed-with-port and IPv4-with-port are untouched.
        assert!(ipv6_port_hint("[2001:db8::1]:443").is_none());
        assert!(ipv6_port_hint("1.2.3.4:443").is_none());
        assert!(ipv6_port_hint("example.com:443").is_none());
    }

    #[test]
    fn validate_sni_accepts_hostnames_and_ip_literals() {
        for good in ["example.com", "localhost", "127.0.0.1", "[::1]"] {
            assert!(validate_sni(good).is_ok(), "{good:?} should be accepted");
        }
        for bad in ["", "bad name", "https://example.com", "user@example.com", "[]"] {
            assert!(validate_sni(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn http_path_token_rejects_fragments_and_invalid_uri_characters() {
        assert_eq!(http_path_token("/healthz?probe=1").unwrap(), "/healthz?probe=1");
        let fragment = http_path_token("/page#section").unwrap_err();
        assert!(fragment.contains("fragment"), "{fragment}");
        assert!(
            http_path_token("/a<b>").is_err(),
            "invalid URI characters must fail at argument parse"
        );
    }

    #[test]
    fn csv_field_quotes_and_doubles_embedded_quotes() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("plain"), "plain");
    }

    #[test]
    fn expectation_violation_escapes_hostile_body_snippet() {
        let expectation = Expectation {
            status: None,
            contains: Some("needle".into()),
        };
        let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let reason = expectation
            .violation(&dest, Some(200), Some("\x1b[31mred\nline"), Some(16), false)
            .expect("violation");
        assert!(reason.contains("\\x1b"), "ESC must be escaped: {reason:?}");
        assert!(reason.contains("\\n"), "newline must be escaped: {reason:?}");
        assert!(
            !reason.contains('\x1b') && !reason.contains('\n'),
            "raw controls leaked: {reason:?}"
        );
    }

    #[test]
    fn csv_field_neutralizes_spreadsheet_formula_cells() {
        assert_eq!(csv_field("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(csv_field("+1+1"), "'+1+1");
        assert_eq!(csv_field("-2+3"), "'-2+3");
        assert_eq!(csv_field("@cmd"), "'@cmd");
        assert_eq!(csv_field("a-b"), "a-b");
    }

    #[test]
    fn csv_field_escapes_non_line_control_characters() {
        assert_eq!(csv_field("before\x1b[31mred"), "before\\x1b[31mred");
        assert_eq!(csv_field("a\tb"), "a\\tb");
        assert_eq!(csv_field("nul\0byte"), "nul\\x00byte");
        assert_eq!(csv_field("c1\u{85}"), "c1\\x85");
    }

    #[test]
    fn csv_field_quotes_a_bare_carriage_return() {
        // RFC 4180: a lone `\r` inside a field terminates the record for
        // Excel and Python's csv even unquoted, so it must be quoted. A
        // server-controlled body snippet with a bare CR used to split the row
        // into two records before this was added.
        assert_eq!(csv_field("only\rreturn"), "\"only\rreturn\"");
        assert_eq!(csv_field("line1\r\nline2"), "\"line1\r\nline2\"");
        assert_eq!(csv_field("no-cr"), "no-cr");
    }
}
