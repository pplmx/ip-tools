use super::{
    DnsRecordType, ExitCode, MAX_TIMEOUT_MS, SNIPPET_BODY_BYTES, escape_control_chars, print_stdout, probe,
    strip_host_brackets, usage_error,
};
use clap::{Arg, ArgAction, ArgMatches, Command, command, crate_authors};

#[allow(clippy::too_many_lines)] // clap subcommand declarations
pub(super) fn build_command() -> Command {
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
                .about("trace the network path (hops) to a host (Linux, requires root; uses the system resolver)")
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

pub(super) fn parse_args() -> ArgMatches {
    build_command().get_matches()
}

pub(super) fn completions_subcommand() -> Command {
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

pub(super) fn handle_completions(sub_m: &ArgMatches) -> ExitCode {
    if sub_m.get_flag("json") {
        eprintln!("Error: --json is not supported for completions (the output is a shell script)");
        return ExitCode::from(2);
    }
    let Some(&shell) = sub_m.get_one::<clap_complete::Shell>("shell") else {
        return usage_error("completions requires a shell (bash, zsh, fish, elvish or powershell)");
    };
    let mut cmd = build_command();
    let mut buf = Vec::new();
    clap_complete::generate(shell, &mut cmd, "ip-x", &mut buf);
    if print_stdout(&String::from_utf8_lossy(&buf)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub(super) fn server_arg() -> Arg {
    Arg::new("server")
        .long("server")
        .value_name("IP[:PORT]")
        .action(ArgAction::Append)
        .value_parser(server_arg_value)
        .help("additional DNS server to query (repeatable); port defaults to 53")
}

pub(super) fn doh_arg() -> Arg {
    Arg::new("doh")
        .long("doh")
        .value_name("URL")
        .action(ArgAction::Append)
        .value_parser(doh_arg_value)
        .help("DNS-over-HTTPS endpoint to query (repeatable), e.g. https://1.1.1.1/dns-query (use --insecure for IP-literal endpoints)")
}

pub(super) fn dot_arg() -> Arg {
    Arg::new("dot")
        .long("dot")
        .value_name("HOST[:PORT]")
        .action(ArgAction::Append)
        .value_parser(dot_arg_value)
        .help("DNS-over-TLS endpoint to query (repeatable), e.g. 1.1.1.1 (port defaults to 853; use --insecure for IP-literal endpoints)")
}

pub(super) fn probe_command(name: &'static str, about: &'static str, extras: &[Arg]) -> Command {
    let positional = positional_target("host[:port] to probe (repeatable for a sweep)").num_args(1..);
    let mut cmd = Command::new(name).about(about).arg(positional);
    for extra in extras {
        cmd = cmd.arg(extra.clone());
    }
    cmd.arg(server_arg())
        .arg(doh_arg())
        .arg(dot_arg())
        .arg(timeout_arg("5000"))
        .arg(concurrency_arg())
}

pub(super) fn nonzero_u64(s: &str) -> Result<u64, String> {
    let n: u64 = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else if n > MAX_TIMEOUT_MS {
        Err(format!("must be at most {MAX_TIMEOUT_MS} milliseconds (24 hours)"))
    } else {
        Ok(n)
    }
}

pub(super) fn nonzero_usize(s: &str) -> Result<usize, String> {
    let n: usize = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else {
        Ok(n)
    }
}

const MAX_COUNT: usize = 1_000_000;

pub(super) fn count_usize(s: &str) -> Result<usize, String> {
    let n = nonzero_usize(s)?;
    if n > MAX_COUNT {
        Err(format!("must be at most {MAX_COUNT}"))
    } else {
        Ok(n)
    }
}

pub(super) fn max_body_bytes_value(s: &str) -> Result<u64, String> {
    let n: u64 = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    ip_x::http::validate_max_body_bytes(n)?;
    Ok(n)
}

pub(super) fn nonzero_u8(s: &str) -> Result<u8, String> {
    let n: u8 = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if n == 0 {
        Err("must be at least 1".to_string())
    } else {
        Ok(n)
    }
}

pub(super) fn timeout_arg(default_ms: &'static str) -> Arg {
    Arg::new("timeout")
        .long("timeout")
        .value_name("MILLIS")
        .value_parser(nonzero_u64)
        .default_value(default_ms)
        .help("per-operation timeout in milliseconds")
}

pub(super) fn concurrency_arg() -> Arg {
    Arg::new("concurrency")
        .long("concurrency")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("32")
        .help("maximum number of parallel probes (values above 256 are capped at 256 with a note)")
}

pub(super) fn dns_concurrency_arg() -> Arg {
    Arg::new("concurrency")
        .long("concurrency")
        .value_name("N")
        .value_parser(nonzero_usize)
        .default_value("1")
        .help("maximum number of target hosts to resolve in parallel; 1 runs a sweep sequentially (default); values above 256 are capped at 256 with a note")
}

pub(super) fn ipv4_arg() -> Arg {
    Arg::new("ipv4")
        .long("ipv4")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv6")
        .help("probe only the IPv4 addresses of each target")
}

pub(super) fn ipv6_arg() -> Arg {
    Arg::new("ipv6")
        .long("ipv6")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv4")
        .help("probe only the IPv6 addresses of each target")
}

pub(super) fn count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(count_usize)
        .default_value("10")
        .help("number of repeated attempts per address")
}

pub(super) fn dns_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(count_usize)
        .default_value("1")
        .help("number of repeated resolutions to aggregate")
}

pub(super) fn diagnose_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(count_usize)
        .default_value("3")
        .help("number of repeated attempts per address in the stability phase")
}

pub(super) fn route_count_arg() -> Arg {
    Arg::new("count")
        .long("count")
        .value_name("N")
        .value_parser(count_usize)
        .default_value("1")
        .help("number of traceroute runs to aggregate (1 = single trace)")
}

pub(super) fn protocol_arg() -> Arg {
    Arg::new("protocol")
        .long("protocol")
        .value_name("tcp|tls|http|http2|http3")
        .value_parser(["tcp", "tls", "http", "http2", "http3"])
        .default_value("tcp")
        .help("protocol to repeatedly probe (tcp, tls, http, http2 or http3)")
}

pub(super) fn method_arg() -> Arg {
    Arg::new("method")
        .long("method")
        .value_name("METHOD")
        .default_value("GET")
        .value_parser(http_method_token)
        .help("HTTP method to send (any valid method: GET, HEAD, POST, PUT, DELETE, PATCH, ...)")
}

pub(super) fn http_method_token(s: &str) -> Result<String, String> {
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

pub(super) fn sni_arg() -> Arg {
    Arg::new("sni")
        .long("sni")
        .value_name("NAME")
        .value_parser(validate_sni)
        .help("present this hostname as SNI (and HTTP Host) instead of the target host")
}

pub(super) fn doh_arg_value(s: &str) -> Result<String, String> {
    ip_x::dns::validate_doh_endpoint(s)?;
    Ok(s.to_string())
}

pub(super) fn dot_arg_value(s: &str) -> Result<String, String> {
    ip_x::dns::validate_dot_endpoint(s)?;
    Ok(s.to_string())
}

pub(super) fn server_arg_value(s: &str) -> Result<String, String> {
    ip_x::dns::parse_server_addr(s)?;
    Ok(s.to_string())
}

pub(super) fn status_spec_arg(s: &str) -> Result<String, String> {
    parse_status_spec(s)?;
    Ok(s.to_string())
}

pub(super) fn rate_spec_arg(s: &str) -> Result<String, String> {
    probe::parse_expect_rate(s)?;
    Ok(s.to_string())
}

pub(super) fn validate_sni(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("must be a non-empty DNS name or IP literal".to_string());
    }
    let bare = strip_host_brackets(s);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return Ok(s.to_string());
    }
    if rustls_pki_types::ServerName::try_from(s.to_string()).is_err() {
        return Err(format!("'{s}' is not a valid DNS name or IP literal for --sni"));
    }
    Ok(s.to_string())
}

pub(super) fn tls_version_arg() -> Arg {
    Arg::new("tls-version")
        .long("tls-version")
        .value_name("1.2|1.3|auto")
        .value_parser(["auto", "1.2", "1.3"])
        .default_value("auto")
        .help("offer only this TLS protocol version (auto = rustls defaults)")
}

pub fn parse_tls_protocol(sub_m: &ArgMatches) -> ip_x::tls::TlsProtocol {
    match sub_m
        .try_get_one::<String>("tls-version")
        .ok()
        .flatten()
        .map(String::as_str)
    {
        Some("1.2") => ip_x::tls::TlsProtocol::Tls12,
        Some("1.3") => ip_x::tls::TlsProtocol::Tls13,
        _ => ip_x::tls::TlsProtocol::Auto,
    }
}

pub(super) fn path_arg() -> Arg {
    Arg::new("path")
        .long("path")
        .value_name("PATH")
        .value_parser(http_path_token)
        .default_value("/")
        .help("HTTP request path to probe")
}

pub(super) fn http_path_token(s: &str) -> Result<String, String> {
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

pub(super) fn header_arg() -> Arg {
    Arg::new("header")
        .long("header")
        .value_name("NAME:VALUE|@FILE|-")
        .action(ArgAction::Append)
        .help("extra HTTP request header; '--header @file' reads NAME:VALUE lines from a file, '--header -' reads them from stdin (repeatable)")
}

pub(super) fn body_arg() -> Arg {
    Arg::new("body")
        .long("body")
        .value_name("TEXT|@FILE|-")
        .action(ArgAction::Set)
        .help("HTTP request body to send verbatim; '--body @file' reads a file, '--body -' reads stdin")
}

pub(super) fn output_body_arg() -> Arg {
    Arg::new("output-body")
        .long("output-body")
        .value_name("FILE")
        .action(ArgAction::Set)
        .help("write the bounded response body verbatim to FILE")
}

pub(super) fn max_body_bytes_arg(with_output_body: bool) -> Arg {
    let help = if with_output_body {
        "bound the HTTP response-body read (default 1048576; max 67108864; 0 reads response headers only) and any --output-body write"
    } else {
        "bound the HTTP response-body read (default 1048576; max 67108864; 0 reads response headers only)"
    };
    Arg::new("max-body-bytes")
        .long("max-body-bytes")
        .value_name("BYTES")
        .value_parser(max_body_bytes_value)
        .default_value("1048576")
        .help(help)
}

pub(super) fn csv_arg() -> Arg {
    Arg::new("csv")
        .long("csv")
        .action(ArgAction::SetTrue)
        .conflicts_with("json")
        .help("output the results as CSV rows instead of human text")
}

pub fn ensure_json_csv_not_both(sub_m: &ArgMatches) -> Result<(), clap::Error> {
    if sub_m.get_flag("json") && sub_m.get_flag("csv") {
        return Err(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "the argument '--json' cannot be used with '--csv'",
        ));
    }
    Ok(())
}

pub(super) fn reverse_arg() -> Arg {
    Arg::new("reverse")
        .long("reverse")
        .action(ArgAction::SetTrue)
        .help("add reverse-DNS (PTR) evidence for IP literals and hostname addresses")
}

pub(super) fn insecure_arg() -> Arg {
    Arg::new("insecure")
        .long("insecure")
        .action(ArgAction::SetTrue)
        .help("skip TLS/QUIC certificate validation (e.g. for self-signed or private-PKI endpoints)")
}

pub(super) fn plain_arg() -> Arg {
    Arg::new("plain")
        .long("plain")
        .action(ArgAction::SetTrue)
        .conflicts_with("tls-version")
        .help("probe cleartext HTTP (no TLS handshake; default port 80 when no port is given)")
}

pub(super) fn fail_on_arg() -> Arg {
    Arg::new("fail-on")
        .long("fail-on")
        .value_name("SEVERITY")
        .value_parser(["low", "medium", "high"])
        .conflicts_with("strict")
        .help("exit non-zero when any non-Healthy diagnosis is at least this severity (low, medium or high); cannot be combined with --strict")
}

pub(super) fn strict_arg() -> Arg {
    Arg::new("strict")
        .long("strict")
        .action(ArgAction::SetTrue)
        .help("exit non-zero when the run found failures (probes, lookups, lost hops, diagnoses); for scripting/CI")
}

pub(super) fn expect_status_arg() -> Arg {
    Arg::new("expect-status")
        .long("expect-status")
        .value_name("SPEC")
        .value_parser(status_spec_arg)
        .help("assert that every probed response has this status (e.g. 200) or status class (e.g. 2xx); the run exits non-zero when any response violates it")
}

pub(super) fn expect_contains_arg() -> Arg {
    Arg::new("expect-contains")
        .long("expect-contains")
        .value_name("NEEDLE")
        .help("assert that every probed response body contains this text (checked against the bounded snippet); the run exits non-zero when any response violates it")
}

pub(super) fn expect_status_repeat_arg() -> Arg {
    Arg::new("expect-status")
        .long("expect-status")
        .value_name("SPEC")
        .value_parser(status_spec_arg)
        .help("assert that every repeated attempt completes with an HTTP status in this set (e.g. 200) or class (e.g. 2xx); the run exits non-zero when any attempt fails or returns another status (--protocol http/http2/http3)")
}

pub(super) fn expect_rate_arg() -> Arg {
    Arg::new("expect-rate")
        .long("expect-rate")
        .value_name("RATE")
        .value_parser(rate_spec_arg)
        .help("assert that the aggregate success rate over the repeated attempts meets this threshold (e.g. 0.97, 1, or 97%); the run exits non-zero when any address falls below it")
}

pub(super) fn dns_ipv4_arg() -> Arg {
    Arg::new("ipv4")
        .long("ipv4")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv6")
        .help("query A records only (default: both A and AAAA)")
}

pub(super) fn dns_ipv6_arg() -> Arg {
    Arg::new("ipv6")
        .long("ipv6")
        .action(ArgAction::SetTrue)
        .conflicts_with("ipv4")
        .help("query AAAA records only (default: both A and AAAA)")
}

pub(super) fn dns_record_type_arg() -> Arg {
    Arg::new("record-type")
        .long("record-type")
        .value_name("TYPE")
        .value_parser(record_type_arg)
        .conflicts_with("ipv4")
        .conflicts_with("ipv6")
        .help("query a single record type (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, HTTPS, SVCB, PTR); default both A and AAAA")
}

pub(super) fn record_type_arg(s: &str) -> Result<String, String> {
    s.parse::<DnsRecordType>()?;
    Ok(s.to_string())
}

pub(super) fn positional_target(help: &'static str) -> Arg {
    Arg::new("target").required(true).value_name("TARGET").help(help)
}

pub(super) type ExpectCheck<O> = Box<dyn Fn(&O) -> Option<String> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatusSpec {
    Exact(u16),
    Class(u16),
}

impl StatusSpec {
    pub(super) const fn matches(self, status: u16) -> bool {
        match self {
            Self::Exact(code) => code == status,
            Self::Class(hundred) => status / 100 == hundred,
        }
    }

    pub(super) fn describes(self) -> String {
        match self {
            Self::Exact(code) => code.to_string(),
            Self::Class(hundred) => format!("{hundred}xx"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Expectation {
    pub(super) status: Option<StatusSpec>,
    pub(super) contains: Option<String>,
}

impl Expectation {
    #[allow(clippy::too_many_arguments)] // direct snapshot inputs from one observation
    pub(super) fn violation(
        &self,
        destination: &std::net::SocketAddr,
        status: Option<u16>,
        body: Option<&str>,
        body_bytes: Option<u64>,
        failed: bool,
        local_io_failed: bool,
        body_capped: bool,
    ) -> Option<String> {
        if failed {
            let reason = if local_io_failed {
                "probe failed to complete (local I/O error)"
            } else if status.is_some() || body.is_some() || body_bytes.is_some() {
                "probe failed to complete (response body incomplete)"
            } else {
                "probe failed to complete (no response to assert on)"
            };
            return Some(format!("{destination}: {reason}"));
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
                let snippet_truncated = body_capped || body_bytes.is_some_and(|n| n > SNIPPET_BODY_BYTES);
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

pub(super) fn parse_expectation(sub_m: &ArgMatches) -> Result<Option<Expectation>, String> {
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

pub(super) fn parse_status_spec(spec: &str) -> Result<StatusSpec, String> {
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
