mod args;
mod diagnose;
mod dns;
mod http;
mod http2;
mod http3;
mod http_args;
mod output;
mod parallel;
mod probe;
mod progress;
mod route;
mod tcp;
mod tls;

use args::{
    ExpectCheck, Expectation, StatusSpec, ensure_json_csv_not_both, handle_completions, parse_args, parse_expectation,
    parse_status_spec, parse_tls_protocol,
};
use clap::ArgMatches;
use ip_tools::dns::DnsClient;
use ip_tools::model::{DnsObservation, DnsRecord, DnsRecordType, ResolverKind};
use ip_tools::style::Style;
use ip_tools::target::{Target, strip_host_brackets};
use ip_tools::text::escape_control_chars;
use ip_tools::{get_local_ip, list_net_ifs};
use output::{JSON_SCHEMA_VERSION, JsonEnvelope, JsonTarget, print_json, print_stdout};
use parallel::{note_concurrency_cap, parallel_map_with_limit, shared_semaphore};
use progress::Progress;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

const MAX_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;
const SNIPPET_BODY_BYTES: u64 = ip_tools::http::BODY_SNIPPET_BYTES as u64;
pub const DEFAULT_PORT: u16 = ip_tools::http::HTTPS_DEFAULT_PORT;
pub const DEFAULT_PLAIN_HTTP_PORT: u16 = ip_tools::http::HTTP_DEFAULT_PORT;

pub fn usage_error(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("Error: {message}");
    ExitCode::from(2)
}

pub fn has_encrypted_resolver(sub_m: &ArgMatches) -> bool {
    sub_m.get_many::<String>("doh").is_some() || sub_m.get_many::<String>("dot").is_some()
}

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

fn dispatch(app_m: &ArgMatches) -> ExitCode {
    let style = Style::auto(app_m.get_flag("no-color"));
    match app_m.subcommand() {
        Some(("get", sub_m)) => handle_get(sub_m),
        Some(("list", sub_m)) => handle_list(sub_m),
        Some(("completions", sub_m)) => handle_completions(sub_m),
        Some(("dns", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(dns::run_dns(sub_m, style))),
        Some(("tcp", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(tcp::run_tcp(sub_m, style))),
        Some(("tls", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(tls::run_tls(sub_m, style))),
        Some(("http", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(http::run_http(sub_m, style))),
        Some(("http2", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(http2::run_http2(sub_m, style))),
        Some(("http3", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(http3::run_http3(sub_m, style))),
        Some(("probe", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(probe::run_probe(sub_m, style))),
        Some(("route", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(route::run_route(sub_m, style))),
        Some(("diagnose", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(diagnose::run_diagnose(sub_m, style))),
        _ => {
            eprintln!("Error: unknown subcommand");
            ExitCode::FAILURE
        }
    }
}

fn run_tokio<F>(sub_m: &ArgMatches, handler: F) -> ExitCode
where
    F: FnOnce(&tokio::runtime::Runtime) -> ExitCode,
{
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
    handler(&rt)
}

type CsvRenderer<O> = fn(&[(String, Vec<O>)]) -> String;

pub struct ProbeFlowConfig<O, P> {
    pub style: Style,
    pub render: fn(&Style, &[O]) -> String,
    pub sort_key: fn(&O) -> SocketAddr,
    pub failed: fn(&O) -> bool,
    pub csv_render: Option<CsvRenderer<O>>,
    pub expect: Option<ExpectCheck<O>>,
    pub probe: P,
}

#[allow(clippy::too_many_lines)]
pub async fn run_probe_flow<O, Fut, P>(sub_m: &ArgMatches, config: ProbeFlowConfig<O, P>) -> ExitCode
where
    O: Sized + serde::Serialize + Send + 'static,
    Fut: Future<Output = O> + Send + 'static,
    P: Fn(String, SocketAddr, Duration) -> Fut + Send + Sync + Clone + 'static,
{
    type IndexedTarget<O> = (usize, Option<(String, Vec<O>)>);
    type ResolvedTarget = (usize, Option<(String, Vec<SocketAddr>)>, Vec<String>);

    let ProbeFlowConfig {
        style,
        render,
        sort_key,
        failed,
        csv_render,
        expect,
        probe,
    } = config;
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    if let Err(e) = ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
    let strict = sub_m.get_flag("strict");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");
    let concurrency = *sub_m.get_one::<usize>("concurrency").expect("concurrency has default");
    note_concurrency_cap(sub_m);
    let timeout = Duration::from_millis(timeout_ms);
    let ipv4_only = sub_m.get_flag("ipv4");
    let ipv6_only = sub_m.get_flag("ipv6");

    let servers = match parse_custom_servers(sub_m) {
        Ok(v) => v,
        Err(e) => return usage_error(e),
    };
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
    let sni = sub_m.try_get_one::<String>("sni").ok().flatten().cloned();

    let default_port = if plain { DEFAULT_PLAIN_HTTP_PORT } else { DEFAULT_PORT };
    let targets = match parse_targets_with_port(sub_m, default_port) {
        Ok(t) => t,
        Err(e) => return usage_error(e),
    };
    let single = targets.len() == 1;
    if (!servers.is_empty() || !doh_endpoints.is_empty() || !dot_eps.is_empty())
        && targets
            .iter()
            .any(|t| strip_host_brackets(&t.host).parse::<std::net::IpAddr>().is_ok())
    {
        eprintln!(
            "Note: --server/--doh/--dot are ignored for an IP-literal target (the address is probed directly, nothing is resolved)"
        );
    }
    if targets.is_empty() {
        return usage_error("no targets to probe (the target list is empty)");
    }
    if let Some(path) = sub_m.try_get_one::<String>("output-body").ok().flatten()
        && targets.len() > 1
    {
        return usage_error(format!(
            "--output-body with {} targets would race all bodies into one file ({path}); use a single target or drop the flag",
            targets.len()
        ));
    }

    let dns_client = std::sync::Arc::new(DnsClient::new(&servers, timeout, 1));
    let limit = shared_semaphore(concurrency);
    let target_count = targets.len();
    let progress = std::sync::Arc::new(Progress::new(target_count, sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    let mut resolved: Vec<ResolvedTarget> =
        parallel_map_with_limit(targets_with_index, limit.clone(), move |(idx, target)| {
            let dns_client = dns_client.clone();
            let doh_endpoints = doh_endpoints.clone();
            let dot_eps = dot_eps.clone();
            let progress = progress_for_tasks.clone();
            async move {
                let result = resolve_target_with_client(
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
        if dest_count == 1
            && let Err(e) = preflight_output_body(path)
        {
            eprintln!("Error: --output-body cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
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
        let targets: Vec<JsonTarget<'_, O>> = per_target
            .iter()
            .map(|(host, results)| JsonTarget { target: host, results })
            .collect();
        print_json(&JsonEnvelope::new(&targets))
    } else {
        let mut text = String::new();
        for (host, results) in &per_target {
            if !single {
                use std::fmt::Write as _;
                let _ = writeln!(text, "{host}:");
            }
            text.push_str(&render(&style, results));
        }
        print_stdout(&text)
    };
    if !out_ok {
        return ExitCode::FAILURE;
    }

    if unresolved > 0 {
        eprintln!(
            "Error: {unresolved} target(s) produced no address to probe (unresolvable, or emptied by the --ipv4/--ipv6 scope)"
        );
        return ExitCode::FAILURE;
    }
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
                print_json(&IpOutput {
                    schema_version: JSON_SCHEMA_VERSION,
                    ip,
                })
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
                print_json(&InterfacesOutput {
                    schema_version: JSON_SCHEMA_VERSION,
                    interfaces,
                })
            } else {
                use std::fmt::Write as _;
                let mut text = String::new();
                for (name, ip) in &net_ifs {
                    let _ = writeln!(text, "{}: {ip}", escape_control_chars(name));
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

struct ResolvedTarget {
    addresses: Vec<IpAddr>,
    warnings: Vec<String>,
}

fn record_resolution(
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
        if explicit_resolver && !obs.records.is_empty() {
            explicit.entry(key).or_insert((false, None)).0 = true;
        }
        addrs.extend(obs.records.iter().filter_map(DnsRecord::address));
    }
}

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

async fn resolve_target_with_client(
    host: &str,
    client: &std::sync::Arc<DnsClient>,
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<ResolvedTarget, String> {
    let host = strip_host_brackets(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ResolvedTarget {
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
        record_resolution(obs, &mut addrs, &mut explicit);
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
    Ok(ResolvedTarget {
        addresses: addrs,
        warnings,
    })
}

pub async fn resolve_target_addresses(
    host: &str,
    servers: &[SocketAddr],
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let client = std::sync::Arc::new(DnsClient::new(servers, timeout, 1));
    resolve_target_with_client(host, &client, doh_endpoints, dot_eps, insecure, timeout)
        .await
        .map(|resolution| resolution.addresses)
}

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

pub fn parse_custom_servers(sub_m: &ArgMatches) -> Result<Vec<SocketAddr>, String> {
    let mut servers = Vec::new();
    if let Some(values) = sub_m.get_many::<String>("server") {
        for raw in values {
            servers.push(ip_tools::dns::parse_server_addr(raw)?);
        }
    }
    Ok(servers)
}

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

fn parse_header_line(line: &str) -> Result<(String, String), String> {
    let Some((raw_name, raw_value)) = line.split_once(':') else {
        return Err(format!(
            "invalid header {line:?}; expected NAME:VALUE, e.g. --header 'authorization: Bearer abc'"
        ));
    };
    if raw_name
        .bytes()
        .chain(raw_value.bytes())
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(format!(
            "invalid header {line:?}: the value contains a control character"
        ));
    }
    let name = raw_name.trim();
    let value = raw_value.trim();
    if !valid_header_name(name) {
        return Err(format!(
            "invalid header {line:?}: the name must be a valid HTTP token (e.g. 'authorization', not 'foo bar')"
        ));
    }
    if !value.is_ascii() {
        return Err(format!(
            "invalid header {line:?}: the value must be ASCII (HTTP/2 field values are visible ASCII or HTAB)"
        ));
    }
    Ok((name.to_string(), value.to_string()))
}

fn push_header_lines(headers: &mut Vec<(String, String)>, text: &str, source: &str) -> Result<(), String> {
    for raw_line in text.lines() {
        if !raw_line.trim().is_empty() {
            headers.push(parse_header_line(raw_line).map_err(|e| format!("{e} (from {source})"))?);
        }
    }
    Ok(())
}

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
    validate_host_header(&headers)?;
    Ok(headers)
}

fn validate_host_header(headers: &[(String, String)]) -> Result<(), String> {
    let Some((_, value)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("host")) else {
        return Ok(());
    };
    ip_tools::http::validate_request_authority(value, 0)
        .map_err(|reason| format!("invalid 'host' header {value:?}: {reason}"))
}

fn ipv6_port_hint(input: &str) -> Option<String> {
    if input.parse::<std::net::Ipv6Addr>().is_ok() {
        return None;
    }
    let (addr, port) = input.rsplit_once(':')?;
    if addr.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if addr.parse::<std::net::Ipv6Addr>().is_err() || port.parse::<u16>().is_err() {
        return None;
    }
    Some(format!(
        "hint: IPv6 literals with a port need brackets — did you mean [{addr}]:{port}?"
    ))
}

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

pub fn parse_targets_with_port(sub_m: &ArgMatches, default_port: u16) -> Result<Vec<Target>, String> {
    fn parse_line(raw: &str, default_port: u16) -> Result<Option<Target>, String> {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        if raw.chars().any(char::is_control) {
            return Target::parse(raw, default_port).map(Some).map_err(|e| e.to_string());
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

pub fn parse_body(sub_m: &ArgMatches) -> Result<Option<Vec<u8>>, String> {
    fn read_bounded(mut reader: impl std::io::Read, what: &str) -> Result<Vec<u8>, String> {
        use std::io::Read as _;
        let limit = ip_tools::http::MAX_REQUEST_BODY_BYTES;
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("could not read request body from {what}: {e}"))?;
        if buf.len() > limit {
            return Err(format!("request body from {what} exceeds the maximum of {limit} bytes"));
        }
        Ok(buf)
    }
    let Some(raw) = sub_m.get_one::<String>("body") else {
        return Ok(None);
    };
    if raw == "-" {
        return read_bounded(std::io::stdin(), "stdin").map(Some);
    }
    if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err("--body @<file> requires a file path after '@'".to_string());
        }
        let file = std::fs::File::open(path).map_err(|e| format!("could not read request body file {path:?}: {e}"))?;
        return read_bounded(file, &format!("file {path:?}")).map(Some);
    }
    if raw.len() > ip_tools::http::MAX_REQUEST_BODY_BYTES {
        return Err(format!(
            "request body exceeds the maximum of {} bytes",
            ip_tools::http::MAX_REQUEST_BODY_BYTES
        ));
    }
    Ok(Some(raw.as_bytes().to_vec()))
}

#[derive(Serialize)]
struct IpOutput {
    schema_version: u32,
    ip: IpAddr,
}

#[derive(Serialize)]
struct InterfaceOutput {
    name: String,
    ip: IpAddr,
}

#[derive(Serialize)]
struct InterfacesOutput {
    schema_version: u32,
    interfaces: Vec<InterfaceOutput>,
}

#[cfg(test)]
mod tests {
    use super::args::*;
    use super::output::csv_field;
    use super::parallel::parallel_map;
    use super::*;

    #[tokio::test]
    async fn parallel_map_drops_panicking_tasks_without_propagating() {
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
        let short = Duration::from_millis(50);
        let want: Vec<IpAddr> = vec!["::1".parse().unwrap()];
        assert_eq!(
            resolve_target_addresses("[::1]", &[], &[], &[], false, short)
                .await
                .unwrap(),
            want
        );
        assert_eq!(
            resolve_target_addresses("::1", &[], &[], &[], false, short)
                .await
                .unwrap(),
            want
        );
        let v4: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        assert_eq!(
            resolve_target_addresses("127.0.0.1", &[], &[], &[], false, short)
                .await
                .unwrap(),
            v4
        );
        assert_eq!(
            resolve_target_addresses("[127.0.0.1]", &[], &[], &[], false, short)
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
        assert!(e.violation(&dest, Some(503), Some("it is ok"), None, false).is_none());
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
        let reason = e
            .violation(&dest, Some(200), Some("prefix…"), Some(512), false)
            .unwrap();
        assert!(
            reason.contains("the needle may lie beyond the captured body snippet"),
            "a small capped snippet must carry the caveat: {reason}"
        );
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
                validate_host_header(&headers).is_ok(),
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
                validate_host_header(&headers).is_err(),
                "{bad:?} should be rejected as a host override"
            );
        }
        assert!(validate_host_header(&[("accept".into(), "*/*".into())]).is_ok());
    }

    #[test]
    fn endpoint_validation_rejects_empty_whitespace_and_control_input() {
        assert!(doh_arg_value("https://1.1.1.1/dns-query").is_ok());
        assert!(dot_arg_value("[::1]:853").is_ok());
        for bad in ["", "https://1.1.1.1/a b", "1.1.1.1\n:853", "https://1.1.1.1/\x1b[31m"] {
            assert!(doh_arg_value(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
            assert!(dot_arg_value(bad).is_err(), "DoT endpoint {bad:?} must be rejected");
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
        assert!(server_arg_value("[::1]").is_ok());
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
        assert_eq!(
            parse_header_line("authorization: Bearer abc").unwrap(),
            ("authorization".into(), "Bearer abc".into())
        );
        assert_eq!(
            parse_header_line("x-api-key:v").unwrap(),
            ("x-api-key".into(), "v".into())
        );
        assert!(parse_header_line("foo bar: baz").unwrap_err().contains("HTTP token"));
        assert!(parse_header_line(": v").unwrap_err().contains("HTTP token"));
        assert!(parse_header_line("x: a\nb").unwrap_err().contains("control character"));
        assert!(parse_header_line("x: a\n").unwrap_err().contains("control character"));
        assert!(
            parse_header_line("x: a\x7fb")
                .unwrap_err()
                .contains("control character")
        );
        let err = parse_header_line("x: café").unwrap_err();
        assert!(err.contains("ASCII"), "non-ASCII header must fail clearly: {err}");
        assert_eq!(parse_header_line("x: a\tb").unwrap(), ("x".into(), "a\tb".into()));

        let mut headers = Vec::new();
        let err = push_header_lines(&mut headers, "x: a\x0b\n", "file").unwrap_err();
        assert!(
            err.contains("control character"),
            "file lines must reject trailing VT: {err}"
        );
    }

    #[test]
    fn ipv6_port_hint_fires_only_on_the_bracket_mistake() {
        assert!(ipv6_port_hint("2001:db8::1:443").is_none());
        assert!(ipv6_port_hint("2001:db8::1:2").is_none());
        let h = ipv6_port_hint("2001:db8:1:2:3:4:5:6:443").expect("typo should get a hint");
        assert!(h.contains("[2001:db8:1:2:3:4:5:6]:443"), "{h}");
        assert!(ipv6_port_hint("2001:db8::1").is_none());
        assert!(ipv6_port_hint("::1").is_none());
        assert!(ipv6_port_hint("2001:db8::443").is_none());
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
        assert_eq!(csv_field("only\rreturn"), "\"only\rreturn\"");
        assert_eq!(csv_field("line1\r\nline2"), "\"line1\r\nline2\"");
        assert_eq!(csv_field("no-cr"), "no-cr");
    }
}
