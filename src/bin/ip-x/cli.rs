mod args;
mod diagnose;
mod dns;
mod http;
mod local;
mod output;
mod parallel;
mod probe;
mod progress;
mod resolve;
mod route;
mod tcp;
mod tls;

use args::{
    ExpectCheck, Expectation, StatusSpec, ensure_json_csv_not_both, handle_completions, parse_args, parse_expectation,
    parse_status_spec, parse_tls_protocol,
};
use clap::ArgMatches;
use ip_x::dns::DnsClient;
use ip_x::model::DnsRecordType;
use ip_x::style::Style;
use ip_x::target::{Target, strip_host_brackets};
use ip_x::text::escape_control_chars;
use local::{handle_get, handle_list};
use output::{JsonEnvelope, JsonTarget, print_json, print_stdout};
use parallel::{note_concurrency_cap, parallel_map_with_limit, shared_semaphore};
use progress::Progress;
use resolve::{
    check_stdin_conflict, dedup_preserving_order, parse_body, parse_custom_headers, parse_custom_servers,
    parse_targets_with_port, preflight_output_body, resolve_dns_sources, resolve_target_addresses,
    resolve_target_with_client,
};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

const MAX_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;
const SNIPPET_BODY_BYTES: u64 = ip_x::http::BODY_SNIPPET_BYTES as u64;
const A_ONLY: &[DnsRecordType] = &[DnsRecordType::A];
const AAAA_ONLY: &[DnsRecordType] = &[DnsRecordType::Aaaa];
const BOTH_FAMILIES: &[DnsRecordType] = &[DnsRecordType::A, DnsRecordType::Aaaa];
pub const DEFAULT_PORT: u16 = ip_x::http::HTTPS_DEFAULT_PORT;
pub const DEFAULT_PLAIN_HTTP_PORT: u16 = ip_x::http::HTTP_DEFAULT_PORT;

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
        Some(("http2", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(http::run_http2(sub_m, style))),
        Some(("http3", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(http::run_http3(sub_m, style))),
        Some(("probe", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(probe::run_probe(sub_m, style))),
        Some(("route", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(route::run_route(sub_m, style))),
        Some(("diagnose", sub_m)) => run_tokio(sub_m, |rt| rt.block_on(diagnose::run_diagnose(sub_m, style))),
        None => usage_error("a subcommand is required (run 'ip-x --help' for the list)"),
        Some(_) => {
            eprintln!("Error: unknown subcommand");
            ExitCode::from(2)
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

pub enum CsvRow<'a, O> {
    Target { target: &'a str, results: &'a [O] },
    Unresolved { target: &'a str, error: &'a str },
}

type CsvRenderer<O> = fn(&[CsvRow<'_, O>]) -> String;

fn probe_target_identity(host: &str, port: u16, default_port: u16) -> String {
    if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

pub struct ProbeFlowConfig<O, P> {
    pub style: Style,
    pub render: fn(&Style, &[O]) -> String,
    pub sort_key: fn(&O) -> SocketAddr,
    pub failed: fn(&O) -> bool,
    /// Local failures (for example an output-body write error) that make the
    /// command fail even when no explicit gate is requested.
    pub fatal_failure: Option<fn(&O) -> bool>,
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
    type ResolvedTarget = (
        usize,
        String,
        u16,
        Option<(String, Vec<SocketAddr>)>,
        Option<String>,
        Vec<String>,
    );

    let ProbeFlowConfig {
        style,
        render,
        sort_key,
        failed,
        fatal_failure,
        csv_render,
        expect,
        probe,
    } = config;
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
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
    let doh_endpoints: std::sync::Arc<[String]> = dedup_preserving_order(
        sub_m
            .get_many::<String>("doh")
            .map_or_default(std::iter::Iterator::cloned),
    )
    .into();
    let dot_eps: std::sync::Arc<[String]> = dedup_preserving_order(
        sub_m
            .get_many::<String>("dot")
            .map_or_default(std::iter::Iterator::cloned),
    )
    .into();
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
    let sni = sub_m.try_get_one::<String>("sni").ok().flatten().cloned();

    let default_port = if plain { DEFAULT_PLAIN_HTTP_PORT } else { DEFAULT_PORT };
    let targets = match parse_targets_with_port(sub_m, default_port).await {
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

    let resolver_limit = shared_semaphore(concurrency);
    let dns_client = std::sync::Arc::new(DnsClient::new(&servers, timeout, 1).with_resolver_limit(resolver_limit));
    let limit = shared_semaphore(concurrency);
    let target_count = targets.len();
    let progress = std::sync::Arc::new(Progress::new(target_count, sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    let record_types = match (ipv4_only, ipv6_only) {
        (true, _) => A_ONLY,
        (_, true) => AAAA_ONLY,
        _ => BOTH_FAMILIES,
    };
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
                    doh_endpoints.as_ref(),
                    dot_eps.as_ref(),
                    record_types,
                    insecure,
                    timeout,
                )
                .await;
                let (output, error, warnings) = match result {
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
                            (
                                None,
                                Some(format!(
                                    "target {} resolves, but the --ipv4/--ipv6 scope leaves no {fam} addresses to probe",
                                    target.host
                                )),
                                warnings,
                            )
                        } else {
                            (Some((target.host.clone(), destinations)), None, warnings)
                        }
                    }
                    Err(err) => (None, Some(err), Vec::new()),
                };
                progress.step(&target.host);
                (idx, target.host, target.port, output, error, warnings)
            }
        })
        .await;
    resolved.sort_by_key(|(idx, _, _, _, _, _)| *idx);
    progress.finish();
    let resolver_warnings: Vec<String> = resolved
        .iter()
        .flat_map(|(_, _, _, _, _, warnings)| warnings.iter().cloned())
        .collect();
    for warning in &resolver_warnings {
        eprintln!("Warning: {warning}");
    }
    for (_, _, _, _, error, _) in &resolved {
        if let Some(error) = error {
            eprintln!("Error: {error}");
        }
    }
    let resolver_failure_count = resolver_warnings.len();
    if let Some(path) = sub_m.try_get_one::<String>("output-body").ok().flatten() {
        let dest_count: usize = resolved
            .iter()
            .filter_map(|(_, _, _, r, _, _)| r.as_ref().map(|(_, dests)| dests.len()))
            .sum();
        if dest_count > 1 {
            return usage_error(format!(
                "--output-body with {dest_count} destination address(es) would race all bodies into one file ({path}); use a single destination or drop the flag"
            ));
        }
        if dest_count == 1 {
            let path_owned = path.clone();
            match tokio::task::spawn_blocking(move || preflight_output_body(&path_owned)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!("Error: --output-body cannot write {path}: {e}");
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("Error: --output-body preflight task failed for {path}: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    let probe_items: Vec<(usize, String, SocketAddr)> = resolved
        .iter()
        .flat_map(|(idx, _, _, output, _, _)| {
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
    let mut results_per_target: Vec<Option<Vec<O>>> = (0..target_count).map(|_| None).collect();
    for (idx, _host, _dest, result) in probed {
        results_per_target[idx].get_or_insert_with(Vec::new).push(result);
    }
    let mut per_target: Vec<(String, Vec<O>)> = Vec::with_capacity(probe_tasks);
    let mut resolved_indices: Vec<usize> = Vec::with_capacity(probe_tasks);
    let mut unresolved_targets: Vec<(usize, String, String)> = Vec::new();
    for (idx, target_host, port, output, error, _) in resolved {
        match output {
            Some((resolved_host, _)) => {
                let mut results = results_per_target[idx].take().unwrap_or_default();
                results.sort_by_key(sort_key);
                let identity = probe_target_identity(&resolved_host, port, default_port);
                per_target.push((identity, results));
                resolved_indices.push(idx);
            }
            None => unresolved_targets.push((
                idx,
                probe_target_identity(&target_host, port, default_port),
                error.unwrap_or_else(|| "target produced no address to probe".to_string()),
            )),
        }
    }
    // `per_target` and `resolved_indices` are built in input order; merge the
    // unresolved targets back in for JSON so every requested target is visible.
    let unresolved = unresolved_targets.len();

    let out_ok = if csv {
        if let Some(renderer) = csv_render {
            let mut rows: Vec<CsvRow<'_, O>> = Vec::with_capacity(per_target.len() + unresolved_targets.len());
            let (mut ri, mut ui) = (0usize, 0usize);
            while ri < per_target.len() || ui < unresolved_targets.len() {
                let take_resolved = match (resolved_indices.get(ri), unresolved_targets.get(ui)) {
                    (Some(&resolved_idx), Some((unresolved_idx, _, _))) => resolved_idx < *unresolved_idx,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => break,
                };
                if take_resolved {
                    let (target, results) = &per_target[ri];
                    rows.push(CsvRow::Target {
                        target: target.as_str(),
                        results: results.as_slice(),
                    });
                    ri += 1;
                } else {
                    let (_, target, error) = &unresolved_targets[ui];
                    rows.push(CsvRow::Unresolved {
                        target: target.as_str(),
                        error: error.as_str(),
                    });
                    ui += 1;
                }
            }
            print_stdout(&renderer(&rows))
        } else {
            return usage_error("--csv is not supported for this subcommand");
        }
    } else if json {
        let mut targets: Vec<JsonTarget<'_, O>> = Vec::with_capacity(per_target.len() + unresolved_targets.len());
        let (mut ri, mut ui) = (0usize, 0usize);
        while ri < per_target.len() || ui < unresolved_targets.len() {
            let take_resolved = match (resolved_indices.get(ri), unresolved_targets.get(ui)) {
                (Some(&resolved_idx), Some((unresolved_idx, _, _))) => resolved_idx < *unresolved_idx,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_resolved {
                let (host, results) = &per_target[ri];
                targets.push(JsonTarget {
                    target: host.as_str(),
                    results: results.as_slice(),
                    error: None,
                });
                ri += 1;
            } else {
                let (_, host, error) = &unresolved_targets[ui];
                targets.push(JsonTarget {
                    target: host.as_str(),
                    results: &[],
                    error: Some(error.as_str()),
                });
                ui += 1;
            }
        }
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
    if let Some(fatal) = fatal_failure {
        let fatal_count: usize = per_target
            .iter()
            .flat_map(|(_, results)| results.iter().filter(|o| fatal(o)))
            .count();
        if fatal_count > 0 {
            eprintln!("Error: {fatal_count} probe(s) failed due to a local I/O error");
            return ExitCode::FAILURE;
        }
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

#[cfg(test)]
mod tests;
