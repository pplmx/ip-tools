//! `diagnose` subcommand handler.

use super::{parallel_map, parallel_map_with_limit, print_stdout};
use clap::ArgMatches;
use ip_tools::diagnostics::{DiagnosticInput, diagnose};
use ip_tools::dns::DnsClient;
use ip_tools::http as ip_http;
use ip_tools::http2 as ip_http2;
use ip_tools::http3 as ip_http3;
use ip_tools::model::{
    Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType, HttpObservation, ProbeResult, Severity,
    TcpObservation, TlsObservation,
};
use ip_tools::probe as ip_probe;
use ip_tools::report::{
    render_diagnoses, render_dns, render_http, render_http_plain, render_probe, render_tcp, render_tls, to_json,
};
use ip_tools::style::Style;
use ip_tools::target::Target;
use ip_tools::tcp as ip_tcp;
use ip_tools::tls as ip_tls;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

/// Which address family the pipeline probes, from `--ipv4`/`--ipv6`. The two
/// flags are mutually exclusive at parse (`conflicts_with`), so an enum is
/// exact — and keeps `diagnose_one` free of a second bool parameter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FamilyScope {
    /// Neither flag: probe every resolved address (the default).
    Both,
    /// `--ipv4`: probe only IPv4 addresses.
    V4,
    /// `--ipv6`: probe only IPv6 addresses.
    V6,
}

impl FamilyScope {
    const fn from_flags(ipv4_only: bool, ipv6_only: bool) -> Self {
        match (ipv4_only, ipv6_only) {
            (true, _) => Self::V4,
            (_, true) => Self::V6,
            _ => Self::Both,
        }
    }

    const fn keeps(self, addr: &IpAddr) -> bool {
        match self {
            Self::Both => true,
            Self::V4 => addr.is_ipv4(),
            Self::V6 => addr.is_ipv6(),
        }
    }
}

/// Full diagnostic run: collect observations across layers for one or more
/// targets, then run the deterministic engine (which performs no network I/O).
///
/// `diagnose` accepts many targets — a fleet/health sweep — running hosts
/// concurrently (bounded by `--concurrency`) and preserving input order in
/// rendered output. Single-target JSON stays the existing object; >1 target
/// emits a JSON array; `--strict` / `--fail-on` aggregate across hosts.
#[allow(clippy::too_many_lines)] // orchestration: parse, loop hosts, render
pub(super) async fn run_diagnose(sub_m: &ArgMatches, style: Style) -> ExitCode {
    // `target -` / `--header -` / `--body -` all read the same stdin; reject
    // requesting more than one source up front (the header parser runs before
    // the target list and would otherwise eat the user's target stdin).
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        eprintln!("Error: {e}");
        return ExitCode::FAILURE;
    }
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    // `--json` before the subcommand name escapes the clap conflict.
    if let Err(e) = super::ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
    let insecure = sub_m.get_flag("insecure");
    let plain = sub_m.get_flag("plain");
    let reverse = sub_m.get_flag("reverse");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");
    let concurrency = *sub_m.get_one::<usize>("concurrency").expect("concurrency has default");
    super::note_concurrency_cap(sub_m);
    let timeout = Duration::from_millis(timeout_ms);

    // `--ipv4`/`--ipv6` scope the whole pipeline to one address family (parity
    // with the per-address probe commands); the two flags conflict at parse.
    let family = FamilyScope::from_flags(sub_m.get_flag("ipv4"), sub_m.get_flag("ipv6"));
    let count = *sub_m.get_one::<usize>("count").expect("count has default");

    let default_port = if plain {
        super::DEFAULT_PLAIN_HTTP_PORT
    } else {
        super::DEFAULT_PORT
    };
    let targets = match super::parse_targets_with_port(sub_m, default_port) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if targets.is_empty() {
        eprintln!("Error: no targets to probe (the target list is empty)");
        return ExitCode::FAILURE;
    }
    // JSON shape is determined by the invocation, not by how many hosts
    // happened to resolve: a multi-target sweep that loses one host must stay
    // an array, never silently collapse into a single-object document.
    let single = targets.len() == 1;

    // A `--sni` override presents a chosen hostname as SNI (and HTTP `Host`)
    // while the probe pipeline still connects to each target's resolved
    // addresses — scoping the diagnosis to "how does this address behave *as*
    // that hostname". Resolution is unaffected; only the presented name
    // changes (per-host it falls back to that host's name).
    let sni = sub_m.try_get_one::<String>("sni").ok().flatten().cloned();
    // Request control for the HTTP phase, shared by every target.
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let headers = match super::parse_custom_headers(sub_m) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !plain && let Err(e) = super::validate_h2_h3_headers(&headers) {
        eprintln!("Error: {e}");
        return ExitCode::FAILURE;
    }
    let body = match super::parse_body(sub_m) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let custom_servers = match super::parse_custom_servers(sub_m) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let doh_endpoints: Vec<String> = sub_m
        .get_many::<String>("doh")
        .map_or_default(|vals| vals.cloned().collect());
    let dot_eps: Vec<String> = sub_m
        .get_many::<String>("dot")
        .map_or_default(|vals| vals.cloned().collect());
    if plain && insecure && doh_endpoints.is_empty() && dot_eps.is_empty() {
        eprintln!(
            "Error: --plain cannot be combined with --insecure unless --doh or --dot is configured (--insecure then only skips the encrypted resolver's certificate check)"
        );
        return ExitCode::from(2);
    }

    // Sweep the fleet: probe targets concurrently (bounded by `--concurrency`,
    // 1 keeps the original per-host sequential behavior). `parallel_map`
    // returns in completion order, so each item carries its input index and
    // the reports are re-sorted back to target order to keep the human/JSON/CSV
    // rendering deterministic. A TTY-gated per-host counter keeps a diagnose
    // fleet sweep watchable on stderr (silent when piped or a single host).
    let progress = std::sync::Arc::new(super::Progress::new(targets.len(), sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    // One shared permit pool for every probe phase across every target, so
    // `--concurrency N` bounds concurrent probes globally — not per-target
    // (`diagnose --concurrency N host1..hostT` must not fan out to N × the
    // addresses-per-target sockets). The outer per-target map keeps its own
    // parallel_map limit (targets being processed), and each inner probe
    // phase across all targets draws from this shared pool; a target task
    // never holds an inner permit across its own inner phases, so there is no
    // nested-permit deadlock.
    let probe_limit = super::shared_semaphore(concurrency);
    // Build the resolver pools once for the whole sweep (same rationale as
    // the probe commands): system config and custom resolvers are shared by
    // every target instead of being rebuilt per host.
    let has_custom_resolvers = !custom_servers.is_empty();
    let dns_client = std::sync::Arc::new(DnsClient::new(&custom_servers, timeout, 1));
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    let mut indexed: Vec<(usize, Option<DiagnoseReport>)> =
        parallel_map(targets_with_index, concurrency, move |(idx, target)| {
            let presented = sni.clone().unwrap_or_else(|| target.host.clone());
            let method = method.clone();
            let path = path.clone();
            let headers = headers.clone();
            let body = body.clone();
            let dns_client = dns_client.clone();
            let doh_endpoints = doh_endpoints.clone();
            let dot_eps = dot_eps.clone();
            let reverse = reverse;
            let progress = progress_for_tasks.clone();
            let probe_limit = probe_limit.clone();
            async move {
                let literal = target
                    .host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .is_ok();
                if !reverse
                    && literal
                    && (has_custom_resolvers || !doh_endpoints.is_empty() || !dot_eps.is_empty())
                {
                    eprintln!(
                        "Note: --server/--doh/--dot are ignored for an IP-literal forward diagnosis unless --reverse is given (the address is probed directly, nothing is resolved)"
                    );
                }
                let report = diagnose_one(
                    &target,
                    &presented,
                    &method,
                    &path,
                    &headers,
                    body.as_deref(),
                    &dns_client,
                    &doh_endpoints,
                    &dot_eps,
                    timeout,
                    probe_limit,
                    insecure,
                    plain,
                    tls_protocol,
                    max_body_bytes,
                    reverse,
                    count,
                    family,
                )
                .await;
                progress.step(&target.host);
                (idx, report)
            }
        })
        .await;
    progress.finish();
    indexed.sort_by_key(|(idx, _)| *idx);
    let unresolved = indexed.iter().filter(|(_, r)| r.is_none()).count();
    let mut reports: Vec<DiagnoseReport> = Vec::with_capacity(indexed.len());
    for (_, report) in indexed {
        if let Some(report) = report {
            reports.push(report);
        }
    }

    let strict = sub_m.get_flag("strict");
    let fail_on = match sub_m.get_one::<String>("fail-on").map(String::as_str) {
        Some("low") => Some((Severity::Low, "low")),
        Some("medium") => Some((Severity::Medium, "medium")),
        Some("high") => Some((Severity::High, "high")),
        Some(other) => {
            eprintln!("Error: invalid --fail-on severity {other:?} (expected low, medium or high)");
            return ExitCode::from(2);
        }
        None => None,
    };
    // `--strict`: any non-Healthy diagnosis across any host exits non-zero.
    // `--fail-on`: only diagnoses at or above the requested severity fail.
    let anomalies = if let Some((threshold, _)) = fail_on {
        reports
            .iter()
            .flat_map(|r| &r.diagnoses)
            .filter(|d| d.category != DiagnosticCategory::Healthy && d.severity >= threshold)
            .count()
    } else if strict {
        reports
            .iter()
            .flat_map(|r| &r.diagnoses)
            .filter(|d| d.category != DiagnosticCategory::Healthy)
            .count()
    } else {
        0
    };

    let out_ok = if csv {
        print_stdout(&render_csv(&reports))
    } else if json {
        if single {
            reports
                .first()
                .is_none_or(|report| print_stdout(&format!("{}\n", to_json(report))))
        } else {
            print_stdout(&format!("{}\n", to_json(&reports)))
        }
    } else {
        let mut text = String::new();
        for report in &reports {
            text.push_str(&report.render_human(style, plain));
        }
        print_stdout(&text)
    };
    if !out_ok {
        return ExitCode::FAILURE;
    }

    if unresolved > 0 {
        eprintln!(
            "Error: {unresolved} host(s) produced no address to probe (unresolvable, or emptied by the --ipv4/--ipv6 scope)"
        );
        return ExitCode::FAILURE;
    }
    if anomalies > 0 {
        if let Some((threshold, label)) = fail_on {
            let threshold = match threshold {
                Severity::Low => "LOW",
                Severity::Medium => "MEDIUM",
                Severity::High => "HIGH",
                Severity::Info => "INFO",
            };
            eprintln!("Error: {anomalies} diagnosis(es) at severity >= {threshold} raised (--fail-on {label})");
        } else {
            eprintln!("Error: {anomalies} anomaly diagnosis(es) raised (--strict)");
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Run the full probe + engine pipeline for a single target and build its
/// [`DiagnoseReport`]. Returns `None` (having printed a resolution error) when
/// the hostname resolves to no address.
#[allow(clippy::too_many_arguments)] // the shared request + probe configuration
#[allow(clippy::too_many_lines)] // sequential pipeline steps are clearer inline
async fn diagnose_one(
    target: &Target,
    presented: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    dns_client: &std::sync::Arc<DnsClient>,
    doh_endpoints: &[String],
    dot_eps: &[String],
    timeout: Duration,
    probe_limit: std::sync::Arc<tokio::sync::Semaphore>,
    insecure: bool,
    plain: bool,
    tls_protocol: ip_tools::tls::TlsProtocol,
    max_body_bytes: u64,
    reverse: bool,
    count: usize,
    family: FamilyScope,
) -> Option<DiagnoseReport> {
    // Resolve once: the DNS observations and the probed addresses come from
    // the same lookups. Custom `--server`/`--doh`/`--dot` resolvers are
    // included so the engine can see resolver disagreement. An IP-literal
    // target short-circuits resolution (used directly), which is what makes
    // `--sni` well-defined.
    let mut dns_obs = Vec::new();
    let mut addresses: Vec<IpAddr> = Vec::new();
    let literal = target.host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<IpAddr>() {
        addresses.push(ip);
    } else {
        let observations = super::resolve_dns_sources(
            dns_client,
            &target.host,
            &[DnsRecordType::A, DnsRecordType::Aaaa],
            doh_endpoints,
            dot_eps,
            timeout,
            insecure,
        )
        .await;
        for o in &observations {
            if o.error.is_none() {
                addresses.extend(o.records.iter().filter_map(DnsRecord::address));
            }
        }
        dns_obs.extend(observations);
        let mut seen = std::collections::HashSet::new();
        addresses.retain(|a| seen.insert(*a));
    }
    // `--ipv4`/`--ipv6` scope the pipeline to one address family: filter the
    // resolved pool before the reverse-DNS and destination stages so only the
    // chosen family's addresses are probed. The DNS evidence above still
    // records both families (resolution is unscoped, exactly like the probe
    // commands), and an IP-literal of the wrong family leaves the pool empty
    // so the usual no-address failure fires.
    let resolved_any = !addresses.is_empty();
    addresses.retain(|a| family.keeps(a));
    if addresses.is_empty() {
        // Two distinct failures deserve distinct messages: the hostname truly
        // did not resolve (any resolver, any family), vs. it resolved but the
        // `--ipv4`/`--ipv6` scope emptied the pool (a real "no IPv6 records"
        // condition, not a resolver failure).
        if resolved_any {
            let fam = match family {
                FamilyScope::V4 => "IPv4",
                FamilyScope::V6 => "IPv6",
                FamilyScope::Both => "",
            };
            eprintln!(
                "Error: target {} resolves, but the --ipv4/--ipv6 scope leaves no {fam} addresses to probe",
                target.host
            );
        } else {
            eprintln!(
                "Error: hostname {} did not resolve to any address via the system resolver, --server, --doh, or --dot resolvers",
                target.host
            );
        }
        return None;
    }
    // Canonical address order, once, so every downstream stage that derives
    // from this pool (reverse-DNS rows, destination list, and the report
    // observations below) is deterministic across runs — despite the probes
    // themselves completing in whatever order the scheduler finished them.
    addresses.sort();

    // `--reverse`: add reverse-DNS (PTR) names to the DNS evidence stack so
    // the operator can see what hostname rDNS maps an address to. An IP-literal
    // target reverses itself; a hostname target reverses each resolved address
    // (--reverse is never silently ignored). Each row is labeled with the
    // address being reversed. Evidence only — an absent PTR is normal for many
    // addresses, so it never raises an anomaly and `--strict` is unaffected.
    if reverse {
        // An IP-literal target reverses itself; a hostname target reverses each
        // resolved address (so --reverse is never silently ignored).
        let reverse_addresses: Vec<IpAddr> = target
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map_or_else(|_| addresses.clone(), |ip| vec![ip]);
        for ip in reverse_addresses {
            let query_name = super::dns::reverse_zone(ip);
            let mut rev_obs = super::resolve_dns_sources(
                dns_client,
                &query_name,
                &[DnsRecordType::Ptr],
                doh_endpoints,
                dot_eps,
                timeout,
                insecure,
            )
            .await;
            for o in &mut rev_obs {
                o.hostname.clone_from(&ip.to_string());
            }
            dns_obs.extend(rev_obs);
        }
    }
    let destinations: Vec<SocketAddr> = addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip, target.port))
        .collect();

    let tcp_fut = parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| async move {
        ip_tcp::probe(d, timeout).await
    });
    // `--plain`: the endpoint is cleartext HTTP, so there is no TLS handshake
    // to observe — running it would only raise a false "handshake fails where
    // TCP connects" verdict. The TLS evidence stack is left empty and the HTTP
    // phase + stability repeat probe the endpoint over cleartext HTTP/1.1.
    let tls_fut = async {
        if plain {
            Vec::new()
        } else {
            let sni = presented.to_string();
            parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| {
                let sni = sni.clone();
                let tls_protocol = tls_protocol;
                async move {
                    if insecure {
                        ip_tls::probe_insecure_with_version(d, &sni, timeout, tls_protocol).await
                    } else {
                        ip_tls::probe_with_version(d, &sni, timeout, tls_protocol).await
                    }
                }
            })
            .await
        }
    };
    let http_fut = collect_http_probes(
        destinations.clone(),
        presented,
        method,
        path,
        headers,
        body,
        probe_limit.clone(),
        timeout,
        insecure,
        plain,
        tls_protocol,
        max_body_bytes,
    );
    // TCP, TLS and HTTP probes are independent single-shot observations; run
    // them concurrently under the shared `--concurrency` semaphore instead of
    // paying every protocol's timeout sequentially. The stability repeat phase
    // stays after this join so repeated latency samples are not contaminated by
    // the other phases in the same target.
    let (mut tcp_obs, mut tls_obs, http_obs) = tokio::join!(tcp_fut, tls_fut, http_fut);
    tcp_obs.sort_by_key(|o| o.destination);
    tls_obs.sort_by_key(|o| o.destination);

    // The repeated-probe phase measures per-address stability over `--count`
    // attempts (default 3). Keep the TCP transport repeat (which
    // `intermittent_rules` uses for transport flapping) and add an HTTP/1.1
    // status repeat, so `http_status_flapping` can catch a transport-healthy
    // endpoint that flaps its HTTP status (200 <-> 503) across attempts —
    // invisible to TCP pass/fail alone. A larger `--count` gives a longer
    // observation window for subtler instability.
    let (header_host, header_method, header_path, header_headers, header_body) = (
        presented.to_string(),
        method.to_string(),
        path.to_string(),
        headers.to_vec(),
        body.map(<[u8]>::to_vec),
    );
    // Each `parallel_map` closure is `Fn` (re-invoked per destination), so it
    // must clone the captured request shape before the `async move`.
    let mut probe_obs: Vec<ProbeResult> =
        parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| {
            let (host, method, path, headers, body) = (
                header_host.clone(),
                header_method.clone(),
                header_path.clone(),
                header_headers.clone(),
                header_body.clone(),
            );
            async move {
                let header_refs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                // `--plain`: the stability repeat probes cleartext HTTP/1.1 (no
                // handshake), so a plaintext endpoint's status/latency stability
                // is observed truthfully instead of failing at the handshake.
                let http = if plain {
                    ip_probe::http_repeat_plain(d, &host, &method, &path, &header_refs, body.as_deref(), count, timeout)
                        .await
                } else {
                    ip_probe::http_repeat_with_version(
                        d,
                        &host,
                        &method,
                        &path,
                        &header_refs,
                        body.as_deref(),
                        count,
                        timeout,
                        insecure,
                        tls_protocol,
                    )
                    .await
                };
                [ip_probe::tcp_repeat(d, count, timeout).await, http]
            }
        })
        .await
        .into_iter()
        .flatten()
        .collect();
    // Stable by destination: the two entries from one destination (TCP
    // transport, HTTP status) keep their relative order, while the whole
    // vector matches the canonical `addresses` order above.
    probe_obs.sort_by_key(|o| o.destination);

    let input = DiagnosticInput {
        hostname: &target.host,
        dns: &dns_obs,
        tcp: &tcp_obs,
        tls: &tls_obs,
        http: &http_obs,
        probes: &probe_obs,
    };
    let diagnoses = diagnose(&input);

    Some(DiagnoseReport {
        target: target.host.clone(),
        diagnoses,
        dns: dns_obs,
        tcp: tcp_obs,
        tls: tls_obs,
        http: http_obs,
        probes: probe_obs,
    })
}

/// Aggregated JSON report: full raw observations (evidence) plus diagnoses.
#[derive(Serialize)]
struct DiagnoseReport {
    target: String,
    diagnoses: Vec<Diagnosis>,
    dns: Vec<DnsObservation>,
    tcp: Vec<TcpObservation>,
    tls: Vec<TlsObservation>,
    http: Vec<HttpObservation>,
    probes: Vec<ProbeResult>,
}

impl DiagnoseReport {
    /// Render the full evidence stack (DNS, TCP, TLS, HTTP/1.1+2+3, repeated
    /// probes) and the verdicts as human text, so multi-target output is the
    /// concatenation of each host's report.
    fn render_human(&self, style: Style, plain: bool) -> String {
        // The DNS heading is kept even for an IP-literal target with no
        // resolver observations: it identifies the report block (and peers
        // with human output from earlier releases).
        let mut out = render_dns(&style, &self.target, &self.dns);
        out.push_str(&render_tcp(&style, &self.tcp));
        // `--plain` skips the TLS phase entirely; do not print an empty TLS
        // section heading as if the probe had run.
        if !plain && !self.tls.is_empty() {
            out.push_str(&render_tls(&style, &self.tls));
        }
        // A `--plain` run has no TLS layer and so is headed `HTTP`, not
        // `HTTPS` (see `render_http_plain`).
        let http_section = if plain {
            render_http_plain(&style, &self.http)
        } else {
            render_http(&style, &self.http)
        };
        out.push_str(&http_section);
        out.push_str(&render_probe(&style, &self.probes));
        out.push_str(&render_diagnoses(&style, &self.diagnoses));
        out
    }
}

/// Escape a single CSV field: quote it when it contains a comma, quote, or
/// newline, doubling embedded quotes (RFC 4180).
use super::csv_field;

/// Render every diagnosis across every report as CSV rows: a header line then
/// one `host,severity,category,confidence,summary,evidence,possible_causes`
/// row per diagnosis. The evidence and possible causes (the "why" behind the
/// verdict, which the human/JSON output carry) are semicolon-joined into a
/// single cell each, so a spreadsheet fleet sweep keeps the reasoning, not
/// just the category. A host with several verdicts (e.g. IP-literal
/// two-family rows) yields several rows, so a spreadsheet can pivot on `host`.
fn render_csv(reports: &[DiagnoseReport]) -> String {
    let mut out = String::from("host,severity,category,confidence,summary,evidence,possible_causes\n");
    for report in reports {
        for d in &report.diagnoses {
            out.push_str(&csv_field(&report.target));
            out.push(',');
            out.push_str(&csv_field(&serde_enum(&d.severity)));
            out.push(',');
            out.push_str(&csv_field(&serde_enum(&d.category)));
            out.push(',');
            out.push_str(&csv_field(&serde_enum(&d.confidence)));
            out.push(',');
            out.push_str(&csv_field(&d.summary));
            out.push(',');
            out.push_str(&csv_field(&join_semis(d.evidence.iter().map(|e| e.detail.as_str()))));
            out.push(',');
            out.push_str(&csv_field(&join_semis(d.possible_causes.iter().map(String::as_str))));
            out.push('\n');
        }
    }
    out
}

/// Render an enum value exactly as its JSON serialization (the diagnostics
/// enums carry `#[serde(rename_all = ...)]`: `HIGH`, `total_connectivity_loss`,
/// ...), so a CSV row pivots against the `--json` output — `Debug`'s `High` /
/// `TotalConnectivityLoss` spellings would silently diverge.
fn serde_enum<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Join a list of strings with "; " for a single CSV cell (empty when the
/// list is empty), mirroring the semicolon-join the probe status column uses.
fn join_semis<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut parts = Vec::new();
    for s in items {
        parts.push(s);
    }
    parts.join("; ")
}

/// Probe HTTP/1.1, HTTP/2 and HTTP/3 for every address, concatenated.
// The request shape (host/method/path/headers) mirrors the underlying probes;
// the arity is a deliberate, readable signature rather than a hidden struct.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)] // sequential per-protocol parallel probes are clearer inline
async fn collect_http_probes(
    destinations: Vec<SocketAddr>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    probe_limit: std::sync::Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    insecure: bool,
    plain: bool,
    tls_protocol: ip_tools::tls::TlsProtocol,
    max_body_bytes: u64,
) -> Vec<HttpObservation> {
    // Each `parallel_map` closure is `move` and spawns `'static` futures, so
    // every captured value (host, method, path, headers) must be an owned
    // clone per protocol that the `async move` block can take.
    let (host_1, host_2, host_3) = (host.to_string(), host.to_string(), host.to_string());
    let (method_1, method_2, method_3) = (method.to_string(), method.to_string(), method.to_string());
    let (path_1, path_2, path_3) = (path.to_string(), path.to_string(), path.to_string());
    let (headers_1, headers_2, headers_3) = (headers.to_vec(), headers.to_vec(), headers.to_vec());
    let (body_1, body_2, body_3) = (
        body.map(<[u8]>::to_vec),
        body.map(<[u8]>::to_vec),
        body.map(<[u8]>::to_vec),
    );
    let (dest_1, dest_2, dest_3) = (destinations.clone(), destinations.clone(), destinations);
    let (limit_1, limit_2, limit_3) = (probe_limit.clone(), probe_limit.clone(), probe_limit);

    let http1_fut = async move {
        parallel_map_with_limit(dest_1, limit_1, move |d| {
            let (host, method, path, headers, body) = (
                host_1.clone(),
                method_1.clone(),
                path_1.clone(),
                headers_1.clone(),
                body_1.clone(),
            );
            async move {
                let header_refs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                if plain {
                    // `--plain`: cleartext HTTP/1.1 only (no TLS handshake), the
                    // same probe `http --plain` uses — http2/http3 are TLS-only
                    // protocols and are skipped below.
                    ip_http::probe_plain_output(
                        d,
                        &host,
                        &method,
                        &path,
                        &header_refs,
                        body.as_deref(),
                        timeout,
                        max_body_bytes,
                        None,
                    )
                    .await
                } else if insecure {
                    ip_http::probe_insecure_with_version_output(
                        d,
                        &host,
                        &method,
                        &path,
                        &header_refs,
                        body.as_deref(),
                        timeout,
                        tls_protocol,
                        max_body_bytes,
                        None,
                    )
                    .await
                } else {
                    ip_http::probe_with_version_output(
                        d,
                        &host,
                        &method,
                        &path,
                        &header_refs,
                        body.as_deref(),
                        timeout,
                        tls_protocol,
                        max_body_bytes,
                        None,
                    )
                    .await
                }
            }
        })
        .await
    };

    let http2_fut = async move {
        if plain {
            Vec::new()
        } else {
            parallel_map_with_limit(dest_2, limit_2, move |d| {
                let (host, method, path, headers, body) = (
                    host_2.clone(),
                    method_2.clone(),
                    path_2.clone(),
                    headers_2.clone(),
                    body_2.clone(),
                );
                async move {
                    let header_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    if insecure {
                        ip_http2::probe_insecure_with_version_output(
                            d,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            tls_protocol,
                            max_body_bytes,
                            None,
                        )
                        .await
                    } else {
                        ip_http2::probe_with_version_output(
                            d,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            tls_protocol,
                            max_body_bytes,
                            None,
                        )
                        .await
                    }
                }
            })
            .await
        }
    };

    let http3_fut = async move {
        if plain {
            Vec::new()
        } else {
            parallel_map_with_limit(dest_3, limit_3, move |d| {
                let (host, method, path, headers, body) = (
                    host_3.clone(),
                    method_3.clone(),
                    path_3.clone(),
                    headers_3.clone(),
                    body_3.clone(),
                );
                async move {
                    let header_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    if insecure {
                        ip_http3::probe_insecure_output(
                            d,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            max_body_bytes,
                            None,
                        )
                        .await
                    } else {
                        ip_http3::probe_output(
                            d,
                            &host,
                            &method,
                            &path,
                            &header_refs,
                            body.as_deref(),
                            timeout,
                            max_body_bytes,
                            None,
                        )
                        .await
                    }
                }
            })
            .await
        }
    };

    let (mut http1, mut http2, mut http3) = tokio::join!(http1_fut, http2_fut, http3_fut);

    // Deterministic per protocol: each vector arrives in JoinSet completion
    // order; within a protocol group the rows are re-sorted to the canonical
    // `addresses` order so the evidence stack spans runs identically.
    http1.sort_by_key(|o| o.destination);
    http2.sort_by_key(|o| o.destination);
    http3.sort_by_key(|o| o.destination);

    let mut out = http1;
    if !plain {
        // http2/http3 are TLS-only protocols — under `--plain` they cannot
        // probe (cleartext h2c is a separate, larger feature and out of scope).
        out.extend(http2);
        out.extend(http3);
    }
    out
}
