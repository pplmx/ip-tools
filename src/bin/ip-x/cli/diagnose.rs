use super::output::{JsonEnvelope, csv_field, print_json, print_stdout};
use super::parallel::{note_concurrency_cap, parallel_map, parallel_map_with_limit, shared_semaphore};
use clap::ArgMatches;
use ip_x::diagnostics::{DiagnosticInput, diagnose};
use ip_x::dns::DnsClient;
use ip_x::http as ip_http;
use ip_x::http::{HttpProbeOptions, HttpTrust};
use ip_x::http2 as ip_http2;
use ip_x::http3 as ip_http3;
use ip_x::model::{
    Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType, HttpObservation, ProbeResult, Severity,
    TcpObservation, TlsObservation,
};
use ip_x::probe as ip_probe;
use ip_x::report::{
    render_diagnoses, render_dns, render_http, render_http_plain, render_probe, render_tcp, render_tls,
};
use ip_x::style::Style;
use ip_x::target::{Target, strip_host_brackets};
use ip_x::tcp as ip_tcp;
use ip_x::tls as ip_tls;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FamilyScope {
    Both,
    V4,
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

#[allow(clippy::too_many_lines)] // orchestration: parse, loop hosts, render
pub(super) async fn run_diagnose(sub_m: &ArgMatches, style: Style) -> ExitCode {
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        return super::usage_error(e);
    }
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    if let Err(e) = super::ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
    let insecure = sub_m.get_flag("insecure");
    let plain = sub_m.get_flag("plain");
    if let Some(code) = super::check_plain_insecure(sub_m) {
        return code;
    }
    let reverse = sub_m.get_flag("reverse");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    let max_body_bytes = *sub_m
        .get_one::<u64>("max-body-bytes")
        .expect("max-body-bytes has default");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");
    let concurrency = *sub_m.get_one::<usize>("concurrency").expect("concurrency has default");
    note_concurrency_cap(sub_m);
    let timeout = Duration::from_millis(timeout_ms);

    let family = FamilyScope::from_flags(sub_m.get_flag("ipv4"), sub_m.get_flag("ipv6"));
    let count = *sub_m.get_one::<usize>("count").expect("count has default");

    let default_port = if plain {
        super::DEFAULT_PLAIN_HTTP_PORT
    } else {
        super::DEFAULT_PORT
    };
    let targets = match super::parse_targets_with_port(sub_m, default_port) {
        Ok(t) => t,
        Err(e) => return super::usage_error(e),
    };
    if targets.is_empty() {
        return super::usage_error("no targets to probe (the target list is empty)");
    }
    let sni = sub_m.try_get_one::<String>("sni").ok().flatten().cloned();
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let headers = Arc::new(match super::parse_custom_headers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    });
    if !plain && let Err(e) = ip_x::http::validate_h2_h3_request_headers(&headers) {
        return super::usage_error(e);
    }
    let body = Arc::new(match super::parse_body(sub_m) {
        Ok(b) => b,
        Err(e) => return super::usage_error(e),
    });
    let custom_servers = match super::parse_custom_servers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    };
    let doh_endpoints: Arc<[String]> = sub_m
        .get_many::<String>("doh")
        .map_or_default(|vals| vals.cloned().collect::<Vec<_>>())
        .into();
    let dot_eps: Arc<[String]> = sub_m
        .get_many::<String>("dot")
        .map_or_default(|vals| vals.cloned().collect::<Vec<_>>())
        .into();
    if !reverse
        && (!custom_servers.is_empty() || !doh_endpoints.is_empty() || !dot_eps.is_empty())
        && targets
            .iter()
            .any(|t| strip_host_brackets(&t.host).parse::<IpAddr>().is_ok())
    {
        eprintln!(
            "Note: --server/--doh/--dot are ignored for an IP-literal forward diagnosis unless --reverse is given (the address is probed directly, nothing is resolved)"
        );
    }
    let progress = Arc::new(super::Progress::new(targets.len(), sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    let probe_limit = shared_semaphore(concurrency);
    let dns_client = Arc::new(DnsClient::new(&custom_servers, timeout, 1));
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    let mut indexed: Vec<(usize, DiagnoseReport)> =
        parallel_map(targets_with_index, concurrency, move |(idx, target)| {
            let presented = sni.clone().unwrap_or_else(|| target.host.clone());
            let reported_target = reported_target(&target, default_port);
            let method = method.clone();
            let path = path.clone();
            let headers = Arc::clone(&headers);
            let body = Arc::clone(&body);
            let dns_client = Arc::clone(&dns_client);
            let doh_endpoints = Arc::clone(&doh_endpoints);
            let dot_eps = Arc::clone(&dot_eps);
            let reverse = reverse;
            let progress = progress_for_tasks.clone();
            let probe_limit = probe_limit.clone();
            async move {
                let report = diagnose_one(DiagnoseRequest {
                    target: &target,
                    reported_target: &reported_target,
                    presented: &presented,
                    method: &method,
                    path: &path,
                    headers: headers.as_slice(),
                    body: body.as_deref(),
                    dns_client: &dns_client,
                    doh_endpoints: &doh_endpoints,
                    dot_eps: &dot_eps,
                    timeout,
                    probe_limit,
                    insecure,
                    plain,
                    tls_protocol,
                    max_body_bytes,
                    reverse,
                    count,
                    family,
                })
                .await;
                progress.step(&target.host);
                (idx, report)
            }
        })
        .await;
    progress.finish();
    indexed.sort_by_key(|(idx, _)| *idx);
    let unresolved = indexed.iter().filter(|(_, r)| r.error.is_some()).count();
    let mut reports: Vec<DiagnoseReport> = Vec::with_capacity(indexed.len());
    for (_, report) in indexed {
        reports.push(report);
    }
    for report in &reports {
        if let Some(error) = &report.error {
            eprintln!("Error: {error}");
        }
    }

    let strict = sub_m.get_flag("strict");
    let fail_on = match sub_m.get_one::<String>("fail-on").map(String::as_str) {
        Some("low") => Some((Severity::Low, "low")),
        Some("medium") => Some((Severity::Medium, "medium")),
        Some("high") => Some((Severity::High, "high")),
        Some(other) => {
            return super::usage_error(format!(
                "invalid --fail-on severity {other:?} (expected low, medium or high)"
            ));
        }
        None => None,
    };
    let anomalies = if let Some((threshold, _)) = fail_on {
        reports
            .iter()
            .filter(|r| r.error.is_none())
            .flat_map(|r| &r.diagnoses)
            .filter(|d| d.category != DiagnosticCategory::Healthy && d.severity >= threshold)
            .count()
    } else if strict {
        reports
            .iter()
            .filter(|r| r.error.is_none())
            .flat_map(|r| &r.diagnoses)
            .filter(|d| d.category != DiagnosticCategory::Healthy)
            .count()
    } else {
        0
    };

    let out_ok = if csv {
        print_stdout(&render_csv(&reports))
    } else if json {
        print_json(&JsonEnvelope::new(&reports))
    } else {
        let mut text = String::new();
        for report in reports.iter().filter(|r| r.error.is_none()) {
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

struct DiagnoseRequest<'a> {
    target: &'a Target,
    reported_target: &'a str,
    presented: &'a str,
    method: &'a str,
    path: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a [u8]>,
    dns_client: &'a std::sync::Arc<DnsClient>,
    doh_endpoints: &'a [String],
    dot_eps: &'a [String],
    timeout: Duration,
    probe_limit: std::sync::Arc<tokio::sync::Semaphore>,
    insecure: bool,
    plain: bool,
    tls_protocol: ip_x::tls::TlsProtocol,
    max_body_bytes: u64,
    reverse: bool,
    count: usize,
    family: FamilyScope,
}

#[allow(clippy::too_many_lines)] // sequential pipeline steps are clearer inline
async fn diagnose_one(request: DiagnoseRequest<'_>) -> DiagnoseReport {
    let DiagnoseRequest {
        target,
        reported_target,
        presented,
        method,
        path,
        headers,
        body,
        dns_client,
        doh_endpoints,
        dot_eps,
        timeout,
        probe_limit,
        insecure,
        plain,
        tls_protocol,
        max_body_bytes,
        reverse,
        count,
        family,
    } = request;
    let mut dns_obs = Vec::new();
    let mut addresses: Vec<IpAddr> = Vec::new();
    let literal = strip_host_brackets(&target.host);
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
    let resolved_any = !addresses.is_empty();
    addresses.retain(|a| family.keeps(a));
    if addresses.is_empty() {
        let error = if resolved_any {
            let fam = match family {
                FamilyScope::V4 => "IPv4",
                FamilyScope::V6 => "IPv6",
                FamilyScope::Both => "",
            };
            format!(
                "target {} resolves, but the --ipv4/--ipv6 scope leaves no {fam} addresses to probe",
                target.host
            )
        } else {
            let details: Vec<String> = dns_obs
                .iter()
                .filter_map(|observation| {
                    observation.error.as_ref().map(|error| {
                        format!(
                            "{} ({}): {}",
                            observation.resolver.label(),
                            observation.record_type,
                            error.message
                        )
                    })
                })
                .collect();
            let detail = if details.is_empty() {
                String::new()
            } else {
                format!(" ({})", details.join("; "))
            };
            format!(
                "hostname {} did not resolve to any address via the system resolver, --server, --doh, or --dot resolvers{detail}",
                target.host
            )
        };
        let diagnoses: Vec<Diagnosis> = if resolved_any {
            Vec::new()
        } else {
            let input = DiagnosticInput {
                hostname: &target.host,
                dns: &dns_obs,
                tcp: &[],
                tls: &[],
                http: &[],
                probes: &[],
            };
            diagnose(&input)
                .into_iter()
                .filter(|d| d.category != DiagnosticCategory::Healthy && d.rule != "unknown_no_observations")
                .collect()
        };
        return DiagnoseReport {
            target: reported_target.to_string(),
            error: Some(error),
            diagnoses,
            dns: dns_obs,
            tcp: Vec::new(),
            tls: Vec::new(),
            http: Vec::new(),
            probes: Vec::new(),
        };
    }
    addresses.sort();

    if reverse {
        let reverse_addresses: Vec<IpAddr> = strip_host_brackets(&target.host)
            .parse::<IpAddr>()
            .map_or_else(|_| addresses.clone(), |ip| vec![ip]);
        let reverse_client = Arc::clone(dns_client);
        let https_endpoints: Arc<[String]> = doh_endpoints.into();
        let tls_endpoints: Arc<[String]> = dot_eps.into();
        let mut reverse_rows: Vec<(usize, Vec<DnsObservation>)> = parallel_map_with_limit(
            reverse_addresses.into_iter().enumerate().collect(),
            probe_limit.clone(),
            move |(index, ip)| {
                let client = Arc::clone(&reverse_client);
                let https = Arc::clone(&https_endpoints);
                let tls = Arc::clone(&tls_endpoints);
                async move {
                    let query_name = super::dns::reverse_zone(ip);
                    let mut observations = super::resolve_dns_sources(
                        &client,
                        &query_name,
                        &[DnsRecordType::Ptr],
                        &https,
                        &tls,
                        timeout,
                        insecure,
                    )
                    .await;
                    let ip_text = ip.to_string();
                    for observation in &mut observations {
                        observation.hostname.clone_from(&ip_text);
                    }
                    (index, observations)
                }
            },
        )
        .await;
        reverse_rows.sort_by_key(|(index, _)| *index);
        dns_obs.extend(reverse_rows.into_iter().flat_map(|(_, observations)| observations));
    }
    let destinations: Vec<SocketAddr> = addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip, target.port))
        .collect();

    let tcp_fut = parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| async move {
        ip_tcp::probe(d, timeout).await
    });
    let tls_fut = async {
        if plain {
            Vec::new()
        } else {
            let sni: Arc<str> = Arc::from(presented);
            parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| {
                let sni = Arc::clone(&sni);
                async move {
                    if insecure {
                        ip_tls::probe_insecure_with_version(d, sni.as_ref(), timeout, tls_protocol).await
                    } else {
                        ip_tls::probe_with_version(d, sni.as_ref(), timeout, tls_protocol).await
                    }
                }
            })
            .await
        }
    };
    let shared_http = Arc::new(SharedHttpRequest {
        host: presented.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        headers: headers.to_vec(),
        body: body.map(<[u8]>::to_vec),
    });
    let http_fut = collect_http_probes(HttpProbeRequest {
        destinations: destinations.clone(),
        request: Arc::clone(&shared_http),
        probe_limit: probe_limit.clone(),
        timeout,
        insecure,
        plain,
        tls_protocol,
        max_body_bytes,
    });
    let (mut tcp_obs, mut tls_obs, http_obs) = tokio::join!(tcp_fut, tls_fut, http_fut);
    tcp_obs.sort_by_key(|o| o.destination);
    tls_obs.sort_by_key(|o| o.destination);

    let repeat_request = Arc::clone(&shared_http);
    let mut probe_obs: Vec<ProbeResult> =
        parallel_map_with_limit(destinations.clone(), probe_limit.clone(), move |d| {
            let request = Arc::clone(&repeat_request);
            async move {
                let header_refs = request.header_refs();
                let options = HttpProbeOptions::new(&request.host, &request.method, &request.path, timeout)
                    .headers(&header_refs)
                    .body(request.body.as_deref())
                    .plain(plain)
                    .protocol(tls_protocol)
                    .trust(if insecure {
                        HttpTrust::Insecure
                    } else {
                        HttpTrust::SystemRoots
                    })
                    .max_body_bytes(max_body_bytes);
                let http = ip_probe::http_repeat_with_options(d, options, count).await;
                [ip_probe::tcp_repeat(d, count, timeout).await, http]
            }
        })
        .await
        .into_iter()
        .flatten()
        .collect();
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

    DiagnoseReport {
        target: reported_target.to_string(),
        error: None,
        diagnoses,
        dns: dns_obs,
        tcp: tcp_obs,
        tls: tls_obs,
        http: http_obs,
        probes: probe_obs,
    }
}

#[derive(Serialize)]
struct DiagnoseReport {
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    diagnoses: Vec<Diagnosis>,
    dns: Vec<DnsObservation>,
    tcp: Vec<TcpObservation>,
    tls: Vec<TlsObservation>,
    http: Vec<HttpObservation>,
    probes: Vec<ProbeResult>,
}

impl DiagnoseReport {
    fn render_human(&self, style: Style, plain: bool) -> String {
        let mut out = render_dns(&style, &self.target, &self.dns);
        out.push_str(&render_tcp(&style, &self.tcp));
        if !plain && !self.tls.is_empty() {
            out.push_str(&render_tls(&style, &self.tls));
        }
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

fn render_csv(reports: &[DiagnoseReport]) -> String {
    let mut out = String::from("host,severity,category,confidence,rule,summary,evidence,possible_causes,error\n");
    for report in reports {
        let error = report.error.as_deref().unwrap_or("");
        if report.diagnoses.is_empty() && !error.is_empty() {
            out.push_str(&csv_field(&report.target));
            out.push(',');
            for _ in 0..7 {
                out.push(',');
            }
            out.push_str(&csv_field(error));
            out.push('\n');
            continue;
        }
        for d in &report.diagnoses {
            out.push_str(&csv_field(&report.target));
            out.push(',');
            out.push_str(&csv_field(d.severity.as_str()));
            out.push(',');
            out.push_str(&csv_field(d.category.as_str()));
            out.push(',');
            out.push_str(&csv_field(d.confidence.as_str()));
            out.push(',');
            out.push_str(&csv_field(d.rule));
            out.push(',');
            out.push_str(&csv_field(&d.summary));
            out.push(',');
            out.push_str(&csv_field(&join_semis(d.evidence.iter().map(|e| e.detail.as_str()))));
            out.push(',');
            out.push_str(&csv_field(&join_semis(d.possible_causes.iter().map(String::as_str))));
            out.push(',');
            out.push_str(&csv_field(error));
            out.push('\n');
        }
    }
    out
}

fn join_semis<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut parts = Vec::new();
    for s in items {
        parts.push(s);
    }
    parts.join("; ")
}

fn reported_target(target: &Target, default_port: u16) -> String {
    if target.port == default_port {
        return target.host.clone();
    }
    let host = strip_host_brackets(&target.host);
    if host.contains(':') {
        format!("[{host}]:{}", target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    }
}

struct SharedHttpRequest {
    host: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

impl SharedHttpRequest {
    fn header_refs(&self) -> Vec<(&str, &str)> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }
}

struct HttpProbeRequest {
    destinations: Vec<SocketAddr>,
    request: Arc<SharedHttpRequest>,
    probe_limit: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    insecure: bool,
    plain: bool,
    tls_protocol: ip_x::tls::TlsProtocol,
    max_body_bytes: u64,
}

#[allow(clippy::too_many_lines)]
async fn collect_http_probes(request: HttpProbeRequest) -> Vec<HttpObservation> {
    let HttpProbeRequest {
        destinations,
        request: shared_request,
        probe_limit,
        timeout,
        insecure,
        plain,
        tls_protocol,
        max_body_bytes,
    } = request;
    let (dest_1, dest_2, dest_3) = (destinations.clone(), destinations.clone(), destinations);
    let (limit_1, limit_2, limit_3) = (probe_limit.clone(), probe_limit.clone(), probe_limit);

    let http1_request = Arc::clone(&shared_request);
    let http1_fut = async move {
        parallel_map_with_limit(dest_1, limit_1, move |d| {
            let request = Arc::clone(&http1_request);
            async move {
                let header_refs = request.header_refs();
                if plain {
                    ip_http::probe_plain_output(
                        d,
                        &request.host,
                        &request.method,
                        &request.path,
                        &header_refs,
                        request.body.as_deref(),
                        timeout,
                        max_body_bytes,
                        None,
                    )
                    .await
                } else if insecure {
                    ip_http::probe_insecure_with_version_output(
                        d,
                        &request.host,
                        &request.method,
                        &request.path,
                        &header_refs,
                        request.body.as_deref(),
                        timeout,
                        tls_protocol,
                        max_body_bytes,
                        None,
                    )
                    .await
                } else {
                    ip_http::probe_with_version_output(
                        d,
                        &request.host,
                        &request.method,
                        &request.path,
                        &header_refs,
                        request.body.as_deref(),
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

    let http2_request = Arc::clone(&shared_request);
    let http2_fut = async move {
        if plain {
            Vec::new()
        } else {
            parallel_map_with_limit(dest_2, limit_2, move |d| {
                let request = Arc::clone(&http2_request);
                async move {
                    let header_refs = request.header_refs();
                    if insecure {
                        ip_http2::probe_insecure_with_version_output(
                            d,
                            &request.host,
                            &request.method,
                            &request.path,
                            &header_refs,
                            request.body.as_deref(),
                            timeout,
                            tls_protocol,
                            max_body_bytes,
                            None,
                        )
                        .await
                    } else {
                        ip_http2::probe_with_version_output(
                            d,
                            &request.host,
                            &request.method,
                            &request.path,
                            &header_refs,
                            request.body.as_deref(),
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

    let http3_request = Arc::clone(&shared_request);
    let http3_fut = async move {
        if plain {
            Vec::new()
        } else {
            parallel_map_with_limit(dest_3, limit_3, move |d| {
                let request = Arc::clone(&http3_request);
                async move {
                    let header_refs = request.header_refs();
                    if insecure {
                        ip_http3::probe_insecure_output(
                            d,
                            &request.host,
                            &request.method,
                            &request.path,
                            &header_refs,
                            request.body.as_deref(),
                            timeout,
                            max_body_bytes,
                            None,
                        )
                        .await
                    } else {
                        ip_http3::probe_output(
                            d,
                            &request.host,
                            &request.method,
                            &request.path,
                            &header_refs,
                            request.body.as_deref(),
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

    http1.sort_by_key(|o| o.destination);
    http2.sort_by_key(|o| o.destination);
    http3.sort_by_key(|o| o.destination);

    let mut out = http1;
    if !plain {
        out.extend(http2);
        out.extend(http3);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::reported_target;
    use ip_x::target::Target;

    #[test]
    fn reported_target_keeps_non_default_port_and_default_spelling() {
        let cases = [
            ("example.com", 443, "example.com"),
            ("example.com:8443", 443, "example.com:8443"),
            ("192.0.2.1:8443", 443, "192.0.2.1:8443"),
            ("[2001:db8::1]:8443", 443, "[2001:db8::1]:8443"),
            ("10.0.0.5:8080", 80, "10.0.0.5:8080"),
        ];
        for (input, default_port, expected) in cases {
            let target = Target::parse(input, default_port).expect("target parses");
            assert_eq!(reported_target(&target, default_port), expected);
        }
    }
}
