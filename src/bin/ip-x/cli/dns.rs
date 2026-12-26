use super::output::{JsonEnvelope, csv_field, failure_counts_csv, print_json, print_stdout, push_latency_csv};
use super::parallel::{note_concurrency_cap, parallel_map};
use super::parse_custom_servers;
use super::resolve::dedup_preserving_order;
use clap::ArgMatches;
use ip_x::dns::{DnsClient, aggregate_repeat};
use ip_x::model::{DnsObservation, DnsRecord, DnsRecordType, DnsRepeatResult, LatencyStats, ResolverKind};
use ip_x::report::{render_dns, render_dns_repeat};
use ip_x::style::Style;
use ip_x::target::{Target, strip_host_brackets};
use serde::Serialize;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

#[allow(clippy::too_many_lines)] // orchestration: parse, loop hosts, render
pub(super) async fn run_dns(sub_m: &ArgMatches, style: Style) -> ExitCode {
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    let strict = sub_m.get_flag("strict");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");
    let timeout = Duration::from_millis(timeout_ms);

    if sub_m.get_flag("insecure") && !super::has_encrypted_resolver(sub_m) {
        return super::usage_error(
            "--insecure has no effect without --doh or --dot (it only skips encrypted DNS endpoint certificate validation)",
        );
    }

    let targets = match super::parse_targets_with_port(sub_m, 0).await {
        Ok(t) => t,
        Err(e) => return super::usage_error(e),
    };
    if targets.is_empty() {
        return super::usage_error("no targets to probe (the target list is empty)");
    }
    for t in &targets {
        if t.port != 0 {
            eprintln!(
                "Note: ignoring the :{} port of {} (DNS queries a resolver, not the target's port)",
                t.port, t.host
            );
        }
    }

    let custom = match parse_custom_servers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    };
    let only_v4 = sub_m.get_flag("ipv4");
    let only_v6 = sub_m.get_flag("ipv6");
    let insecure = sub_m.get_flag("insecure");
    let doh_endpoints: Vec<String> = dedup_preserving_order(
        sub_m
            .get_many::<String>("doh")
            .map_or_default(std::iter::Iterator::cloned),
    );
    let dot_eps: Vec<String> = dedup_preserving_order(
        sub_m
            .get_many::<String>("dot")
            .map_or_default(std::iter::Iterator::cloned),
    );
    let count = *sub_m.get_one::<usize>("count").expect("count has default");
    let concurrency = *sub_m.get_one::<usize>("concurrency").expect("concurrency has default");
    note_concurrency_cap(sub_m);

    let record_types = if let Some(rt) = sub_m.get_one::<String>("record-type") {
        match rt.parse::<DnsRecordType>() {
            Ok(rt) => vec![rt],
            Err(e) => return super::usage_error(e),
        }
    } else if only_v4 {
        vec![DnsRecordType::A]
    } else if only_v6 {
        vec![DnsRecordType::Aaaa]
    } else {
        vec![DnsRecordType::A, DnsRecordType::Aaaa]
    };
    for target in &targets {
        if strip_host_brackets(&target.host).parse::<IpAddr>().is_err() {
            continue;
        }
        if let Some(rt) = record_types
            .iter()
            .find(|rt| !matches!(rt, DnsRecordType::A | DnsRecordType::Aaaa | DnsRecordType::Ptr))
        {
            return super::usage_error(format!(
                "--record-type {rt} cannot be used with IP-literal target {} (use a hostname for forward records or PTR for reverse lookup)",
                target.host
            ));
        }
    }
    let resolver_limit = super::parallel::shared_semaphore(concurrency);
    let dns_client = std::sync::Arc::new(DnsClient::new(&custom, timeout, 1).with_resolver_limit(resolver_limit));
    let has_custom_resolvers = !custom.is_empty();
    let literal_notes: Vec<Vec<String>> = targets
        .iter()
        .map(|target| {
            let mut notes = Vec::new();
            let literal = strip_host_brackets(&target.host).parse::<IpAddr>().is_ok();
            let ptr_only = record_types.len() == 1 && record_types[0] == DnsRecordType::Ptr;
            if literal && !ptr_only {
                if has_custom_resolvers || !doh_endpoints.is_empty() || !dot_eps.is_empty() {
                    notes.push(
                        "--server/--doh/--dot are ignored for an IP-literal forward lookup (the address is reported directly, nothing is resolved); use --record-type PTR <ip> to query a resolver for the reverse zone"
                            .to_string(),
                    );
                }
                if count > 1 {
                    notes.push(format!(
                        "--count {count} is ignored for an IP-literal target (no repeat aggregation applies); use --record-type PTR <ip> to repeat a reverse lookup"
                    ));
                }
            }
            notes
        })
        .collect();

    let progress = std::sync::Arc::new(super::Progress::new(targets.len(), sub_m.get_flag("no-color")));
    let progress_for_tasks = progress.clone();
    let targets_with_index: Vec<(usize, Target)> = targets.into_iter().enumerate().collect();
    let mut indexed: Vec<(usize, DnsTarget)> = parallel_map(targets_with_index, concurrency, move |(idx, target)| {
        let record_types = record_types.clone();
        let dns_client = dns_client.clone();
        let doh_endpoints = doh_endpoints.clone();
        let dot_eps = dot_eps.clone();
        let progress = progress_for_tasks.clone();
        async move {
            let result = resolve_target(ResolveRequest {
                target: &target,
                record_types: &record_types,
                client: &dns_client,
                doh_endpoints: &doh_endpoints,
                dot_eps: &dot_eps,
                count,
                timeout,
                insecure,
            })
            .await;
            progress.step(&target.host);
            (idx, result)
        }
    })
    .await;
    progress.finish();
    indexed.sort_by_key(|(idx, _)| *idx);
    for notes in &literal_notes {
        for note in notes {
            eprintln!("Note: {note}");
        }
    }
    let outputs: Vec<DnsTarget> = indexed.into_iter().map(|(_, o)| o).collect();

    let out_ok = if csv {
        print_stdout(&render_dns_csv(&outputs))
    } else if json {
        let targets: Vec<DnsJsonTarget<'_>> = outputs.iter().map(DnsTarget::json).collect();
        print_json(&JsonEnvelope::new(&targets))
    } else {
        let mut text = String::new();
        for target in &outputs {
            match target {
                DnsTarget::Single { host, observations } => {
                    text.push_str(&render_dns(&style, host, observations));
                }
                DnsTarget::Repeat { host, results } => {
                    text.push_str(&render_dns_repeat(&style, host, results));
                }
            }
        }
        print_stdout(&text)
    };
    if !out_ok {
        return ExitCode::FAILURE;
    }

    if strict {
        let failed: usize = outputs.iter().map(strict_failure_count).sum();
        if failed > 0 {
            eprintln!("Error: {failed} DNS lookup(s) failed (--strict)");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

enum DnsTarget {
    Single {
        host: String,
        observations: Vec<DnsObservation>,
    },
    Repeat {
        host: String,
        results: Vec<DnsRepeatResult>,
    },
}

impl DnsTarget {
    fn json(&self) -> DnsJsonTarget<'_> {
        match self {
            Self::Single { host, observations } => DnsJsonTarget::Single {
                target: host,
                observations,
            },
            Self::Repeat { host, results } => DnsJsonTarget::Repeat { target: host, results },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum DnsJsonTarget<'a> {
    Single {
        target: &'a str,
        observations: &'a [DnsObservation],
    },
    Repeat {
        target: &'a str,
        results: &'a [DnsRepeatResult],
    },
}

fn strict_failure_count(target: &DnsTarget) -> usize {
    match target {
        DnsTarget::Single { observations, .. } => observations
            .iter()
            .filter(|obs| {
                if obs.error.is_none() {
                    return false;
                }
                let system_with_custom_answer = matches!(obs.resolver, ResolverKind::System)
                    && observations.iter().any(|other| {
                        !matches!(other.resolver, ResolverKind::System)
                            && other.record_type == obs.record_type
                            && other.error.is_none()
                    });
                !system_with_custom_answer
            })
            .count(),
        DnsTarget::Repeat { results, .. } => results
            .iter()
            .filter(|result| {
                if result.failures == 0 {
                    return false;
                }
                let system_with_custom_answer = matches!(result.resolver, ResolverKind::System)
                    && results.iter().any(|other| {
                        !matches!(other.resolver, ResolverKind::System)
                            && other.record_type == result.record_type
                            && other.successes > 0
                    });
                !system_with_custom_answer
            })
            .map(|result| result.failures)
            .sum(),
    }
}

struct ResolveRequest<'a> {
    target: &'a Target,
    record_types: &'a [DnsRecordType],
    client: &'a std::sync::Arc<DnsClient>,
    doh_endpoints: &'a [String],
    dot_eps: &'a [String],
    count: usize,
    timeout: Duration,
    insecure: bool,
}

#[allow(clippy::too_many_lines)] // literal PTR/repeat/forward dispatch is cohesive
async fn resolve_target(request: ResolveRequest<'_>) -> DnsTarget {
    let ResolveRequest {
        target,
        record_types,
        client,
        doh_endpoints,
        dot_eps,
        count,
        timeout,
        insecure,
    } = request;
    let literal = strip_host_brackets(&target.host).parse::<IpAddr>().ok();
    let repeat = literal.is_none() && count > 1;

    if let Some(literal) = literal {
        if record_types.len() == 1 && record_types[0] == DnsRecordType::Ptr {
            let query_name = reverse_zone(literal);
            if count > 1 {
                let mut results = client.resolve_repeat(&query_name, DnsRecordType::Ptr, count).await;
                results.extend(
                    encrypted_repeat_lookup(
                        client,
                        doh_endpoints,
                        dot_eps,
                        &query_name,
                        DnsRecordType::Ptr,
                        count,
                        timeout,
                        insecure,
                    )
                    .await,
                );
                return DnsTarget::Repeat {
                    host: target.host.clone(),
                    results,
                };
            }
            let mut observations = super::resolve_dns_sources(
                client,
                &query_name,
                &[DnsRecordType::Ptr],
                doh_endpoints,
                dot_eps,
                timeout,
                insecure,
            )
            .await;
            for o in &mut observations {
                o.hostname.clone_from(&target.host);
            }
            return DnsTarget::Single {
                host: target.host.clone(),
                observations,
            };
        }
        return DnsTarget::Single {
            host: target.host.clone(),
            observations: literal_observations(&target.host, literal, record_types),
        };
    }

    if repeat {
        let mut results = Vec::new();
        for &rt in record_types {
            results.extend(client.resolve_repeat(&target.host, rt, count).await);
            results.extend(
                encrypted_repeat_lookup(
                    client,
                    doh_endpoints,
                    dot_eps,
                    &target.host,
                    rt,
                    count,
                    timeout,
                    insecure,
                )
                .await,
            );
        }
        DnsTarget::Repeat {
            host: target.host.clone(),
            results,
        }
    } else {
        let observations = super::resolve_dns_sources(
            client,
            &target.host,
            record_types,
            doh_endpoints,
            dot_eps,
            timeout,
            insecure,
        )
        .await;
        DnsTarget::Single {
            host: target.host.clone(),
            observations,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn encrypted_repeat_lookup(
    client: &DnsClient,
    https_endpoints: &[String],
    tls_endpoints: &[String],
    host: &str,
    rt: DnsRecordType,
    count: usize,
    timeout: Duration,
    insecure: bool,
) -> Vec<DnsRepeatResult> {
    let mut out = Vec::new();
    for endpoint in https_endpoints {
        let mut bucket: Vec<DnsObservation> = Vec::with_capacity(count);
        for _ in 0..count {
            bucket.push(ip_x::dns::doh_query_with_client(endpoint, host, rt, timeout, insecure, client).await);
        }
        out.push(aggregate_repeat(&bucket, rt, count));
    }
    for endpoint in tls_endpoints {
        let mut bucket: Vec<DnsObservation> = Vec::with_capacity(count);
        for _ in 0..count {
            bucket.push(ip_x::dns::dot_query_with_client(endpoint, host, rt, timeout, insecure, client).await);
        }
        out.push(aggregate_repeat(&bucket, rt, count));
    }
    out
}

fn render_dns_csv(outputs: &[DnsTarget]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "host,resolver,record_type,attempts,success_rate,latency_mean_ms,latency_min_ms,latency_p50_ms,latency_p90_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,latency_jitter_ms,failures,failure_counts,ttl,records,failure_kind,failure_message\n",
    );
    for target in outputs {
        match target {
            DnsTarget::Repeat { host, results } => {
                for r in results {
                    out.push_str(&csv_field(host));
                    out.push(',');
                    out.push_str(&csv_field(&r.resolver.label()));
                    out.push(',');
                    out.push_str(&csv_field(&r.record_type.to_string()));
                    out.push(',');
                    out.push_str(&r.attempts.to_string());
                    out.push(',');
                    let _ = write!(out, "{:.4}", r.success_rate);
                    out.push(',');
                    push_latency_csv(&mut out, &r.latency);
                    out.push_str(&r.failures.to_string());
                    out.push(',');
                    out.push_str(&csv_field(&failure_counts_csv(&r.failure_counts)));
                    out.push(',');
                    out.push_str(&r.ttl.map_or_else(String::new, |t| t.to_string()));
                    out.push(',');
                    out.push(',');
                    out.push(',');
                    out.push('\n');
                }
            }
            DnsTarget::Single { host, observations } => {
                for obs in observations {
                    out.push_str(&csv_field(host));
                    out.push(',');
                    out.push_str(&csv_field(&obs.resolver.label()));
                    out.push(',');
                    out.push_str(&csv_field(&obs.record_type.to_string()));
                    out.push(',');
                    out.push_str("1,");
                    out.push_str(if obs.error.is_none() { "1.0000" } else { "0.0000" });
                    out.push(',');
                    let mut stats = LatencyStats::default();
                    if let Some(ms) = obs.latency_ms {
                        stats.push(ms);
                    }
                    push_latency_csv(&mut out, &stats.summarize());
                    out.push_str(if obs.error.is_some() { "1" } else { "0" });
                    out.push(',');
                    out.push_str(&csv_field(
                        &obs.error
                            .as_ref()
                            .map_or_else(String::new, |e| format!("{}=1", e.kind.as_str())),
                    ));
                    out.push(',');
                    out.push_str(&obs.ttl.map_or_else(String::new, |t| t.to_string()));
                    out.push(',');
                    let records: Vec<String> = obs.records.iter().map(ToString::to_string).collect();
                    out.push_str(&csv_field(&records.join(", ")));
                    out.push(',');
                    out.push_str(&csv_field(obs.error.as_ref().map_or("", |e| e.kind.as_str())));
                    out.push(',');
                    out.push_str(&csv_field(obs.error.as_ref().map_or("", |e| e.message.as_str())));
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn literal_observations(host: &str, literal: IpAddr, record_types: &[DnsRecordType]) -> Vec<DnsObservation> {
    record_types
        .iter()
        .filter(|rt| matches!(rt, DnsRecordType::A | DnsRecordType::Aaaa))
        .map(|&rt| DnsObservation {
            hostname: host.to_string(),
            resolver: ResolverKind::System,
            record_type: rt,
            records: match (rt, literal) {
                (DnsRecordType::A, IpAddr::V4(v4)) => vec![DnsRecord::A(v4)],
                (DnsRecordType::Aaaa, IpAddr::V6(v6)) => vec![DnsRecord::Aaaa(v6)],
                _ => Vec::new(),
            },
            ttl: None,
            latency_ms: Some(0),
            error: None,
        })
        .collect()
}

pub(super) fn reverse_zone(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(32 * 2 + 9);
            for &b in v6.octets().iter().rev() {
                for n in [b & 0x0F, b >> 4] {
                    s.push(char::from_digit(u32::from(n), 16).expect("nibble in 0..=15"));
                    s.push('.');
                }
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ip_x::report::to_json;

    fn rec_from_ip(ip: IpAddr) -> DnsRecord {
        match ip {
            IpAddr::V4(v) => DnsRecord::A(v),
            IpAddr::V6(v) => DnsRecord::Aaaa(v),
        }
    }

    #[test]
    fn literal_observations_report_the_address_for_its_records() {
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let obs = literal_observations("1.1.1.1", v4, &[DnsRecordType::A, DnsRecordType::Aaaa]);
        assert_eq!(obs.len(), 2);
        let a = obs
            .iter()
            .find(|o| o.record_type == DnsRecordType::A)
            .expect("A observation");
        assert_eq!(a.records, vec![rec_from_ip(v4)]);
        assert_eq!(a.latency_ms, Some(0));
        assert!(a.error.is_none(), "a literal is never a lookup failure");
        let aaaa = obs
            .iter()
            .find(|o| o.record_type == DnsRecordType::Aaaa)
            .expect("AAAA observation");
        assert!(aaaa.records.is_empty(), "other family is NODATA: {aaaa:?}");
        assert!(aaaa.error.is_none(), "other family is NODATA, not an error");

        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let obs6 = literal_observations("[2001:db8::1]", v6, &[DnsRecordType::A, DnsRecordType::Aaaa]);
        let aaaa6 = obs6
            .iter()
            .find(|o| o.record_type == DnsRecordType::Aaaa)
            .expect("AAAA observation");
        assert_eq!(aaaa6.records, vec![rec_from_ip(v6)]);
        let a6 = obs6
            .iter()
            .find(|o| o.record_type == DnsRecordType::A)
            .expect("A observation");
        assert_eq!(a6.records, Vec::<DnsRecord>::new());
        assert!(obs6.iter().all(|o| o.error.is_none()));

        let obs_v6_only = literal_observations("1.1.1.1", v4, &[DnsRecordType::Aaaa]);
        assert_eq!(obs_v6_only.len(), 1);
        assert_eq!(obs_v6_only[0].records, Vec::<DnsRecord>::new());
    }

    #[test]
    fn reverse_zone_builds_ipv4_and_ipv6_arpa_names() {
        let v4: IpAddr = "192.0.2.77".parse().unwrap();
        assert_eq!(reverse_zone(v4), "77.2.0.192.in-addr.arpa");

        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            reverse_zone(v6),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn record_type_parses_case_insensitively() {
        assert_eq!("PTR".parse::<DnsRecordType>().unwrap(), DnsRecordType::Ptr);
        assert_eq!("ptr".parse::<DnsRecordType>().unwrap(), DnsRecordType::Ptr);
        assert_eq!("A".parse::<DnsRecordType>().unwrap(), DnsRecordType::A);
        assert!("PT".parse::<DnsRecordType>().is_err());
    }

    fn strict_obs(resolver: ResolverKind, record_type: DnsRecordType, failed: bool) -> DnsObservation {
        DnsObservation {
            hostname: "host.example".into(),
            resolver,
            record_type,
            records: Vec::new(),
            ttl: None,
            latency_ms: (!failed).then_some(1),
            error: failed.then(|| ip_x::model::ProbeError {
                kind: ip_x::model::FailureKind::Timeout,
                message: "timed out".into(),
                stage: None,
            }),
        }
    }

    #[test]
    fn strict_failure_count_matches_probe_split_horizon_rule() {
        let custom = || ResolverKind::Custom("192.0.2.53:53".parse().unwrap());
        let target = |observations| DnsTarget::Single {
            host: "host.example".into(),
            observations,
        };

        assert_eq!(
            strict_failure_count(&target(vec![
                strict_obs(ResolverKind::System, DnsRecordType::A, true),
                strict_obs(custom(), DnsRecordType::A, false),
            ])),
            0
        );
        assert_eq!(
            strict_failure_count(&target(vec![
                strict_obs(ResolverKind::System, DnsRecordType::Aaaa, true),
                strict_obs(custom(), DnsRecordType::A, false),
            ])),
            1
        );
        assert_eq!(
            strict_failure_count(&target(vec![
                strict_obs(ResolverKind::System, DnsRecordType::A, false),
                strict_obs(custom(), DnsRecordType::A, true),
            ])),
            1
        );
        assert_eq!(
            strict_failure_count(&target(vec![strict_obs(ResolverKind::System, DnsRecordType::A, true,)])),
            1
        );
        assert_eq!(
            strict_failure_count(&target(vec![
                strict_obs(ResolverKind::System, DnsRecordType::Aaaa, true),
                strict_obs(custom(), DnsRecordType::Aaaa, false),
            ])),
            0
        );
    }

    fn repeat_result(failures: usize) -> DnsRepeatResult {
        let mut stats = LatencyStats::default();
        stats.push(4);
        stats.push(8);
        DnsRepeatResult {
            resolver: ResolverKind::System,
            record_type: DnsRecordType::A,
            attempts: 3,
            successes: 3 - failures,
            failures,
            success_rate: (3 - failures) as f64 / 3.0,
            latency: stats.summarize(),
            failure_counts: if failures == 0 {
                Vec::new()
            } else {
                vec![ip_x::model::FailureCount {
                    kind: ip_x::model::FailureKind::Timeout,
                    count: failures,
                }]
            },
            ttl: Some(30),
        }
    }

    #[test]
    fn json_envelope_is_stable_for_single_and_mixed_targets() {
        let outputs = [
            DnsTarget::Single {
                host: "1.1.1.1".into(),
                observations: literal_observations("1.1.1.1", "1.1.1.1".parse().unwrap(), &[DnsRecordType::A]),
            },
            DnsTarget::Repeat {
                host: "example.com".into(),
                results: vec![repeat_result(1)],
            },
        ];
        let targets: Vec<DnsJsonTarget<'_>> = outputs.iter().map(DnsTarget::json).collect();
        let value: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&targets)).expect("serialize envelope"))
                .expect("envelope JSON");
        assert_eq!(value["schema_version"], 1);
        let entries = value["targets"].as_array().expect("targets array");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["mode"], "single");
        assert_eq!(entries[0]["target"], "1.1.1.1");
        assert!(entries[0]["observations"].is_array());
        assert!(entries[0].get("results").is_none());
        assert_eq!(entries[1]["mode"], "repeat");
        assert_eq!(entries[1]["target"], "example.com");
        assert!(entries[1]["results"].is_array());
        assert!(entries[1].get("observations").is_none());
    }

    #[test]
    fn csv_rows_include_full_latency_failure_and_message_columns() {
        let failed = strict_obs(ResolverKind::System, DnsRecordType::A, true);
        let single = DnsTarget::Single {
            host: "host.example".into(),
            observations: vec![failed],
        };
        let repeat = DnsTarget::Repeat {
            host: "example.com".into(),
            results: vec![repeat_result(2)],
        };
        let csv = render_dns_csv(&[single, repeat]);
        let mut lines = csv.lines();
        let header = lines.next().expect("header");
        assert_eq!(header.split(',').count(), 19, "header columns: {header}");
        assert!(header.contains("latency_mean_ms") && header.contains("latency_jitter_ms"));
        assert!(header.contains("failure_counts") && header.contains("failure_message"));

        let single_row: Vec<&str> = lines.next().expect("single row").split(',').collect();
        assert_eq!(single_row.len(), 19, "single row columns: {single_row:?}");
        assert_eq!(single_row[13], "1");
        assert_eq!(single_row[14], "timeout=1");
        assert_eq!(single_row[17], "timeout");
        assert_eq!(single_row[18], "timed out");

        let repeat_row: Vec<&str> = lines.next().expect("repeat row").split(',').collect();
        assert_eq!(repeat_row.len(), 19, "repeat row columns: {repeat_row:?}");
        assert_eq!(repeat_row[0], "example.com");
        assert_eq!(repeat_row[13], "2");
        assert_eq!(repeat_row[14], "timeout=2");
        assert_eq!(repeat_row[15], "30");
        assert_eq!(repeat_row[16], "");
        assert_eq!(repeat_row[17], "");
        assert_eq!(repeat_row[18], "");
    }
}
