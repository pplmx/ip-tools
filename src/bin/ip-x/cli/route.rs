use super::output::{JsonEnvelope, csv_field, opt_u64, print_json, print_stdout};
use super::parallel::{parallel_map_with_limit, shared_semaphore};
use super::{DEFAULT_PORT, resolve_target_addresses};
use clap::ArgMatches;
use ip_x::RouteHop;
use ip_x::RouteRepeat;
use ip_x::TracerouteConfig;
use ip_x::report::{render_route, render_route_repeat};
use ip_x::route as ip_route;
use ip_x::style::Style;
use ip_x::target::Target;
use serde::Serialize;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

#[allow(clippy::too_many_lines)] // orchestration: parse, guard zero/oversize, trace, render
pub(super) async fn run_route(sub_m: &ArgMatches, style: Style) -> ExitCode {
    let json = sub_m.get_flag("json");
    let csv = sub_m.get_flag("csv");
    let count = *sub_m.get_one::<usize>("count").expect("count has default");
    let target_str = sub_m.get_one::<String>("target").expect("required target");
    let max_hops = *sub_m.get_one::<u8>("max-hops").expect("max-hops has default");
    let probes_per_hop = *sub_m
        .get_one::<u8>("probes-per-hop")
        .expect("probes-per-hop has default");
    let timeout_ms = *sub_m.get_one::<u64>("timeout").expect("timeout has default");

    if count > u16::MAX as usize {
        return super::usage_error("--count is at most 65535 for route (the per-hop aggregate is 16-bit)");
    }

    let target = match Target::parse(target_str, DEFAULT_PORT) {
        Ok(t) => t,
        Err(e) => return super::usage_error(e),
    };
    if let Some(note) = route_port_note(&target) {
        eprintln!("Note: {note}");
    }
    // Route probes target addresses via ICMP; report the normalized host (no
    // ignored port or surrounding whitespace) in JSON to match the other
    // probe commands.
    let reported_target = target.host.clone();

    let addresses =
        match resolve_target_addresses(&target.host, &[], &[], &[], false, Duration::from_millis(timeout_ms)).await {
            Ok(addrs) => addrs,
            Err(err) => return report_route_error(json, csv, &reported_target, count, &err),
        };
    let Some(&dest_ip) = addresses.iter().find(|a| a.is_ipv4()) else {
        let error = format!("route diagnostics need an IPv4 address for {}", target.host);
        return report_route_error(json, csv, &reported_target, count, &error);
    };

    let timeout = Duration::from_millis(timeout_ms);
    let cfg = TracerouteConfig {
        max_hops,
        timeout,
        probes_per_hop,
    };

    if count > 1 {
        return run_route_repeat(
            sub_m,
            &reported_target,
            dest_ip,
            cfg,
            count,
            RouteOutput { json, csv, style },
        )
        .await;
    }

    let mut hops = match tokio::task::spawn_blocking(move || ip_route::traceroute(dest_ip, &cfg)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return report_route_error(json, csv, &reported_target, 1, &e),
        Err(e) => {
            return report_route_error(json, csv, &reported_target, 1, &format!("traceroute task failed: {e}"));
        }
    };

    resolve_hop_hostnames(&mut hops, timeout).await;

    let strict = sub_m.get_flag("strict");
    let reached = single_reached(&hops, dest_ip);
    let lost = if strict {
        hops.iter().filter(|h| h.lost).count()
    } else {
        0
    };

    let out_ok = if csv {
        print_stdout(&render_route_csv(&hops))
    } else if json {
        let entries = [RouteJsonTarget::Single {
            target: &reported_target,
            hops: &hops,
            reached,
            error: None,
        }];
        print_json(&JsonEnvelope::new(&entries))
    } else {
        print_stdout(&render_route(&style, &hops))
    };
    if !out_ok {
        return ExitCode::FAILURE;
    }
    if lost > 0 {
        eprintln!("Error: {lost} route hop(s) lost (--strict)");
        return ExitCode::FAILURE;
    }
    if strict && !reached {
        eprintln!(
            "Error: destination {dest_ip} was not reached within {} hop(s) (--strict)",
            hops.len()
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

struct RouteOutput {
    json: bool,
    csv: bool,
    style: Style,
}

async fn run_route_repeat(
    sub_m: &ArgMatches,
    target: &str,
    dest_ip: IpAddr,
    cfg: TracerouteConfig,
    count: usize,
    output: RouteOutput,
) -> ExitCode {
    let hostname_timeout = cfg.timeout;
    let mut repeat = match tokio::task::spawn_blocking(move || ip_route::traceroute_repeat(dest_ip, cfg, count)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return report_route_error(output.json, output.csv, target, count, &e),
        Err(e) => {
            return report_route_error(
                output.json,
                output.csv,
                target,
                count,
                &format!("traceroute task failed: {e}"),
            );
        }
    };

    resolve_repeat_hostnames(&mut repeat, hostname_timeout).await;

    let strict = sub_m.get_flag("strict");
    let reached = repeat_reached(&repeat, dest_ip);
    let lost = if strict {
        repeat.hops.iter().filter(|h| h.answered == 0).count()
    } else {
        0
    };

    let out_ok = if output.csv {
        print_stdout(&render_route_repeat_csv(&repeat))
    } else if output.json {
        let entries = [RouteJsonTarget::Repeat {
            target,
            repeat: &repeat,
            reached,
            error: None,
        }];
        print_json(&JsonEnvelope::new(&entries))
    } else {
        print_stdout(&render_route_repeat(&output.style, &repeat))
    };
    if !out_ok {
        return ExitCode::FAILURE;
    }
    if lost > 0 {
        eprintln!("Error: {lost} route hop(s) entirely lost across {count} runs (--strict)");
        return ExitCode::FAILURE;
    }
    if strict && !reached {
        eprintln!("Error: destination {dest_ip} was not reached across {count} run(s) (--strict)");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const MAX_REVERSE_LOOKUPS: usize = 1024;
const REVERSE_LOOKUP_CONCURRENCY: usize = 32;

fn unique_route_addresses(entries: &[(usize, IpAddr)]) -> (Vec<IpAddr>, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    let mut skipped = 0usize;
    for (_, addr) in entries {
        if seen.insert(*addr) {
            if unique.len() < MAX_REVERSE_LOOKUPS {
                unique.push(*addr);
            } else {
                skipped += 1;
            }
        }
    }
    (unique, skipped)
}

async fn reverse_lookup_all(entries: Vec<(usize, IpAddr)>, timeout: Duration) -> Vec<(usize, Option<String>)> {
    if entries.is_empty() {
        return Vec::new();
    }
    let Ok(builder) = hickory_resolver::TokioResolver::builder_tokio() else {
        eprintln!("Warning: reverse DNS unavailable: could not build the system resolver");
        return Vec::new();
    };
    let Ok(resolver) = builder.build() else {
        eprintln!("Warning: reverse DNS unavailable: could not build the system resolver");
        return Vec::new();
    };
    let (unique, skipped) = unique_route_addresses(&entries);
    if skipped > 0 {
        eprintln!(
            "Warning: reverse DNS lookup skipped for {skipped} additional address(es) (limit {MAX_REVERSE_LOOKUPS})"
        );
    }
    let results = parallel_map_with_limit(
        unique.clone(),
        shared_semaphore(REVERSE_LOOKUP_CONCURRENCY),
        move |addr| {
            let resolver = resolver.clone();
            async move {
                let outcome = match tokio::time::timeout(timeout, resolver.reverse_lookup(addr)).await {
                    Ok(Ok(lookup)) => Ok(lookup.answers().iter().find_map(|rec| match &rec.data {
                        hickory_resolver::proto::rr::RData::PTR(name) => {
                            let name = name.to_string();
                            Some(name.strip_suffix('.').unwrap_or(&name).to_string())
                        }
                        _ => None,
                    })),
                    Ok(Err(err)) if err.is_no_records_found() => Ok(None),
                    Ok(Err(err)) => Err(err.to_string()),
                    Err(_) => Err(format!("timed out after {timeout:?}")),
                };
                (addr, outcome)
            }
        },
    )
    .await;
    let resolved_hosts: std::collections::HashMap<IpAddr, Result<Option<String>, String>> =
        results.into_iter().collect();
    for addr in &unique {
        if let Some(Err(error)) = resolved_hosts.get(addr) {
            eprintln!("Warning: reverse DNS lookup for {addr} failed: {error}");
        }
    }
    entries
        .into_iter()
        .map(|(idx, addr)| {
            let hostname = resolved_hosts
                .get(&addr)
                .and_then(|outcome| outcome.as_ref().ok().cloned().flatten());
            (idx, hostname)
        })
        .collect()
}

async fn resolve_hop_hostnames(hops: &mut [RouteHop], timeout: Duration) {
    let entries: Vec<(usize, IpAddr)> = hops
        .iter()
        .enumerate()
        .filter_map(|(idx, hop)| hop.addr.map(|addr| (idx, addr)))
        .collect();
    for (idx, hostname) in reverse_lookup_all(entries, timeout).await {
        if let (Some(hostname), Some(hop)) = (hostname, hops.get_mut(idx)) {
            hop.hostname = Some(hostname);
        }
    }
}

async fn resolve_repeat_hostnames(repeat: &mut RouteRepeat, timeout: Duration) {
    let entries: Vec<(usize, IpAddr)> = repeat
        .hops
        .iter()
        .enumerate()
        .flat_map(|(idx, hop)| hop.addrs.iter().copied().map(move |addr| (idx, addr)))
        .collect();
    let mut names_by_hop: std::collections::HashMap<usize, Vec<String>> = std::collections::HashMap::new();
    let mut seen_names: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();
    for (idx, hostname) in reverse_lookup_all(entries, timeout).await {
        if let Some(hostname) = hostname
            && seen_names.insert((idx, hostname.clone()))
        {
            names_by_hop.entry(idx).or_default().push(hostname);
        }
    }
    for (idx, hop) in repeat.hops.iter_mut().enumerate() {
        if let Some(names) = names_by_hop.remove(&idx)
            && !names.is_empty()
        {
            hop.hostname = Some(names.join(", "));
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum RouteJsonTarget<'a> {
    Single {
        target: &'a str,
        hops: &'a [RouteHop],
        reached: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a str>,
    },
    Repeat {
        target: &'a str,
        repeat: &'a RouteRepeat,
        reached: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a str>,
    },
}

fn print_route_error(target: &str, error: &str) -> bool {
    let entries = [RouteJsonTarget::Single {
        target,
        hops: &[],
        reached: false,
        error: Some(error),
    }];
    print_json(&JsonEnvelope::new(&entries))
}

const fn route_csv_header(count: usize) -> &'static str {
    if count > 1 {
        "ttl,hostname,addr,rtt_min_ms,rtt_p50_ms,rtt_max_ms,answered,runs,path_changed,error\n"
    } else {
        "ttl,hostname,addr,rtt_ms,lost,error\n"
    }
}

fn render_route_error_csv(count: usize, error: &str) -> String {
    let mut out = String::from(route_csv_header(count));
    let empty_fields = if count > 1 { 9 } else { 5 };
    for _ in 0..empty_fields {
        out.push(',');
    }
    out.push_str(&csv_field(error));
    out.push('\n');
    out
}

fn report_route_error(json: bool, csv: bool, target: &str, count: usize, error: &str) -> ExitCode {
    eprintln!("Error: {error}");
    if json {
        let printed = if count > 1 {
            let repeat = RouteRepeat {
                runs: count,
                hops: Vec::new(),
            };
            let entries = [RouteJsonTarget::Repeat {
                target,
                repeat: &repeat,
                reached: false,
                error: Some(error),
            }];
            print_json(&JsonEnvelope::new(&entries))
        } else {
            print_route_error(target, error)
        };
        if !printed {
            return ExitCode::FAILURE;
        }
    } else if csv && !print_stdout(&render_route_error_csv(count, error)) {
        return ExitCode::FAILURE;
    }
    ExitCode::FAILURE
}

fn single_reached(hops: &[RouteHop], dest_ip: IpAddr) -> bool {
    hops.iter().any(|hop| hop.addr == Some(dest_ip))
}

fn repeat_reached(repeat: &RouteRepeat, dest_ip: IpAddr) -> bool {
    repeat.hops.iter().any(|hop| hop.addrs.contains(&dest_ip))
}

fn route_port_note(target: &Target) -> Option<String> {
    (target.port != DEFAULT_PORT).then(|| {
        format!(
            "ignoring the :{} port of {} (route uses UDP/ICMP probes, not a TCP destination port)",
            target.port, target.host
        )
    })
}

fn render_route_repeat_csv(repeat: &RouteRepeat) -> String {
    let mut out = String::from(route_csv_header(2));
    for h in &repeat.hops {
        out.push_str(&h.ttl.to_string());
        out.push(',');
        out.push_str(&csv_field(h.hostname.as_deref().unwrap_or("")));
        out.push(',');
        out.push_str(&csv_field(&hop_addrs(h)));
        out.push(',');
        for rtt in [h.rtt.min, h.rtt.p50, h.rtt.max] {
            out.push_str(&csv_field(&opt_u64(rtt)));
            out.push(',');
        }
        out.push_str(&h.answered.to_string());
        out.push(',');
        out.push_str(&repeat.runs.to_string());
        out.push(',');
        out.push_str(if h.path_changed { "1" } else { "0" });
        out.push(',');
        out.push('\n');
    }
    out
}

fn hop_addrs(h: &ip_x::RouteHopStats) -> String {
    h.addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(";")
}

fn render_route_csv(hops: &[RouteHop]) -> String {
    let mut out = String::from(route_csv_header(1));
    for h in hops {
        out.push_str(&h.ttl.to_string());
        out.push(',');
        out.push_str(&csv_field(h.hostname.as_deref().unwrap_or("")));
        out.push(',');
        out.push_str(&csv_field(h.addr.map_or_else(String::new, |a| a.to_string()).as_str()));
        out.push(',');
        out.push_str(&csv_field(&opt_u64(h.rtt_ms)));
        out.push(',');
        out.push_str(if h.lost { "1" } else { "0" });
        out.push(',');
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ip_x::LatencyStats;
    use ip_x::report::to_json;

    #[test]
    fn route_reported_target_normalizes_port_and_whitespace() {
        let target = Target::parse("  example.com:8080  ", DEFAULT_PORT).expect("target");
        assert_eq!(target.host, "example.com");
        assert!(route_port_note(&target).is_some());
    }

    #[test]
    fn render_route_repeat_csv_aggregates_answered_and_path_change() {
        let mut stable = LatencyStats::default();
        stable.push(2);
        stable.push(4);
        let repeat = RouteRepeat {
            runs: 2,
            hops: vec![
                ip_x::RouteHopStats {
                    ttl: 1,
                    answered: 2,
                    addrs: vec!["192.0.2.1".parse().unwrap()],
                    hostname: Some("r1.example.com".into()),
                    rtt: stable.summarize(),
                    path_changed: false,
                },
                ip_x::RouteHopStats {
                    ttl: 2,
                    answered: 2,
                    addrs: vec!["192.0.2.2".parse().unwrap(), "192.0.2.9".parse().unwrap()],
                    hostname: None,
                    rtt: LatencyStats::default().summarize(),
                    path_changed: true,
                },
                ip_x::RouteHopStats {
                    ttl: 3,
                    answered: 0,
                    addrs: Vec::new(),
                    hostname: None,
                    rtt: ip_x::LatencyStats::default().summarize(),
                    path_changed: false,
                },
            ],
        };
        let out = render_route_repeat_csv(&repeat);
        let mut lines = out.lines();
        assert_eq!(
            lines.next(),
            Some("ttl,hostname,addr,rtt_min_ms,rtt_p50_ms,rtt_max_ms,answered,runs,path_changed,error")
        );
        assert_eq!(lines.next(), Some("1,r1.example.com,192.0.2.1,2,2,4,2,2,0,"));
        assert_eq!(lines.next(), Some("2,,192.0.2.2;192.0.2.9,,,,2,2,1,"));
        assert_eq!(lines.next(), Some("3,,,,,,0,2,0,"));
        assert!(lines.next().is_none());
    }

    #[test]
    fn render_route_csv_emits_one_row_per_hop() {
        let hops = [
            RouteHop {
                ttl: 1,
                addr: Some("192.0.2.1".parse().unwrap()),
                hostname: Some("r1.example.com".into()),
                rtt_ms: Some(3),
                lost: false,
            },
            RouteHop {
                ttl: 2,
                addr: None,
                hostname: None,
                rtt_ms: None,
                lost: true,
            },
            RouteHop {
                ttl: 3,
                addr: Some("192.0.2.3".parse().unwrap()),
                hostname: None,
                rtt_ms: Some(12),
                lost: false,
            },
        ];
        let out = render_route_csv(&hops);
        let mut lines = out.lines();
        assert_eq!(lines.next(), Some("ttl,hostname,addr,rtt_ms,lost,error"));
        assert_eq!(lines.next(), Some("1,r1.example.com,192.0.2.1,3,0,"));
        assert_eq!(lines.next(), Some("2,,,,1,"));
        assert_eq!(lines.next(), Some("3,,192.0.2.3,12,0,"));
        assert!(lines.next().is_none());

        let error = render_route_error_csv(1, "resolver failed");
        let mut lines = error.lines();
        assert_eq!(lines.next(), Some("ttl,hostname,addr,rtt_ms,lost,error"));
        assert_eq!(lines.next(), Some(",,,,,resolver failed"));
        assert!(lines.next().is_none());
    }

    #[test]
    fn csv_field_quotes_and_doubles_embedded_quotes() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("plain"), "plain");
    }

    #[test]
    fn route_json_uses_the_stable_envelope() {
        let hops = [RouteHop {
            ttl: 1,
            addr: Some("192.0.2.1".parse().unwrap()),
            hostname: Some("r1.example.com".into()),
            rtt_ms: Some(3),
            lost: false,
        }];
        let payload = [RouteJsonTarget::Single {
            target: "example.com",
            hops: &hops,
            reached: true,
            error: None,
        }];
        let single: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&payload)).expect("serialize")).expect("single JSON");
        assert_eq!(single["schema_version"], 1);
        assert_eq!(single["targets"][0]["mode"], "single");
        assert_eq!(single["targets"][0]["target"], "example.com");
        assert_eq!(single["targets"][0]["hops"].as_array().map(Vec::len), Some(1));
        assert_eq!(single["targets"][0]["reached"], true);

        let repeat = RouteRepeat {
            runs: 2,
            hops: Vec::new(),
        };
        let payload = [RouteJsonTarget::Repeat {
            target: "example.com",
            repeat: &repeat,
            reached: false,
            error: None,
        }];
        let repeated: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&payload)).expect("serialize")).expect("repeat JSON");
        assert_eq!(repeated["schema_version"], 1);
        assert_eq!(repeated["targets"][0]["mode"], "repeat");
        assert_eq!(repeated["targets"][0]["repeat"]["runs"], 2);
        assert_eq!(repeated["targets"][0]["reached"], false);

        let error_payload = [RouteJsonTarget::Single {
            target: "unresolved.invalid",
            hops: &[],
            reached: false,
            error: Some("hostname did not resolve"),
        }];
        let error_json: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&error_payload)).expect("serialize")).expect("error JSON");
        assert_eq!(error_json["targets"][0]["error"], "hostname did not resolve");
    }

    #[test]
    fn reverse_lookup_addresses_are_deduplicated_and_capped() {
        let duplicate = [
            (0, "192.0.2.1".parse().unwrap()),
            (1, "192.0.2.1".parse().unwrap()),
            (2, "192.0.2.2".parse().unwrap()),
        ];
        assert_eq!(
            unique_route_addresses(&duplicate),
            (vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()], 0)
        );
        let many: Vec<(usize, IpAddr)> = (0..=MAX_REVERSE_LOOKUPS)
            .map(|idx| (idx, IpAddr::from(std::net::Ipv4Addr::from(idx as u32 + 1))))
            .collect();
        let (unique, skipped) = unique_route_addresses(&many);
        assert_eq!(unique.len(), MAX_REVERSE_LOOKUPS);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn reached_helpers_require_a_destination_reply() {
        let destination = "192.0.2.1".parse().unwrap();
        let intermediate = RouteHop {
            ttl: 1,
            addr: Some("192.0.2.254".parse().unwrap()),
            hostname: None,
            rtt_ms: Some(1),
            lost: false,
        };
        let reached_hop = RouteHop {
            ttl: 2,
            addr: Some(destination),
            hostname: None,
            rtt_ms: Some(2),
            lost: false,
        };
        assert!(!single_reached(std::slice::from_ref(&intermediate), destination));
        assert!(single_reached(&[intermediate, reached_hop], destination));
        let repeat = RouteRepeat {
            runs: 1,
            hops: vec![
                ip_x::RouteHopStats {
                    ttl: 1,
                    answered: 1,
                    addrs: vec!["192.0.2.254".parse().unwrap()],
                    hostname: None,
                    rtt: LatencyStats::default().summarize(),
                    path_changed: false,
                },
                ip_x::RouteHopStats {
                    ttl: 2,
                    answered: 1,
                    addrs: vec![destination],
                    hostname: None,
                    rtt: LatencyStats::default().summarize(),
                    path_changed: false,
                },
            ],
        };
        assert!(repeat_reached(&repeat, destination));
    }

    #[test]
    fn route_port_note_reports_only_non_default_ports() {
        let default = Target::parse("example.com", DEFAULT_PORT).expect("default target");
        assert!(route_port_note(&default).is_none());
        let custom = Target::parse("example.com:8080", DEFAULT_PORT).expect("custom target");
        let note = route_port_note(&custom).expect("custom port note");
        assert!(note.contains("8080") && note.contains("example.com"), "{note}");
    }
}
