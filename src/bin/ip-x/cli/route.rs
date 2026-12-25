use super::output::{JsonEnvelope, csv_field, opt_u64, print_json, print_stdout};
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
    if let Err(e) = super::ensure_json_csv_not_both(sub_m) {
        let _ = e.print();
        return ExitCode::from(2);
    }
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
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        };
    let Some(&dest_ip) = addresses.iter().find(|a| a.is_ipv4()) else {
        eprintln!("Error: route diagnostics need an IPv4 address for {}", target.host);
        return ExitCode::FAILURE;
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
        Ok(Err(e)) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("Error: traceroute task failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    resolve_hop_hostnames(&mut hops, timeout).await;

    let lost = if sub_m.get_flag("strict") {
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
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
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
        Ok(Err(e)) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("Error: traceroute task failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    resolve_repeat_hostnames(&mut repeat, hostname_timeout).await;

    let lost = if sub_m.get_flag("strict") {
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
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn reverse_lookup_all(entries: Vec<(usize, IpAddr)>, timeout: Duration) -> Vec<(usize, Option<String>)> {
    if entries.is_empty() {
        return Vec::new();
    }
    let Ok(builder) = hickory_resolver::TokioResolver::builder_tokio() else {
        return Vec::new();
    };
    let Ok(resolver) = builder.build() else {
        return Vec::new();
    };
    let mut unique: Vec<IpAddr> = Vec::new();
    for (_, addr) in &entries {
        if !unique.contains(addr) {
            unique.push(*addr);
        }
    }
    let mut tasks = tokio::task::JoinSet::new();
    for addr in unique {
        let resolver = resolver.clone();
        tasks.spawn(async move {
            let hostname = match tokio::time::timeout(timeout, resolver.reverse_lookup(addr)).await {
                Ok(Ok(lookup)) => lookup.answers().iter().find_map(|rec| match &rec.data {
                    hickory_resolver::proto::rr::RData::PTR(name) => {
                        let name = name.to_string();
                        Some(name.strip_suffix('.').unwrap_or(&name).to_string())
                    }
                    _ => None,
                }),
                _ => None,
            };
            (addr, hostname)
        });
    }
    let mut resolved_hosts: std::collections::HashMap<IpAddr, Option<String>> = std::collections::HashMap::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok((addr, hostname)) = res {
            resolved_hosts.insert(addr, hostname);
        }
    }
    entries
        .into_iter()
        .map(|(idx, addr)| (idx, resolved_hosts.get(&addr).cloned().flatten()))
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
        .filter_map(|(idx, hop)| (hop.addrs.len() == 1).then_some((idx, hop.addrs[0])))
        .collect();
    for (idx, hostname) in reverse_lookup_all(entries, timeout).await {
        if let (Some(hostname), Some(hop)) = (hostname, repeat.hops.get_mut(idx)) {
            hop.hostname = Some(hostname);
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum RouteJsonTarget<'a> {
    Single { target: &'a str, hops: &'a [RouteHop] },
    Repeat { target: &'a str, repeat: &'a RouteRepeat },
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
    let mut out = String::from("ttl,hostname,addr,rtt_min_ms,rtt_p50_ms,rtt_max_ms,answered,runs,path_changed\n");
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
        out.push('\n');
    }
    out
}

fn hop_addrs(h: &ip_x::RouteHopStats) -> String {
    h.addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(";")
}

fn render_route_csv(hops: &[RouteHop]) -> String {
    let mut out = String::from("ttl,hostname,addr,rtt_ms,lost\n");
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
            Some("ttl,hostname,addr,rtt_min_ms,rtt_p50_ms,rtt_max_ms,answered,runs,path_changed")
        );
        assert_eq!(lines.next(), Some("1,r1.example.com,192.0.2.1,2,2,4,2,2,0"));
        assert_eq!(lines.next(), Some("2,,192.0.2.2;192.0.2.9,,,,2,2,1"));
        assert_eq!(lines.next(), Some("3,,,,,,0,2,0"));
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
        assert_eq!(lines.next(), Some("ttl,hostname,addr,rtt_ms,lost"));
        assert_eq!(lines.next(), Some("1,r1.example.com,192.0.2.1,3,0"));
        assert_eq!(lines.next(), Some("2,,,,1"));
        assert_eq!(lines.next(), Some("3,,192.0.2.3,12,0"));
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
        }];
        let single: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&payload)).expect("serialize")).expect("single JSON");
        assert_eq!(single["schema_version"], 1);
        assert_eq!(single["targets"][0]["mode"], "single");
        assert_eq!(single["targets"][0]["target"], "example.com");
        assert_eq!(single["targets"][0]["hops"].as_array().map(Vec::len), Some(1));

        let repeat = RouteRepeat {
            runs: 2,
            hops: Vec::new(),
        };
        let payload = [RouteJsonTarget::Repeat {
            target: "example.com",
            repeat: &repeat,
        }];
        let repeated: serde_json::Value =
            serde_json::from_str(&to_json(&JsonEnvelope::new(&payload)).expect("serialize")).expect("repeat JSON");
        assert_eq!(repeated["schema_version"], 1);
        assert_eq!(repeated["targets"][0]["mode"], "repeat");
        assert_eq!(repeated["targets"][0]["repeat"]["runs"], 2);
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
