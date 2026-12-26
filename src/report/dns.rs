//! Human rendering for DNS observations and repeated DNS results.

use std::fmt::Write as _;

use crate::model::{DnsObservation, DnsRecordType, DnsRepeatResult, FailureKind};
use crate::style::Style;
use crate::target::strip_host_brackets;
use crate::text::escape_control_chars;

use super::ms_or_dash;

/// Render DNS observations for `host` as human text.
#[must_use]
pub fn render_dns(style: &Style, host: &str, observations: &[DnsObservation]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "DNS {}", escape_control_chars(host));

    // Keep every observation (CSV/JSON do too), grouped by resolver.
    let mut seen_resolvers = Vec::new();
    for obs in observations {
        if !seen_resolvers.iter().any(|r| r == &obs.resolver) {
            seen_resolvers.push(obs.resolver.clone());
        }
    }
    for resolver in seen_resolvers {
        let _ = writeln!(out, "  {}", escape_control_chars(&resolver.label()));
        for rt in ALL_DNS_RECORD_TYPES {
            let matched: Vec<&DnsObservation> = observations
                .iter()
                .filter(|o| o.resolver == resolver && o.record_type == rt)
                .collect();
            if matched.is_empty() {
                continue;
            }
            for obs in matched {
                // Label reverse rows whose hostname differs; compare parsed IPs
                // so bracketed and canonical IPv6 spellings match.
                let same_address = same_address_name(&obs.hostname, host);
                let label = if !same_address && !obs.hostname.is_empty() {
                    format!("{} :: ", escape_control_chars(&obs.hostname))
                } else {
                    String::new()
                };
                let _ = write!(out, "    {:4}: {label}", rt_label(rt));
                out.push_str(&render_dns_one(*style, obs));
                out.push('\n');
            }
        }
    }
    out
}

/// Whether two labels denote the same address or name; IP literals compare by
/// parsed value so zero-padded/case variants and brackets are equivalent.
fn same_address_name(left: &str, right: &str) -> bool {
    let left = strip_host_brackets(left);
    let right = strip_port(right);
    let right = strip_host_brackets(right);
    if left.eq_ignore_ascii_case(right) {
        return true;
    }
    match (left.parse::<std::net::IpAddr>(), right.parse::<std::net::IpAddr>()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((addr, suffix)) = rest.split_once("]:")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            return &host[1..=addr.len()];
        }
        return host;
    }
    if let Some((name, port)) = host.rsplit_once(':')
        && !name.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return name;
    }
    host
}

fn render_dns_one(style: Style, obs: &DnsObservation) -> String {
    match (&obs.error, obs.latency_ms) {
        // Failed lookups are red; generic Dns errors omit the redundant kind prefix.
        (Some(err), _) => {
            let message = escape_control_chars(&err.message);
            let detail = if matches!(err.kind, FailureKind::Dns) {
                message
            } else {
                format!("{} ({message})", err.kind)
            };
            style.fail(detail)
        }
        (None, Some(ms)) => {
            if obs.records.is_empty() {
                format!("no {} records found ({ms} ms)", obs.record_type)
            } else {
                let addrs: Vec<String> = obs.records.iter().map(ToString::to_string).collect();
                let ttl = obs.ttl.map_or_else(String::new, |t| format!(", ttl {t}s"));
                format!("{}{} ({} ms)", addrs.join(", "), ttl, ms)
            }
        }
        (None, None) => {
            if obs.records.is_empty() {
                "no records".to_string()
            } else {
                let addrs: Vec<String> = obs.records.iter().map(ToString::to_string).collect();
                let ttl = obs.ttl.map_or_else(String::new, |t| format!(", ttl {t}s"));
                format!("{}{ttl}", addrs.join(", "))
            }
        }
    }
}

const fn rt_label(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::Aaaa => "AAAA",
        DnsRecordType::Cname => "CNAME",
        DnsRecordType::Mx => "MX",
        DnsRecordType::Txt => "TXT",
        DnsRecordType::Ns => "NS",
        DnsRecordType::Soa => "SOA",
        DnsRecordType::Caa => "CAA",
        DnsRecordType::Srv => "SRV",
        DnsRecordType::Https => "HTTPS",
        DnsRecordType::Svcb => "SVCB",
        DnsRecordType::Ptr => "PTR",
    }
}

/// Canonical order in which DNS record types are rendered.
const ALL_DNS_RECORD_TYPES: [DnsRecordType; 12] = [
    DnsRecordType::A,
    DnsRecordType::Aaaa,
    DnsRecordType::Cname,
    DnsRecordType::Mx,
    DnsRecordType::Txt,
    DnsRecordType::Ns,
    DnsRecordType::Soa,
    DnsRecordType::Caa,
    DnsRecordType::Srv,
    DnsRecordType::Https,
    DnsRecordType::Svcb,
    DnsRecordType::Ptr,
];
/// Render repeated DNS resolution results (`dns --count N`) as human text.
#[must_use]
pub fn render_dns_repeat(style: &Style, host: &str, results: &[DnsRepeatResult]) -> String {
    let mut out = String::from("Repeated DNS ");
    out.push_str(&escape_control_chars(host));
    out.push('\n');
    for r in results {
        // Identify the resolver and record type on the row, like `render_dns`
        // groups by resolver then lists each record type's addresses.
        let label = escape_control_chars(&r.resolver.label());
        let _ = writeln!(out, "  {label} {}", rt_label(r.record_type));
        let _ = writeln!(out, "    attempts: {}", r.attempts);
        let _ = writeln!(out, "    success:  {} ({:.1}%)", r.successes, r.success_rate * 100.0);
        let _ = writeln!(
            out,
            "    failure:  {}",
            if r.failures > 0 {
                style.fail(r.failures.to_string())
            } else {
                r.failures.to_string()
            }
        );
        for fc in &r.failure_counts {
            let _ = writeln!(out, "      - {}", style.fail(format!("{}: {}", fc.kind, fc.count)));
        }
        if let Some(ttl) = r.ttl {
            let _ = writeln!(out, "    ttl: {ttl} s");
        }
        if r.latency.count > 0 {
            out.push_str("    latency:\n");
            let _ = writeln!(out, "      min:  {}", ms_or_dash(r.latency.min));
            let _ = writeln!(out, "      p50:  {}", ms_or_dash(r.latency.p50));
            let _ = writeln!(out, "      p90:  {}", ms_or_dash(r.latency.p90));
            let _ = writeln!(out, "      p95:  {}", ms_or_dash(r.latency.p95));
            let _ = writeln!(out, "      p99:  {}", ms_or_dash(r.latency.p99));
            let _ = writeln!(out, "      max:  {}", ms_or_dash(r.latency.max));
            let _ = writeln!(out, "      jitter: {}", ms_or_dash(r.latency.jitter));
        }
    }
    out
}
