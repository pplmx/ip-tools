//! DNS-resolution diagnostic rules.

use super::DiagnosticInput;
use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType, Evidence, ResolverKind,
    Severity,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Per-resolver outcome across the forward A/AAAA observations.
struct ResolverOutcome {
    /// Whether this resolver was explicitly configured (not the system one).
    explicit: bool,
    /// Number of successful A/AAAA lookups.
    successes: usize,
    /// Failed lookups as (record type, error message).
    failures: Vec<(DnsRecordType, String)>,
}

/// DNS rules. Returns whether resolver disagreement was observed (also feeds
/// the filtering analysis).
#[allow(clippy::too_many_lines)] // one verdict block per DNS failure mode
pub(super) fn dns_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) -> bool {
    if input.dns.is_empty() {
        return false;
    }
    let mut any_success = false;
    let mut any_failure = false;
    let mut failed: Vec<&DnsObservation> = Vec::new();
    // Disagreement is compared per record type across *different resolvers*:
    // a single resolver returning both A and AAAA is answering normally (not
    // disagreeing with itself), and a resolver that failed AAAA must not be
    // compared as if it returned an empty A+AAAA set — a partial failure is
    // not resolver disagreement.
    let mut per_type: [BTreeMap<String, BTreeSet<IpAddr>>; 2] = [BTreeMap::new(), BTreeMap::new()];
    let mut type_had_records = [false; 2];
    let mut outcomes: BTreeMap<String, ResolverOutcome> = BTreeMap::new();

    for obs in input.dns {
        // Only forward A/AAAA observations speak to whether the hostname
        // resolved. Reverse (PTR) lookups are optional evidence layered on by
        // `--reverse`: an absent PTR record is normal for many addresses, so a
        // failed PTR lookup must not look like "the hostname did not resolve"
        // (e.g. `diagnose <literal> --reverse` on an address with no reverse
        // zone would otherwise raise a false HIGH resolution-failure verdict).
        if !matches!(obs.record_type, DnsRecordType::A | DnsRecordType::Aaaa) {
            continue;
        }
        let idx = usize::from(obs.record_type == DnsRecordType::Aaaa);
        let explicit = !matches!(&obs.resolver, ResolverKind::System);
        let label = obs.resolver.label();
        let outcome = outcomes.entry(label.clone()).or_insert_with(|| ResolverOutcome {
            explicit,
            successes: 0,
            failures: Vec::new(),
        });
        if let Some(err) = &obs.error {
            any_failure = true;
            failed.push(obs);
            outcome.failures.push((obs.record_type, err.message.clone()));
        } else {
            any_success = true;
            outcome.successes += 1;
            if !obs.records.is_empty() {
                type_had_records[idx] = true;
            }
            per_type[idx]
                .entry(label)
                .or_default()
                .extend(obs.records.iter().filter_map(DnsRecord::address));
        }
    }
    let mut explicit_failures: Vec<String> = Vec::new();
    for (label, outcome) in &outcomes {
        if !outcome.explicit {
            continue;
        }
        // A host-wide NODATA for one record type is normal (e.g. an A-only
        // host's AAAA answer). Suppress only that exact condition; a timeout,
        // SERVFAIL, NXDOMAIN or any other configured-resolver failure must
        // still surface even when no resolver returned records of that type.
        // Suppressing every partial failure made an AAAA timeout disappear on
        // A-only hosts, hiding an unhealthy configured resolver.
        for (ty, message) in &outcome.failures {
            let idx = usize::from(*ty == DnsRecordType::Aaaa);
            if !type_had_records[idx] && is_no_records_message(message, *ty) {
                continue;
            }
            explicit_failures.push(format!("{label} ({ty}): {message}"));
        }
    }

    // Disagreement: distinct address sets for the same record type across
    // resolvers that both answered it.
    let mut disagreement = false;
    let mut disagreement_details: Vec<String> = Vec::new();
    for (idx, by_resolver) in per_type.iter().enumerate() {
        if by_resolver.len() < 2 {
            continue;
        }
        let mut distinct: Vec<&BTreeSet<IpAddr>> = Vec::new();
        for set in by_resolver.values() {
            if !distinct.contains(&set) {
                distinct.push(set);
            }
        }
        if distinct.len() > 1 {
            disagreement = true;
            let ty = if idx == 0 { "A" } else { "AAAA" };
            let rendered = distinct
                .iter()
                .map(|set| {
                    let ips = set.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
                    format!("[{ips}]")
                })
                .collect::<Vec<_>>()
                .join(" vs ");
            disagreement_details.push(format!("{ty}: {rendered}"));
        }
    }

    let substantive_failed: Vec<&DnsObservation> = failed
        .iter()
        .copied()
        .filter(|f| {
            let message = f.error.as_ref().map_or("", |e| e.message.as_str());
            !is_no_records_message(message, f.record_type)
        })
        .collect();
    if any_failure && !any_success && !substantive_failed.is_empty() {
        // Nothing resolved anywhere and at least one failure was a real
        // lookup/resolver failure (not merely a normal NODATA answer).
        let ids: Vec<String> = substantive_failed
            .iter()
            .map(|f| f.error.as_ref().map_or_default(|e| e.message.clone()))
            .collect();
        out.push(Diagnosis {
            severity: Severity::High,
            category: DiagnosticCategory::Dns,
            confidence: Confidence::High,
            summary: format!("DNS resolution failed for {} from every resolver", input.hostname),
            evidence: vec![
                Evidence {
                    detail: "no A/AAAA records returned".into(),
                },
                Evidence { detail: ids.join("; ") },
            ],
            possible_causes: vec![
                "resolver outage".into(),
                "upstream network problem".into(),
                "domain does not exist or has no records".into(),
                "local DNS configuration / filtering".into(),
            ],
        });
    } else {
        if !explicit_failures.is_empty() {
            out.push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Dns,
                confidence: Confidence::Medium,
                summary: format!("Some configured DNS resolvers failed for {}", input.hostname),
                evidence: vec![Evidence {
                    detail: explicit_failures.join("; "),
                }],
                possible_causes: vec![
                    "resolver outage or network path issue".into(),
                    "wrong resolver configuration".into(),
                    "rate limiting or blocked encrypted DNS".into(),
                    "resolver does not have records for the hostname".into(),
                ],
            });
        }
        if disagreement {
            out.push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::Dns,
                confidence: Confidence::Low,
                summary: format!("Resolvers disagree on {}'s addresses", input.hostname),
                evidence: disagreement_details
                    .into_iter()
                    .map(|detail| Evidence { detail })
                    .collect(),
                possible_causes: vec![
                    "GeoDNS".into(),
                    "CDN / load-balanced DNS".into(),
                    "EDNS Client Subnet (ECS)".into(),
                    "caching or normal resolver differences".into(),
                    "DNS manipulation (unproven)".into(),
                ],
            });
        }
    }
    disagreement
}

/// Whether a DNS failure message is the normal "no records of this type"
/// (NODATA) answer rather than a resolver path/configuration failure.
fn is_no_records_message(message: &str, record_type: DnsRecordType) -> bool {
    message.starts_with(&format!("no {record_type} records found for "))
}
