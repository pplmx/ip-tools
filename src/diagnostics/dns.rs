//! DNS-resolution diagnostic rules.

use super::DiagnosticInput;
use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType, Evidence, ResolverKind,
    Severity,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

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
    // Per *resolver* combined address sets (A + AAAA together). Disagreement
    // is meaningful only across different resolvers: a single resolver that
    // returns both an A and an AAAA set is answering normally, not disagreeing
    // with itself — comparing those as separate sets would flag every
    // dual-stack hostname as "resolvers disagree".
    let mut per_resolver: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    // Per-resolver outcome: (explicitly configured?, had a successful lookup,
    // first error message). Used to distinguish a configured resolver outage
    // or NODATA disagreement from ordinary system-resolver split-horizon
    // behavior.
    let mut outcomes: BTreeMap<String, (bool, bool, Option<String>)> = BTreeMap::new();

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
        let explicit = !matches!(&obs.resolver, ResolverKind::System);
        let outcome = outcomes.entry(obs.resolver.label()).or_insert((explicit, false, None));
        if obs.error.is_some() {
            any_failure = true;
            failed.push(obs);
            if outcome.2.is_none() {
                outcome.2 = obs.error.as_ref().map(|e| e.message.clone());
            }
        } else {
            any_success = true;
            outcome.1 = true;
            if !obs.records.is_empty() {
                per_resolver
                    .entry(format!("{:?}", obs.resolver))
                    .or_default()
                    .extend(obs.records.iter().filter_map(DnsRecord::address));
            }
        }
    }
    let explicit_failures: Vec<String> = outcomes
        .iter()
        .filter(|(_, (explicit, ok, _))| *explicit && !*ok)
        .map(|(label, (_, _, error))| format!("{label}: {}", error.as_deref().unwrap_or("no successful A/AAAA lookup")))
        .collect();

    // Disagreement: distinct combined address sets across different resolvers.
    let mut distinct: Vec<BTreeSet<IpAddr>> = Vec::new();
    for set in per_resolver.values() {
        if !distinct.contains(set) {
            distinct.push(set.clone());
        }
    }
    let disagreement = distinct.len() > 1;

    if any_failure && !any_success {
        // Nothing resolved anywhere.
        let ids: Vec<String> = failed
            .iter()
            .map(|f| f.error.as_ref().map(|e| e.message.clone()).unwrap_or_default())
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
                evidence: vec![Evidence {
                    detail: format!("{} distinct address sets returned", distinct.len()),
                }],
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
