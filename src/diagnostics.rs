//! Deterministic, I/O-free diagnostic engine over normalized observations.
//! Rule families: `dns`, `connectivity`, `protocol` and `filtering`.

mod connectivity;
mod dns;
mod filtering;
mod protocol;

use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecordType, Evidence, HttpObservation, ProbeResult,
    Severity, TcpObservation, TlsObservation,
};

/// Inputs to the diagnostic engine: the observations collected by the probe
/// layer.
#[derive(Debug)]
pub struct DiagnosticInput<'a> {
    /// Hostname the user targeted.
    pub hostname: &'a str,
    /// DNS observations (per resolver / record type).
    pub dns: &'a [DnsObservation],
    /// TCP connection observations (per destination address).
    pub tcp: &'a [TcpObservation],
    /// TLS handshake observations (per destination address).
    pub tls: &'a [TlsObservation],
    /// HTTPS / HTTP observations (per destination address).
    pub http: &'a [HttpObservation],
    /// Repeated probe results (per destination address).
    pub probes: &'a [ProbeResult],
}

/// Evaluate all rules deterministically; returns one healthy diagnosis when clean.
#[must_use]
pub fn diagnose(input: &DiagnosticInput) -> Vec<Diagnosis> {
    let mut out = Vec::new();
    let dns_signal = dns::dns_rules(input, &mut out);
    connectivity::connectivity_rules(input, &mut out);
    connectivity::family_rules(input, &mut out);
    protocol::tls_layer_rules(input, &mut out);
    protocol::certificate_lifetime_rules(input, &mut out);
    protocol::certificate_coverage_rules(input, &mut out);
    protocol::http_layer_rules(input, &mut out);
    protocol::redirect_rules(input, &mut out);
    protocol::http_consistency_rules(input, &mut out);
    protocol::truncated_body_rules(input, &mut out);
    protocol::quic_rules(input, &mut out);
    let mut intermittent_targets = std::collections::BTreeSet::new();
    protocol::intermittent_rules(input, &mut out, &mut intermittent_targets);
    protocol::status_flapping_rules(input, &mut out, &mut intermittent_targets);
    protocol::latency_instability_rules(input, &mut out, &mut intermittent_targets);
    filtering::filtering_rules(input, dns_signal, &mut out);

    let any_observation = !input.dns.is_empty()
        || !input.tcp.is_empty()
        || !input.tls.is_empty()
        || !input.http.is_empty()
        || !input.probes.is_empty();
    let observed_layers = usize::from(input.dns.iter().any(|o| o.record_type != DnsRecordType::Ptr))
        + usize::from(!input.tcp.is_empty())
        + usize::from(!input.tls.is_empty())
        + usize::from(!input.http.is_empty())
        + usize::from(!input.probes.is_empty());
    let failures = unclassified_failures(input, &out);
    if !any_observation {
        out.push(Diagnosis {
            severity: Severity::Info,
            category: DiagnosticCategory::Unknown,
            rule: "unknown_no_observations",
            confidence: Confidence::Unknown,
            summary: format!("No protocol observations were provided for {}", input.hostname),
            evidence: Vec::new(),
            possible_causes: Vec::new(),
        });
    } else if out.is_empty() && failures.is_empty() {
        let (confidence, detail) = if observed_layers >= 2 {
            (
                Confidence::High,
                "Every observed protocol layer succeeded or showed only expected behavior.",
            )
        } else {
            (
                Confidence::Low,
                "Only one protocol layer was observed; confidence is limited.",
            )
        };
        out.push(Diagnosis {
            severity: Severity::Info,
            category: DiagnosticCategory::Healthy,
            rule: "healthy",
            confidence,
            summary: format!("No significant connectivity anomaly observed for {}", input.hostname),
            evidence: vec![Evidence {
                detail: detail.to_string(),
            }],
            possible_causes: Vec::new(),
        });
    } else if !failures.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Unknown,
            rule: "unknown_unclassified_failure",
            confidence: Confidence::Low,
            summary: format!(
                "One or more probes for {} failed without a more specific diagnosis",
                input.hostname
            ),
            evidence: failures.into_iter().map(|detail| Evidence { detail }).collect(),
            possible_causes: vec![
                "transient failure in a probe stage not covered by a dedicated rule".into(),
                "local environment or caller-input problem before the network path".into(),
                "a probe failed while a separate phase succeeded".into(),
            ],
        });
    }
    out
}

/// Describe failed/incomplete observations that no rule family classified.
/// Failures suppressed or covered by an emitted rule (DNS resolution,
/// connectivity, TLS handshake, HTTP layer/truncation/QUIC path, intermittent
/// repeat) are filtered out so adding this fallback never duplicates them.
#[allow(clippy::too_many_lines)] // one filtered collector per observation layer
fn unclassified_failures(input: &DiagnosticInput, out: &[Diagnosis]) -> Vec<String> {
    let has_dns_failure_rule = out
        .iter()
        .any(|d| matches!(d.rule, "dns_total_failure" | "dns_partial_resolver_failure"));
    let has_tcp_rule = out.iter().any(|d| {
        matches!(
            d.category,
            DiagnosticCategory::TotalConnectivityLoss
                | DiagnosticCategory::PartialConnectivity
                | DiagnosticCategory::AddressFamily
        )
    });
    let has_quic_path_rule = out.iter().any(|d| d.rule == "quic_path_failure");
    let mut details = Vec::new();
    for obs in input.dns {
        // Reverse PTR lookups are optional `--reverse` evidence: an absent PTR
        // is normal for many addresses and must not turn a healthy run into an
        // Unknown anomaly (which would also trip `--strict`).
        if obs.record_type == DnsRecordType::Ptr {
            continue;
        }
        if let Some(err) = &obs.error
            && !dns::is_suppressed_system_failure(obs, input.dns)
        {
            if has_dns_failure_rule && matches!(obs.record_type, DnsRecordType::A | DnsRecordType::Aaaa) {
                continue;
            }
            details.push(format!(
                "DNS {} ({}): {}",
                obs.resolver.label(),
                obs.record_type,
                err.message
            ));
        }
    }
    for obs in input.tcp {
        if !obs.success && !has_tcp_rule {
            let reason = obs
                .failure
                .as_ref()
                .map_or_else(|| "failed".to_string(), |e| e.kind.to_string());
            details.push(format!("TCP {}: {reason}", obs.destination));
        }
    }
    for obs in input.tls {
        if !obs.success {
            if obs.failure.as_ref().is_some_and(protocol::is_tls_handshake_failure) {
                continue;
            }
            let reason = obs
                .failure
                .as_ref()
                .map_or_else(|| "failed".to_string(), |e| e.kind.to_string());
            details.push(format!("TLS {}: {reason}", obs.destination));
        }
    }
    for obs in input.http {
        if let Some(err) = &obs.failure {
            if protocol::http_failure_covered_by_layer(obs, input)
                || protocol::is_tls_handshake_failure(err)
                || (has_quic_path_rule && protocol::is_quic_transport_failure(obs))
                || (has_tcp_rule && protocol::http_failure_inherited_tcp(obs, input))
            {
                continue;
            }
            details.push(format!(
                "{} {}: {}",
                obs.protocol.as_deref().unwrap_or("HTTP"),
                obs.destination,
                err.kind
            ));
        } else if obs.body_bytes.is_none() {
            if obs.status.is_some() {
                continue;
            }
            details.push(format!(
                "{} {}: body did not complete",
                obs.protocol.as_deref().unwrap_or("HTTP"),
                obs.destination
            ));
        }
    }
    for probe in input.probes {
        if probe.failures > 0 {
            let other_repeat_succeeded = input
                .probes
                .iter()
                .any(|other| other.destination == probe.destination && other.successes > 0);
            let single_shot_ok = input
                .tcp
                .iter()
                .any(|o| o.destination == probe.destination && o.success)
                || input
                    .tls
                    .iter()
                    .any(|o| o.destination == probe.destination && o.success)
                || input.http.iter().any(|o| {
                    o.destination == probe.destination
                        && o.failure.is_none()
                        && o.status.is_some()
                        && o.body_bytes.is_some()
                });
            let covered_by_intermittent = probe.attempts > 1
                && (probe.successes > 0
                    || (other_repeat_succeeded && out.iter().any(|d| d.rule == "intermittent_connectivity"))
                    || (!other_repeat_succeeded && single_shot_ok));
            if covered_by_intermittent {
                continue;
            }
            details.push(format!(
                "repeat probe {}: {}/{} failed",
                probe.destination, probe.failures, probe.attempts
            ));
        }
    }
    details
}

#[cfg(test)]
mod tests;
