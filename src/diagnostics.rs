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

    if out.is_empty() {
        let observed_layers = usize::from(!input.dns.is_empty())
            + usize::from(!input.tcp.is_empty())
            + usize::from(!input.tls.is_empty())
            + usize::from(!input.http.is_empty())
            + usize::from(!input.probes.is_empty());
        if observed_layers == 0 {
            out.push(Diagnosis {
                severity: Severity::Info,
                category: DiagnosticCategory::Unknown,
                rule: "unknown_no_observations",
                confidence: Confidence::Unknown,
                summary: format!("No protocol observations were provided for {}", input.hostname),
                evidence: Vec::new(),
                possible_causes: Vec::new(),
            });
        } else {
            // Unclassified failures must not be presented as Healthy.
            let failures = unclassified_failures(input);
            if failures.is_empty() {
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
            } else {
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
        }
    }
    out
}

/// Describe failed/incomplete observations that no rule family classified.
/// Only called when the rule output is empty, so any entry here is a real
/// fall-through that would otherwise be reported as Healthy.
fn unclassified_failures(input: &DiagnosticInput) -> Vec<String> {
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
            details.push(format!(
                "DNS {} ({}): {}",
                obs.resolver.label(),
                obs.record_type,
                err.message
            ));
        }
    }
    for obs in input.tcp {
        if !obs.success {
            let reason = obs
                .failure
                .as_ref()
                .map_or_else(|| "failed".to_string(), |e| e.kind.to_string());
            details.push(format!("TCP {}: {reason}", obs.destination));
        }
    }
    for obs in input.tls {
        if !obs.success {
            let reason = obs
                .failure
                .as_ref()
                .map_or_else(|| "failed".to_string(), |e| e.kind.to_string());
            details.push(format!("TLS {}: {reason}", obs.destination));
        }
    }
    for obs in input.http {
        if let Some(err) = &obs.failure {
            details.push(format!(
                "{} {}: {}",
                obs.protocol.as_deref().unwrap_or("HTTP"),
                obs.destination,
                err.kind
            ));
        } else if obs.body_bytes.is_none() {
            details.push(format!(
                "{} {}: body did not complete",
                obs.protocol.as_deref().unwrap_or("HTTP"),
                obs.destination
            ));
        }
    }
    for probe in input.probes {
        if probe.failures > 0 {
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
