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
        if let Some(err) = &obs.error {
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
mod tests {
    use super::*;
    use crate::model::{
        DnsRecord, DnsRecordType, FailureCount, FailureKind, LatencyStats, ProbeError, ProbeStage, ResolverKind,
    };

    fn addr_rec(ip: &str) -> DnsRecord {
        match ip.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(v) => DnsRecord::A(v),
            std::net::IpAddr::V6(v) => DnsRecord::Aaaa(v),
        }
    }

    fn tp(addr: &str, ok: bool) -> TcpObservation {
        TcpObservation {
            destination: addr.parse().unwrap(),
            success: ok,
            latency_ms: ok.then_some(10),
            failure: (!ok).then(|| ProbeError {
                kind: FailureKind::Timeout,
                message: "timeout".into(),
                stage: None,
            }),
        }
    }

    fn dns_ok(host: &str, kind: DnsRecordType, ip: &str) -> DnsObservation {
        DnsObservation {
            hostname: host.into(),
            resolver: ResolverKind::System,
            record_type: kind,
            records: vec![addr_rec(ip)],
            ttl: Some(60),
            latency_ms: Some(5),
            error: None,
        }
    }

    fn dns_fail(host: &str) -> DnsObservation {
        DnsObservation {
            hostname: host.into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::A,
            records: vec![],
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: FailureKind::Dns,
                message: "no answer".into(),
                stage: None,
            }),
        }
    }

    fn input<'a>(
        dns: &'a [DnsObservation],
        tcp: &'a [TcpObservation],
        tls: &'a [TlsObservation],
        http: &'a [HttpObservation],
        probes: &'a [ProbeResult],
    ) -> DiagnosticInput<'a> {
        DiagnosticInput {
            hostname: "example.com",
            dns,
            tcp,
            tls,
            http,
            probes,
        }
    }

    fn categories(di: &[Diagnosis]) -> Vec<DiagnosticCategory> {
        di.iter().map(|d| d.category).collect()
    }

    #[test]
    fn healthy_when_nothing_anomalous() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true)];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert_eq!(categories(&out), vec![DiagnosticCategory::Healthy]);
        assert_eq!(out[0].confidence, Confidence::High);
    }

    #[test]
    fn empty_input_is_unknown_not_healthy() {
        let out = diagnose(&input(&[], &[], &[], &[], &[]));
        assert_eq!(categories(&out), vec![DiagnosticCategory::Unknown]);
        assert_eq!(out[0].confidence, Confidence::Unknown);
        assert_eq!(out[0].rule, "unknown_no_observations");
    }

    #[test]
    fn diagnoses_expose_stable_snake_case_rule_ids() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true)];
        let healthy = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert_eq!(healthy[0].rule, "healthy");

        let failed_tcp = [tp("1.1.1.1:443", false)];
        let out = diagnose(&input(&[], &failed_tcp, &[], &[], &[]));
        let loss = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::TotalConnectivityLoss)
            .expect("total-loss diagnosis");
        assert_eq!(loss.rule, "total_connectivity_loss");
        assert!(
            loss.rule.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "rule id must be stable snake_case: {}",
            loss.rule
        );
        let json = serde_json::to_value(loss).expect("serialize diagnosis");
        assert_eq!(json["rule"], "total_connectivity_loss");
    }

    #[test]
    fn single_layer_healthy_is_low_confidence() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert_eq!(categories(&out), vec![DiagnosticCategory::Healthy]);
        assert_eq!(out[0].confidence, Confidence::Low);
    }

    #[test]
    fn total_loss_when_all_tcp_fail() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", false)];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::TotalConnectivityLoss));
    }

    #[test]
    fn total_loss_confidence_scales_with_number_of_failing_addresses() {
        let single = [tp("1.1.1.1:443", false)];
        let out = diagnose(&input(&[], &single, &[], &[], &[]));
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::TotalConnectivityLoss)
            .expect("total-loss verdict");
        assert_eq!(
            d.confidence,
            Confidence::Medium,
            "single address down is not High: {out:?}"
        );

        let multi = [tp("1.1.1.1:443", false), tp("1.1.1.2:443", false)];
        let out = diagnose(&input(&[], &multi, &[], &[], &[]));
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::TotalConnectivityLoss)
            .expect("total-loss verdict");
        assert_eq!(
            d.confidence,
            Confidence::High,
            "multiple addresses down corroborate: {out:?}"
        );
    }

    #[test]
    fn partial_connectivity_when_some_fail() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true), tp("2.2.2.2:443", false)];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::PartialConnectivity));
    }

    #[test]
    fn address_family_split() {
        let tcp = [tp("1.1.1.1:443", true), tp("[2001:db8::1]:443", false)];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::AddressFamily));
    }

    #[test]
    fn address_family_fires_in_both_orientations() {
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timeout".into(),
                    stage: None,
                }),
            },
            tp("[2001:db8::1]:443", true),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        let af = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::AddressFamily)
            .expect("address-family diagnosis");
        let evidence: String = af
            .evidence
            .iter()
            .map(|e| e.detail.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            evidence.contains("IPv4: unreachable"),
            "failing family must be named: {evidence:?}"
        );
        assert!(evidence.contains("IPv6: reachable"));
        assert_eq!(af.severity, Severity::Low);
    }

    #[test]
    fn single_family_input_never_raises_address_family() {
        let tcp = [tp("1.1.1.1:443", true), tp("2.2.2.2:443", false)];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::AddressFamily),
            "a single-family input must not raise an AddressFamily verdict: {out:?}"
        );
        assert!(categories(&out).contains(&DiagnosticCategory::PartialConnectivity));
    }

    #[test]
    fn ipv4_locally_unreachable_reports_family_asymmetry_only() {
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            tp("[2001:db8::1]:443", true),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PartialConnectivity),
            "locally-unroutable IPv4 must not be partial connectivity: {out:?}"
        );
        assert!(categories(&out).contains(&DiagnosticCategory::AddressFamily));
    }

    #[test]
    fn partial_connectivity_not_raised_when_all_failures_are_local_unreachability() {
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PartialConnectivity),
            "locally-unroutable family must not be read as destination partial connectivity: {out:?}"
        );
        assert!(categories(&out).contains(&DiagnosticCategory::AddressFamily));
    }

    #[test]
    fn both_families_locally_unreachable_are_not_reported_healthy() {
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Healthy),
            "dual-family local unreachability must not be Healthy: {out:?}"
        );
        let af = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::AddressFamily)
            .expect("the local condition must be named");
        assert!(
            af.summary.contains("IPv4 and IPv6") && af.summary.contains("locally unreachable"),
            "summary must name both locally-unreachable families: {af:?}"
        );
    }

    #[test]
    fn single_family_locally_unreachable_is_not_reported_healthy() {
        let tcp = [
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Healthy),
            "a wholly-unreachable lone family must not be Healthy: {out:?}"
        );
        let af = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::AddressFamily)
            .expect("the local condition must be named");
        assert!(
            af.summary.contains("locally unreachable"),
            "summary names the local no-route condition: {af:?}"
        );
    }

    #[test]
    fn total_connectivity_loss_not_raised_when_all_failures_are_local_unreachability() {
        let tcp = [
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::TotalConnectivityLoss),
            "a locally-unroutable family must not be read as total destination loss: {out:?}"
        );
        let path_failures = [
            TcpObservation {
                destination: "1.1.1.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "1.1.1.2:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                    stage: None,
                }),
            },
        ];
        let path_out = diagnose(&input(&[], &path_failures, &[], &[], &[]));
        assert!(
            categories(&path_out).contains(&DiagnosticCategory::TotalConnectivityLoss),
            "real total loss must still fire: {path_out:?}"
        );
    }

    #[test]
    fn partial_local_unreachability_with_same_family_failure_is_not_healthy() {
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "1.1.1.2:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::HostUnreachable,
                    message: "host unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Healthy),
            "a locally-unreachable address must not fall through to Healthy: {out:?}"
        );
        let p = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::PartialConnectivity)
            .expect("same-family local unreachability must be reported");
        assert!(p.summary.contains("locally unreachable"), "summary: {p:?}");
        assert_eq!(p.severity, Severity::Low);
        assert!(
            p.evidence.iter().any(|e| e.detail.contains("reachable: 1.1.1.1:443")),
            "evidence should name the reachable address: {p:?}"
        );
        assert!(
            p.evidence
                .iter()
                .any(|e| e.detail.contains("locally unreachable: 1.1.1.2:443")),
            "evidence should name the failed address: {p:?}"
        );
    }

    #[test]
    fn partial_connectivity_fires_when_any_failure_is_path_evidence() {
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::PartialConnectivity));
        let p = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::PartialConnectivity)
            .unwrap();
        assert_eq!(p.confidence, Confidence::High);
        assert!(categories(&out).contains(&DiagnosticCategory::AddressFamily));
    }

    #[test]
    fn tls_layer_failure_where_tcp_ok() {
        let tcp = [tp("1.1.1.1:443", true)];
        let tls = [TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::TlsHandshake,
                message: "hs".into(),
                stage: None,
            }),
        }];
        let out = diagnose(&input(&[], &tcp, &tls, &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::Tls));
    }

    #[test]
    fn http3_quic_path_failure_is_not_an_http_layer_error() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true)];
        let http = [
            HttpObservation {
                destination: "1.1.1.1:443".parse().unwrap(),
                host: "example.com".into(),
                method: "GET".into(),
                path: "/".into(),
                tls: None,
                protocol: Some("HTTP/1.1".into()),
                status: Some(200),
                location: None,
                headers: Vec::new(),
                body_bytes: Some(100),
                body_capped: false,
                body_snippet: None,
                ttfb_ms: None,
                latency_ms: Some(30),
                failure: None,
            },
            HttpObservation {
                destination: "1.1.1.1:443".parse().unwrap(),
                host: "example.com".into(),
                method: "GET".into(),
                path: "/".into(),
                tls: None,
                protocol: Some("HTTP/3".into()),
                status: None,
                location: None,
                headers: Vec::new(),
                body_bytes: None,
                body_capped: false,
                body_snippet: None,
                ttfb_ms: None,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "quic handshake to 1.1.1.1:443 timed out".into(),
                    stage: Some(ProbeStage::Quic),
                }),
            },
        ];
        let out = diagnose(&input(&dns, &tcp, &[], &http, &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Http),
            "an h3 QUIC timeout must not be an HTTP-layer error: {out:?}"
        );
        assert!(
            categories(&out).contains(&DiagnosticCategory::Quic),
            "the QUIC path failure is quic_rules' verdict: {out:?}"
        );
    }

    #[test]
    fn http1_tls_handshake_stall_is_not_an_http_layer_error() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true)];
        let tls = [TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "tls handshake to 1.1.1.1:443 with SNI example.com timed out after 2s".into(),
                stage: Some(ProbeStage::Tls),
            }),
        }];
        let http = [HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: None,
            location: None,
            headers: Vec::new(),
            body_bytes: None,
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "tls handshake to 1.1.1.1:443 with SNI example.com timed out after 2s".into(),
                stage: Some(ProbeStage::Tls),
            }),
        }];
        let out = diagnose(&input(&dns, &tcp, &tls, &http, &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Http),
            "a TLS-handshake stall must not be re-read as an HTTP-layer error: {out:?}"
        );
        assert!(
            categories(&out).contains(&DiagnosticCategory::Tls),
            "the TLS-layer rule still owns the stall: {out:?}"
        );
    }

    #[test]
    fn truncated_http_body_is_diagnosed() {
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1")];
        let tcp = [tp("1.1.1.1:443", true)];
        let http = [HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: None, // headers received, body stalled
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(30),
            failure: None,
        }];
        let out = diagnose(&input(&dns, &tcp, &[], &http, &[]));
        let truncated = out.iter().find(|d| d.category == DiagnosticCategory::Http);
        assert!(
            truncated.is_some_and(|d| d.severity == Severity::Low),
            "truncated body must be a Low diagnosis: {out:?}"
        );
    }

    #[test]
    fn intermittent_from_probe_result() {
        let mut stats = LatencyStats::default();
        stats.push(100);
        stats.push(200);
        let probe = ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts: 2,
            successes: 1,
            failures: 1,
            success_rate: 0.5,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![],
            status_counts: Vec::new(),
        };
        let out = diagnose(&input(&[], &[], &[], &[], &[probe]));
        assert!(categories(&out).contains(&DiagnosticCategory::Intermittent));
    }

    fn dns_ok_for(resolver: ResolverKind, kind: DnsRecordType, ip: &str) -> DnsObservation {
        DnsObservation {
            hostname: "example.com".into(),
            resolver,
            record_type: kind,
            records: vec![addr_rec(ip)],
            ttl: Some(60),
            latency_ms: Some(5),
            error: None,
        }
    }

    #[test]
    fn partial_aaaa_failure_is_not_disagreement_or_filtering_signal() {
        let custom = ResolverKind::Custom("10.0.0.53:53".parse().unwrap());
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: ResolverKind::System,
                record_type: DnsRecordType::Aaaa,
                records: Vec::new(),
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "dns lookup of example.com (AAAA) timed out".into(),
                    stage: None,
                }),
            },
            dns_ok_for(custom.clone(), DnsRecordType::A, "1.1.1.1"),
            dns_ok_for(custom, DnsRecordType::Aaaa, "2001:db8::1"),
        ];
        let tcp = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::ConnectionReset,
                message: "reset".into(),
                stage: None,
            }),
        }];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Dns),
            "a partial A/AAAA failure must not be called resolver disagreement: {out:?}"
        );
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PossibleNetworkFiltering),
            "the partial failure must not supply a false filtering signal: {out:?}"
        );
    }

    #[test]
    fn partial_configured_aaaa_failure_is_flagged_without_inventing_disagreement() {
        let custom = ResolverKind::Custom("10.0.0.53:53".parse().unwrap());
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            dns_ok("example.com", DnsRecordType::Aaaa, "2001:db8::1"),
            dns_ok_for(custom.clone(), DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: custom,
                record_type: DnsRecordType::Aaaa,
                records: Vec::new(),
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "dns lookup of example.com (AAAA) timed out".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Dns)
            .expect("configured resolver partial failure must raise a Dns diagnosis");
        assert!(d.summary.contains("configured DNS resolvers failed"), "{d:?}");
        assert!(
            d.evidence.iter().any(|e| e.detail.contains("10.0.0.53:53 (AAAA)")),
            "evidence must name the failed resolver and type: {d:?}"
        );
        assert!(
            !out.iter().any(|d| d.summary.contains("Resolvers disagree")),
            "partial failure must not be reported as disagreement: {out:?}"
        );
    }

    #[test]
    fn configured_resolver_aaaa_timeout_is_flagged_even_without_any_aaaa_records() {
        let custom = ResolverKind::Custom("10.0.0.53:53".parse().unwrap());
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: ResolverKind::System,
                record_type: DnsRecordType::Aaaa,
                records: vec![],
                ttl: None,
                latency_ms: Some(1),
                error: None,
            },
            dns_ok_for(custom.clone(), DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: custom,
                record_type: DnsRecordType::Aaaa,
                records: vec![],
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "dns lookup of example.com (AAAA) timed out".into(),
                    stage: None,
                }),
            },
        ];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Dns)
            .expect("configured AAAA timeout must raise a Dns diagnosis");
        assert!(
            d.evidence
                .iter()
                .any(|e| e.detail.contains("10.0.0.53:53 (AAAA)") && e.detail.contains("timed out")),
            "evidence must name the configured resolver and AAAA timeout: {d:?}"
        );

        let nodata_custom = [DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::Custom("10.0.0.53:53".parse().unwrap()),
            record_type: DnsRecordType::Aaaa,
            records: vec![],
            ttl: None,
            latency_ms: Some(1),
            error: None,
        }];
        let out = diagnose(&input(&nodata_custom, &[], &[], &[], &[]));
        assert!(
            !out.iter().any(|d| d.category == DiagnosticCategory::Dns),
            "normal NODATA must not be flagged as a configured-resolver failure: {out:?}"
        );
    }

    #[test]
    fn all_repeated_probes_failing_after_single_shot_success_is_not_healthy() {
        let tcp = [tp("1.1.1.1:443", true)];
        let failed = ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts: 3,
            successes: 0,
            failures: 3,
            success_rate: 0.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![FailureCount {
                kind: FailureKind::Timeout,
                count: 3,
            }],
            status_counts: Vec::new(),
        };
        let out = diagnose(&input(&[], &tcp, &[], &[], &[failed]));
        assert!(
            !out.iter().any(|d| d.category == DiagnosticCategory::Healthy),
            "0/3 repeat failures after a healthy single-shot must not be Healthy: {out:?}"
        );
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Intermittent)
            .expect("all-failed repeat must raise an Intermittent diagnosis");
        assert!(d.summary.contains("All repeated probes"), "{d:?}");
    }

    #[test]
    fn single_resolver_a_and_aaaa_do_not_count_as_disagreement() {
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            dns_ok("example.com", DnsRecordType::Aaaa, "2001:db8::1"),
        ];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Dns),
            "A+AAAA from one resolver must not be a disagreement: {out:?}"
        );
    }

    #[test]
    fn ipv6_locally_unreachable_does_not_raise_filtering() {
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            dns_ok("example.com", DnsRecordType::Aaaa, "2001:db8::1"),
        ];
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
        ];
        let tls = [TlsObservation {
            destination: "[2001:db8::1]:443".parse().unwrap(),
            sni: "example.com".into(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::NetworkUnreachable,
                message: "network unreachable".into(),
                stage: None,
            }),
        }];
        let stats = LatencyStats::default();
        let probes = [ProbeResult {
            destination: "[2001:db8::1]:443".parse().unwrap(),
            attempts: 3,
            successes: 0,
            failures: 3,
            success_rate: 0.0,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![FailureCount {
                kind: FailureKind::NetworkUnreachable,
                count: 3,
            }],
            status_counts: Vec::new(),
        }];
        let out = diagnose(&input(&dns, &tcp, &tls, &[], &probes));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PossibleNetworkFiltering),
            "local IPv6 unreachability must not be read as filtering: {out:?}"
        );
    }

    #[test]
    fn filtering_requires_multiple_signals() {
        let tcp = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::ConnectionReset,
                message: "r".into(),
                stage: None,
            }),
        }];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(!categories(&out).contains(&DiagnosticCategory::PossibleNetworkFiltering));
    }

    #[test]
    fn dns_failure_all_resolvers() {
        let dns = [dns_fail("example.com")];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::Dns));
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Dns).unwrap();
        assert_eq!(d.confidence, Confidence::High);
    }

    #[test]
    fn partial_configured_resolver_failure_is_flagged_but_system_split_horizon_is_not() {
        let failed_doh = DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::Doh("https://doh.example/dns-query".into()),
            record_type: DnsRecordType::A,
            records: vec![],
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: FailureKind::Dns,
                message: "DoH request timed out".into(),
                stage: None,
            }),
        };
        let dns = [dns_ok("example.com", DnsRecordType::A, "1.1.1.1"), failed_doh];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Dns)
            .expect("partial configured resolver failure must raise a Dns diagnosis");
        assert!(
            d.summary.contains("configured DNS resolvers failed"),
            "summary must name the configured-resolver failure: {d:?}"
        );
        assert!(
            d.evidence
                .iter()
                .any(|e| e.detail.contains("https://doh.example/dns-query")),
            "evidence must identify the failed resolver: {d:?}"
        );

        let custom_ok = DnsObservation {
            hostname: "internal.example".into(),
            resolver: ResolverKind::Custom("10.0.0.53:53".parse().unwrap()),
            record_type: DnsRecordType::A,
            records: vec![addr_rec("10.1.2.3")],
            ttl: Some(60),
            latency_ms: Some(5),
            error: None,
        };
        let dns = [dns_fail("internal.example"), custom_ok];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Dns),
            "system split-horizon miss must not be a Dns diagnosis: {out:?}"
        );
    }
    #[test]
    fn certificate_coverage_uses_http_embedded_tls_evidence() {
        let dest: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
        let cert = crate::model::CertificateSummary {
            subject: "CN=wrong.example".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: vec!["wrong.example".into()],
        };
        let mut http = HttpObservation::base(dest, "example.com", "GET", "/");
        http.protocol = Some("HTTP/3".into());
        http.status = Some(200);
        http.body_bytes = Some(0);
        http.tls = Some(TlsObservation {
            destination: dest,
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: None,
            alpn: Some("h3".into()),
            certificate: Some(cert),
            latency_ms: Some(5),
            failure: None,
        });
        let out = diagnose(&input(&[], &[], &[], &[http], &[]));
        assert!(
            out.iter()
                .any(|d| d.category == DiagnosticCategory::Certificate && d.summary.contains("does not cover")),
            "HTTP/3 certificate coverage must be diagnosed: {out:?}"
        );
    }

    #[test]
    fn ptr_failure_alone_does_not_raise_resolution_failure() {
        let dns = [DnsObservation {
            hostname: "192.0.2.1".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Ptr,
            records: vec![],
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: FailureKind::Dns,
                message: "192.0.2.1.in-addr.arpa does not exist (NXDOMAIN)".into(),
                stage: None,
            }),
        }];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Dns),
            "a failed PTR lookup is normal, not a resolution failure: {out:?}"
        );
        assert!(
            out.iter().all(|d| d.category == DiagnosticCategory::Healthy),
            "a failed PTR lookup alone must not produce an anomaly: {out:?}"
        );
        let tcp = [tp("192.0.2.1:443", true)];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        assert!(
            out.iter().all(|d| d.category == DiagnosticCategory::Healthy),
            "optional PTR failure must not mask healthy TCP: {out:?}"
        );
        let out = diagnose(&input(&[dns_fail("example.com")], &[], &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::Dns));
    }

    #[test]
    fn filtering_fires_with_multiple_signals_but_low_confidence() {
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: ResolverKind::Custom("9.9.9.9:53".parse().unwrap()),
                record_type: DnsRecordType::A,
                records: vec![addr_rec("12.12.12.12")],
                ttl: None,
                latency_ms: Some(5),
                error: None,
            },
        ];
        let tcp = [tp("1.1.1.1:443", true), tp("2.2.2.2:443", false)];
        let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
        let f = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::PossibleNetworkFiltering);
        assert!(f.is_some(), "filtering diagnosis should fire with multiple signals");
        assert_eq!(f.unwrap().confidence, Confidence::Low);
        assert_ne!(f.unwrap().possible_causes, Vec::<String>::new());
    }

    #[test]
    fn filtering_does_not_double_count_one_flaky_address() {
        let tcp = [tp("1.1.1.1:443", true), tp("2.2.2.2:443", false)];
        let mut stats = LatencyStats::default();
        stats.push(100);
        stats.push(200);
        let probes = [ProbeResult {
            destination: "2.2.2.2:443".parse().unwrap(),
            attempts: 3,
            successes: 2,
            failures: 1,
            success_rate: 2.0 / 3.0,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![],
            status_counts: Vec::new(),
        }];
        let out = diagnose(&input(&[], &tcp, &[], &[], &probes));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PossibleNetworkFiltering),
            "one flaky address must not be read as two filtering signals: {out:?}"
        );
    }

    #[test]
    fn redirect_rule_ignores_304_revalidation() {
        let http = [HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(304),
            location: None,
            headers: Vec::new(),
            body_bytes: Some(0),
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(10),
            failure: None,
        }];
        let out = diagnose(&input(&[], &[], &[], &http, &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Http),
            "a cached 304 must not be an HTTP redirect diagnosis: {out:?}"
        );
    }

    #[test]
    fn intermittent_verdict_is_deduped_per_destination() {
        let mut stats = LatencyStats::default();
        stats.push(100);
        stats.push(200);
        let probes = [
            ProbeResult {
                destination: "1.1.1.1:443".parse().unwrap(),
                attempts: 3,
                successes: 2,
                failures: 1,
                success_rate: 2.0 / 3.0,
                latency: stats.summarize(),
                ttfb: LatencyStats::default().summarize(),
                failure_counts: vec![],
                status_counts: Vec::new(),
            },
            ProbeResult {
                destination: "1.1.1.1:443".parse().unwrap(),
                attempts: 3,
                successes: 2,
                failures: 1,
                success_rate: 2.0 / 3.0,
                latency: stats.summarize(),
                ttfb: LatencyStats::default().summarize(),
                failure_counts: vec![],
                status_counts: Vec::new(),
            },
        ];
        let out = diagnose(&input(&[], &[], &[], &[], &probes));
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent)
            .count();
        assert_eq!(n, 1, "one flaky destination must yield one verdict: {out:?}");
    }

    #[test]
    fn mixed_family_addresses_are_not_read_as_family_loss() {
        let tcp = [
            tp("1.1.1.1:443", true),
            tp("2.2.2.2:443", false),
            tp("[2001:db8::1]:443", true),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::AddressFamily),
            "a mixed family must not be read as whole-family loss: {out:?}"
        );
        assert!(categories(&out).contains(&DiagnosticCategory::PartialConnectivity));
    }

    fn http_obs(dest: &str, protocol: &str, status: Option<u16>, failure: Option<ProbeError>) -> HttpObservation {
        HttpObservation {
            destination: dest.parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some(protocol.into()),
            status,
            location: None,
            headers: Vec::new(),
            body_bytes: status.map(|_| 2),
            body_capped: false,
            body_snippet: status.map(|_| "ok".into()),
            ttfb_ms: Some(2),
            latency_ms: Some(5),
            failure,
        }
    }

    fn tls_fail(dest: &str, kind: FailureKind, message: &str) -> TlsObservation {
        TlsObservation {
            destination: dest.parse().unwrap(),
            sni: "example.com".into(),
            success: false,
            version: None,
            cipher: None,
            alpn: None,
            certificate: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind,
                message: message.into(),
                stage: None,
            }),
        }
    }

    fn assert_unknown_not_healthy(out: &[Diagnosis]) {
        assert!(
            !categories(out).contains(&DiagnosticCategory::Healthy),
            "failed observations must never be reported Healthy: {out:?}"
        );
        assert!(
            categories(out).contains(&DiagnosticCategory::Unknown),
            "unclassified failures should fall back to Unknown: {out:?}"
        );
    }

    #[test]
    fn http3_local_failure_is_unknown_not_healthy() {
        let tcp = [tp("192.0.2.1:443", true)];
        let http = [
            http_obs("192.0.2.1:443", "HTTP/1.1", Some(200), None),
            http_obs(
                "192.0.2.1:443",
                "HTTP/3",
                None,
                Some(ProbeError {
                    kind: FailureKind::Other,
                    message: "could not bind QUIC endpoint".into(),
                    stage: None,
                }),
            ),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &http, &[]));
        assert_unknown_not_healthy(&out);
    }

    #[test]
    fn http_internal_tcp_timeout_with_tcp_success_is_unknown_not_healthy() {
        let tcp = [tp("192.0.2.1:443", true)];
        let http = [http_obs(
            "192.0.2.1:443",
            "HTTP/1.1",
            None,
            Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "tcp connect to 192.0.2.1:443 timed out after 5s".into(),
                stage: Some(ProbeStage::Tcp),
            }),
        )];
        let out = diagnose(&input(&[], &tcp, &[], &http, &[]));
        assert_unknown_not_healthy(&out);
    }

    #[test]
    fn isolated_tls_protocol_failure_is_unknown_not_healthy() {
        let tls = [tls_fail("192.0.2.1:443", FailureKind::Protocol, "bad server name")];
        let out = diagnose(&input(&[], &[], &tls, &[], &[]));
        assert_unknown_not_healthy(&out);
    }

    #[test]
    fn all_fail_repeat_without_single_shot_is_unknown_not_healthy() {
        let probes = [ProbeResult {
            destination: "192.0.2.1:443".parse().unwrap(),
            attempts: 3,
            successes: 0,
            failures: 3,
            success_rate: 0.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![FailureCount {
                kind: FailureKind::Timeout,
                count: 3,
            }],
            status_counts: vec![],
        }];
        let out = diagnose(&input(&[], &[], &[], &[], &probes));
        assert_unknown_not_healthy(&out);
    }

    #[test]
    fn address_family_causes_name_the_failing_family() {
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timeout".into(),
                    stage: None,
                }),
            },
            tp("[2001:db8::1]:443", true),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        let af = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::AddressFamily)
            .expect("address-family diagnosis");
        let causes = af.possible_causes.join(" ");
        assert!(
            causes.contains("IPv4"),
            "failing family must be named in causes: {causes}"
        );
        assert!(
            !causes.contains("IPv6"),
            "working family must not be blamed in causes: {causes}"
        );
    }

    #[test]
    fn locally_unreachable_family_causes_mention_local_route() {
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                    stage: None,
                }),
            },
            tp("[2001:db8::1]:443", true),
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        let af = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::AddressFamily)
            .expect("address-family diagnosis");
        let causes = af.possible_causes.join(" ");
        assert!(causes.contains("IPv4 route"), "local no-route cause expected: {causes}");
        assert!(!causes.contains("destination has no working IPv4"), "{causes}");
    }
}
