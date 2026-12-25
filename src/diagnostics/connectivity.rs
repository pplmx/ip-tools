use super::DiagnosticInput;
use crate::model::{Confidence, Diagnosis, DiagnosticCategory, Evidence, FailureKind, Severity, TcpObservation};

#[allow(clippy::too_many_lines)] // local-unreachability branches belong to one verdict family
pub(super) fn connectivity_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    if input.tcp.is_empty() {
        return;
    }
    let ok: Vec<&TcpObservation> = input.tcp.iter().filter(|o| o.success).collect();
    let bad: Vec<&TcpObservation> = input.tcp.iter().filter(|o| !o.success).collect();

    if ok.is_empty() && !bad.is_empty() {
        if all_locally_unreachable(&bad) {
            return;
        }
        let kinds = failure_summary(&bad);
        let confidence = if bad.len() > 1 {
            Confidence::High
        } else {
            Confidence::Medium
        };
        out.push(Diagnosis {
            severity: Severity::High,
            category: DiagnosticCategory::TotalConnectivityLoss,
            rule: "total_connectivity_loss",
            confidence,
            summary: format!("No address of {} accepts TCP connections", input.hostname),
            evidence: vec![
                Evidence {
                    detail: format!("{} addresses probed, {} failed", bad.len(), bad.len()),
                },
                Evidence { detail: kinds },
            ],
            possible_causes: vec![
                "destination server down".into(),
                "firewall / ACL blocking".into(),
                "wrong port".into(),
                "routing failure".into(),
                "local egress restriction".into(),
            ],
        });
        return;
    }

    if !ok.is_empty() && !bad.is_empty() {
        if all_locally_unreachable(&bad) {
            let mixed_same_family = bad
                .iter()
                .any(|b| ok.iter().any(|o| o.destination.is_ipv4() == b.destination.is_ipv4()));
            if mixed_same_family {
                let failing: Vec<String> = bad.iter().map(|o| o.destination.to_string()).collect();
                let passing: Vec<String> = ok.iter().map(|o| o.destination.to_string()).collect();
                out.push(Diagnosis {
                    severity: Severity::Low,
                    category: DiagnosticCategory::PartialConnectivity,
                    rule: "partial_local_unreachable",
                    confidence: Confidence::Medium,
                    summary: format!(
                        "Some addresses of {} are locally unreachable while others are reachable",
                        input.hostname
                    ),
                    evidence: vec![
                        Evidence {
                            detail: format!("reachable: {}", passing.join(", ")),
                        },
                        Evidence {
                            detail: format!("locally unreachable: {}", failing.join(", ")),
                        },
                        Evidence {
                            detail: failure_summary(&bad),
                        },
                    ],
                    possible_causes: vec![
                        "missing route for one address/family on the probing host".into(),
                        "local egress policy blocking the failing address/family".into(),
                        "router-reported host/network unreachable on the path (not provably local)".into(),
                    ],
                });
            }
            return;
        }
        let failing: Vec<String> = bad.iter().map(|o| o.destination.to_string()).collect();
        let passing: Vec<String> = ok.iter().map(|o| o.destination.to_string()).collect();
        let confidence = if bad.len() > 1 {
            Confidence::High
        } else {
            Confidence::Medium
        };
        out.push(Diagnosis {
            severity: Severity::Medium,
            category: DiagnosticCategory::PartialConnectivity,
            rule: "partial_connectivity",
            confidence,
            summary: format!("Only some addresses of {} are reachable", input.hostname),
            evidence: vec![
                Evidence {
                    detail: format!("reachable: {}", passing.join(", ")),
                },
                Evidence {
                    detail: format!("unreachable: {}", failing.join(", ")),
                },
            ],
            possible_causes: vec![
                "CDN / load balancer node failure".into(),
                "destination-specific filtering".into(),
                "routing asymmetry between addresses".into(),
                "packet loss on a subset of paths".into(),
            ],
        });
    }
}

#[allow(clippy::too_many_lines)] // two verdict blocks mirrored in one rule
pub(super) fn family_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    if input.tcp.is_empty() {
        return;
    }
    let family_result = |ipv4: bool| -> Option<bool> {
        let group: Vec<&TcpObservation> = input.tcp.iter().filter(|o| o.destination.is_ipv4() == ipv4).collect();
        if group.is_empty() {
            return None;
        }
        Some(group.iter().any(|o| o.success))
    };
    let v4 = family_result(true);
    let v6 = family_result(false);
    if let (Some(v4_ok), Some(v6_ok)) = (v4, v6) {
        if v4_ok != v6_ok {
            let failing = if v4_ok { "IPv6" } else { "IPv4" };
            let failing_is_ipv4 = !v4_ok;
            let bad: Vec<&TcpObservation> = input
                .tcp
                .iter()
                .filter(|o| o.destination.is_ipv4() == failing_is_ipv4 && !o.success)
                .collect();
            let locally_unreachable = all_locally_unreachable(&bad);
            let possible_causes = if locally_unreachable {
                vec![
                    format!("no {failing} route / global address on the probing host"),
                    format!("{failing} disabled or blocked by local policy"),
                    format!("network interface down or missing a usable {failing} address"),
                ]
            } else {
                vec![
                    format!("broken or missing {failing}"),
                    format!("destination has no working {failing}"),
                    format!("firewall / ISP {failing} filtering"),
                    "routing problem for one family".into(),
                ]
            };
            out.push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::AddressFamily,
                rule: "address_family_asymmetry",
                confidence: Confidence::Medium,
                summary: format!("{failing} connectivity fails while the other family works"),
                evidence: vec![
                    Evidence {
                        detail: if v4_ok {
                            "IPv4: reachable".into()
                        } else {
                            "IPv4: unreachable".into()
                        },
                    },
                    Evidence {
                        detail: if v6_ok {
                            "IPv6: reachable".into()
                        } else {
                            "IPv6: unreachable".into()
                        },
                    },
                ],
                possible_causes,
            });
        } else if !v4_ok && !v6_ok {
            let bad: Vec<&TcpObservation> = input.tcp.iter().filter(|o| !o.success).collect();
            if all_locally_unreachable(&bad) {
                out.push(Diagnosis {
                    severity: Severity::Low,
                    category: DiagnosticCategory::AddressFamily,
                    rule: "no_route_both_families",
                    confidence: Confidence::Medium,
                    summary: format!(
                        "IPv4 and IPv6 connectivity are locally unreachable (no route) for {}",
                        input.hostname
                    ),
                    evidence: vec![Evidence {
                        detail: "both families failed locally with network/host unreachable".into(),
                    }],
                    possible_causes: vec![
                        "no IPv4 or IPv6 route on the probing host".into(),
                        "local egress policy blocking both families".into(),
                        "network interface down or without a usable address".into(),
                    ],
                });
            }
        }
    }
    let single = match (v4, v6) {
        (Some(ok), None) => Some((true, ok)),
        (None, Some(ok)) => Some((false, ok)),
        _ => None,
    };
    if let Some((ipv4, ok)) = single
        && !ok
    {
        let bad: Vec<&TcpObservation> = input
            .tcp
            .iter()
            .filter(|o| o.destination.is_ipv4() == ipv4 && !o.success)
            .collect();
        if all_locally_unreachable(&bad) {
            let fam = if ipv4 { "IPv4" } else { "IPv6" };
            out.push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::AddressFamily,
                rule: "no_route_single_family",
                confidence: Confidence::Medium,
                summary: format!(
                    "{fam} connectivity is locally unreachable (no route) for {}",
                    input.hostname
                ),
                evidence: vec![Evidence {
                    detail: format!("{fam}: every address locally unreachable (network/host unreachable)"),
                }],
                possible_causes: vec![
                    format!("no {fam} route / global address on the probing host"),
                    format!("{fam} disabled on the destination or its network"),
                    format!("firewall or policy blocking {fam} traffic locally"),
                ],
            });
        }
    }
}

fn all_locally_unreachable(bad: &[&TcpObservation]) -> bool {
    bad.iter().all(|o| {
        o.failure
            .as_ref()
            .is_some_and(|f| matches!(f.kind, FailureKind::NetworkUnreachable | FailureKind::HostUnreachable))
    })
}

fn failure_summary(bad: &[&TcpObservation]) -> String {
    let mut counts: Vec<(FailureKind, usize)> = Vec::new();
    for obs in bad {
        if let Some(f) = &obs.failure {
            if let Some(entry) = counts.iter_mut().find(|(k, _)| k == &f.kind) {
                entry.1 += 1;
            } else {
                counts.push((f.kind, 1));
            }
        }
    }
    counts
        .iter()
        .map(|(k, n)| format!("{k}: {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}
