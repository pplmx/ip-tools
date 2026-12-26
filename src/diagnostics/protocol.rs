use super::DiagnosticInput;
use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, Evidence, FailureKind, HttpObservation, ProbeError, ProbeResult,
    ProbeStage, Severity,
};

pub(super) fn is_tls_handshake_failure(error: &ProbeError) -> bool {
    matches!(error.kind, FailureKind::TlsHandshake | FailureKind::Certificate)
        || (error.kind == FailureKind::Timeout && error.stage == Some(ProbeStage::Tls))
}

pub(super) fn is_quic_transport_failure(obs: &HttpObservation) -> bool {
    obs.protocol.as_deref() == Some("HTTP/3")
        && obs.tls.is_none()
        && obs.failure.as_ref().is_some_and(|e| {
            !matches!(
                e.kind,
                FailureKind::Protocol | FailureKind::Other | FailureKind::TlsHandshake | FailureKind::Certificate
            )
        })
}

pub(super) fn is_completed_http_ok(obs: &HttpObservation) -> bool {
    obs.failure.is_none() && obs.status.is_some_and(|s| s < 400) && obs.body_bytes.is_some()
}

pub(super) fn tls_layer_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut failing: Vec<String> = Vec::new();
    for t in input.tls.iter().filter(|o| !o.success) {
        if t.failure.as_ref().is_some_and(is_tls_handshake_failure) {
            let dest = t.destination.to_string();
            if !failing.contains(&dest) {
                failing.push(dest);
            }
        }
    }
    let mut quic_failing: Vec<String> = Vec::new();
    for h in input.http {
        if h.failure.as_ref().is_some_and(is_tls_handshake_failure) {
            let dest = h.destination.to_string();
            if h.protocol.as_deref() == Some("HTTP/3") {
                if !quic_failing.contains(&dest) && !failing.contains(&dest) {
                    quic_failing.push(dest);
                }
            } else if !failing.contains(&dest) {
                failing.push(dest);
            }
        }
    }
    if !failing.is_empty() || !quic_failing.is_empty() {
        let mut destinations = failing.clone();
        for dest in &quic_failing {
            if !destinations.contains(dest) {
                destinations.push(dest.clone());
            }
        }
        let summary = match (failing.is_empty(), quic_failing.is_empty()) {
            (false, true) => format!("TLS handshake fails where TCP connects ({})", destinations.join(", ")),
            (true, false) => format!("TLS handshake fails over QUIC/HTTP3 ({})", destinations.join(", ")),
            _ => format!("TLS handshake fails ({})", destinations.join(", ")),
        };
        let mut evidence = Vec::new();
        if !failing.is_empty() || quic_failing.is_empty() {
            evidence.push(Evidence {
                detail: "TCP established, TLS handshake did not".into(),
            });
        }
        if !quic_failing.is_empty() {
            evidence.push(Evidence {
                detail: "QUIC/HTTP3 TLS handshake did not complete".into(),
            });
        }
        out.push(Diagnosis {
            severity: Severity::Medium,
            category: DiagnosticCategory::Tls,
            rule: "tls_handshake_failure",
            confidence: Confidence::Medium,
            summary,
            evidence,
            possible_causes: vec![
                "server TLS configuration / disabled TLS".into(),
                "certificate validation failure".into(),
                "SNI/ALPN mismatch".into(),
                "middlebox interfering with TLS".into(),
            ],
        });
    }
}

fn http_failure_flags(h: &HttpObservation, input: &DiagnosticInput) -> (bool, bool) {
    let tls_evidence = h.tls.as_ref().is_some_and(|t| {
        t.success
            || t.failure.as_ref().is_some_and(|e| {
                e.stage == Some(ProbeStage::Tls)
                    || matches!(e.kind, FailureKind::TlsHandshake | FailureKind::Certificate)
            })
    });
    let post_connect_evidence = tls_evidence || h.failure.as_ref().is_some_and(|e| e.stage == Some(ProbeStage::Http));
    let inherited_tcp = h.failure.is_some()
        && !post_connect_evidence
        && input.tcp.iter().any(|t| t.destination == h.destination && !t.success);
    let own_failure = h.failure.as_ref().is_some_and(|e| {
        if matches!(
            e.kind,
            FailureKind::Quic | FailureKind::TlsHandshake | FailureKind::Certificate | FailureKind::Io
        ) || matches!(e.stage, Some(ProbeStage::Tcp | ProbeStage::Tls | ProbeStage::Quic))
        {
            return false;
        }
        if h.protocol.as_deref() == Some("HTTP/3") {
            if tls_evidence {
                true
            } else {
                matches!(e.kind, FailureKind::Http | FailureKind::Protocol)
            }
        } else if tls_evidence {
            true
        } else {
            match e.kind {
                FailureKind::Http | FailureKind::Protocol => true,
                FailureKind::Timeout => !matches!(e.stage, Some(ProbeStage::Tcp | ProbeStage::Tls)),
                _ => false,
            }
        }
    });
    (inherited_tcp, own_failure)
}

pub(super) fn http_failure_inherited_tcp(h: &HttpObservation, input: &DiagnosticInput) -> bool {
    http_failure_flags(h, input).0
}

pub(super) fn http_failure_covered_by_layer(h: &HttpObservation, input: &DiagnosticInput) -> bool {
    let (inherited_tcp, own_failure) = http_failure_flags(h, input);
    (own_failure && !inherited_tcp) || h.status.is_some_and(|s| s >= 400)
}

pub(super) fn http_layer_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut failing: Vec<String> = Vec::new();
    for h in input.http {
        if http_failure_covered_by_layer(h, input) {
            let outcome = match (h.status, h.failure.as_ref()) {
                (Some(status), Some(err)) => format!("{status} ({})", err.kind),
                (Some(status), None) => status.to_string(),
                (None, Some(err)) => format!("error ({})", err.kind),
                (None, None) => "error".to_string(),
            };
            failing.push(format!("{} -> {outcome}", h.destination));
        }
    }
    if !failing.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_layer_failure",
            confidence: Confidence::Low,
            summary: format!("HTTP-layer errors returned by {}", input.hostname),
            evidence: vec![Evidence {
                detail: failing.join("; "),
            }],
            possible_causes: vec![
                "application error / server-side issue".into(),
                "redirect loop or auth required".into(),
                "HTTP (not TLS) protocol problem".into(),
            ],
        });
    }
}

pub(super) fn truncated_body_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let truncated: Vec<String> = input
        .http
        .iter()
        .filter(|h| h.failure.is_none() && h.status.is_some() && h.body_bytes.is_none())
        .map(|h| h.destination.to_string())
        .collect();
    if !truncated.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_truncated_body",
            confidence: Confidence::Low,
            summary: format!("HTTP response body did not complete for {}", input.hostname),
            evidence: vec![Evidence {
                detail: format!("headers received, body stalled ({})", truncated.join(", ")),
            }],
            possible_causes: vec![
                "response truncated by a proxy / load balancer".into(),
                "server keep-alive without content-length or chunked coding".into(),
                "connection reset or packet loss mid-transfer".into(),
                "streaming endpoint that never finishes".into(),
            ],
        });
    }
}

pub(super) fn quic_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let tcp_http_ok = input
        .http
        .iter()
        .any(|h| h.protocol.as_deref() != Some("HTTP/3") && is_completed_http_ok(h));
    let quic_http = input.http.iter().filter(|h| h.protocol.as_deref() == Some("HTTP/3"));
    let quic_ok = quic_http.clone().any(|h| h.failure.is_none());
    let has_quic = quic_http.clone().count() > 0;
    let quic_transport_failed = quic_http.clone().any(is_quic_transport_failure);
    if has_quic && tcp_http_ok && !quic_ok && quic_transport_failed {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Quic,
            rule: "quic_path_failure",
            confidence: Confidence::Medium,
            summary: format!("QUIC/HTTP3 fails while TCP+HTTPS succeeds for {}", input.hostname),
            evidence: vec![Evidence {
                detail: "TCP path OK; UDP/QUIC path failed".into(),
            }],
            possible_causes: vec![
                "QUIC disabled / not offered by server".into(),
                "UDP blocked or rate-limited on a path".into(),
                "middlebox/NAT interfering with QUIC".into(),
                "server prefers TCP".into(),
            ],
        });
    }
}

#[cfg(test)]
pub(super) fn check_intermittent_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut seen = std::collections::BTreeSet::new();
    intermittent_rules(input, out, &mut seen);
}

pub(super) fn intermittent_rules(
    input: &DiagnosticInput,
    out: &mut Vec<Diagnosis>,
    seen: &mut std::collections::BTreeSet<std::net::SocketAddr>,
) {
    let single_shot_ok = |dest: std::net::SocketAddr| {
        input.tcp.iter().any(|o| o.destination == dest && o.success)
            || input.tls.iter().any(|o| o.destination == dest && o.success)
            || input
                .http
                .iter()
                .any(|o| o.destination == dest && o.failure.is_none() && o.status.is_some() && o.body_bytes.is_some())
    };
    for p in input.probes {
        if p.attempts <= 1 || p.failures == 0 || seen.contains(&p.destination) {
            continue;
        }
        let other_repeat_succeeded = input
            .probes
            .iter()
            .any(|other| other.destination == p.destination && other.successes > 0);
        if p.successes > 0 {
            seen.insert(p.destination);
            let rate = p.success_rate * 100.0;
            out.push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Intermittent,
                rule: "intermittent_connectivity",
                confidence: Confidence::High,
                summary: format!("Intermittent connectivity to {} ({:.1}% success)", p.destination, rate),
                evidence: vec![
                    Evidence {
                        detail: format!("{}/{} success", p.successes, p.attempts),
                    },
                    Evidence {
                        detail: failure_summary_opt(p),
                    },
                ],
                possible_causes: vec![
                    "packet loss / unstable path".into(),
                    "congested transit".into(),
                    "flapping routing".into(),
                    "intermittent filtering".into(),
                ],
            });
        } else if !other_repeat_succeeded && single_shot_ok(p.destination) {
            seen.insert(p.destination);
            out.push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Intermittent,
                rule: "intermittent_all_failed",
                confidence: Confidence::High,
                summary: format!(
                    "All repeated probes to {} failed (0/{} success despite an earlier successful probe)",
                    p.destination, p.attempts
                ),
                evidence: vec![
                    Evidence {
                        detail: "every stability attempt failed after a single-shot probe to this address succeeded"
                            .to_string(),
                    },
                    Evidence {
                        detail: failure_summary_opt(p),
                    },
                ],
                possible_causes: vec![
                    "transient outage after the initial probe".into(),
                    "rate limiting / connection throttling".into(),
                    "flapping firewall or load balancer".into(),
                    "intermittent packet loss".into(),
                ],
            });
        }
    }
}

fn status_class_count(p: &ProbeResult) -> usize {
    let mut classes = std::collections::BTreeSet::new();
    for sc in &p.status_counts {
        classes.insert(sc.status / 100);
    }
    classes.len()
}

#[cfg(test)]
pub(super) fn check_status_flapping_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut seen = std::collections::BTreeSet::new();
    status_flapping_rules(input, out, &mut seen);
}

pub(super) fn status_flapping_rules(
    input: &DiagnosticInput,
    out: &mut Vec<Diagnosis>,
    seen: &mut std::collections::BTreeSet<std::net::SocketAddr>,
) {
    for p in input.probes {
        if p.attempts < 2 || p.status_counts.is_empty() {
            continue;
        }
        if p.failures > 0 || seen.contains(&p.destination) {
            continue;
        }
        if status_class_count(p) > 1 {
            seen.insert(p.destination);
            let distribution = p
                .status_counts
                .iter()
                .map(|s| format!("{}x{}", s.status, s.count))
                .collect::<Vec<_>>()
                .join(", ");
            out.push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::Intermittent,
                rule: "http_status_flapping",
                confidence: Confidence::High,
                summary: format!(
                    "HTTP status flapping for {} ({:.1}% transport success)",
                    p.destination,
                    p.success_rate * 100.0
                ),
                evidence: vec![
                    Evidence {
                        detail: format!("status distribution across {} attempts: {distribution}", p.attempts),
                    },
                    Evidence {
                        detail: "transport succeeded on every classified attempt; the HTTP status class changed".into(),
                    },
                ],
                possible_causes: vec![
                    "flapping / degraded backend returning intermittent 5xx".into(),
                    "A/B or partial deployment across origins".into(),
                    "capacity limits / rate-limiting cycling".into(),
                ],
            });
        }
    }
}

#[cfg(test)]
pub(super) fn check_latency_instability_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut seen = std::collections::BTreeSet::new();
    latency_instability_rules(input, out, &mut seen);
}

pub(super) fn latency_instability_rules(
    input: &DiagnosticInput,
    out: &mut Vec<Diagnosis>,
    seen: &mut std::collections::BTreeSet<std::net::SocketAddr>,
) {
    for p in input.probes {
        if p.attempts < 3 || p.failures > 0 || p.latency.count < 3 || seen.contains(&p.destination) {
            continue;
        }
        if status_class_count(p) > 1 {
            continue;
        }
        let (Some(p50), Some(p95)) = (p.latency.p50, p.latency.p95) else {
            continue;
        };
        let base = p50.max(1);
        if p95 < base.saturating_mul(3) || seen.contains(&p.destination) {
            continue;
        }
        seen.insert(p.destination);
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Intermittent,
            rule: "latency_instability",
            confidence: Confidence::High,
            summary: format!(
                "Latency instability for {} (p95 {} ms vs p50 {} ms)",
                p.destination, p95, p50
            ),
            evidence: vec![
                Evidence {
                    detail: format!(
                        "latency across {} attempts: p50 {p50} ms, p95 {p95} ms",
                        p.latency.count
                    ),
                },
                Evidence {
                    detail: if p.status_counts.is_empty() {
                        "transport was stable; only the latency tail is long".into()
                    } else {
                        "transport and HTTP status class were stable; only the latency tail is long".into()
                    },
                },
            ],
            possible_causes: vec![
                "degraded backend under load (slow tail)".into(),
                "capacity limits / rate-limit throttling".into(),
                "congested or flapping network path".into(),
            ],
        });
    }
}

pub(super) fn certificate_lifetime_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut reported: Vec<(String, String)> = Vec::new();
    for t in input.tls.iter().chain(input.http.iter().filter_map(|h| h.tls.as_ref())) {
        let Some(cert) = t.certificate.as_ref() else { continue };
        let mut push = |diagnosis: Diagnosis| {
            let key = (t.sni.clone(), diagnosis.summary.clone());
            if !reported.contains(&key) {
                reported.push(key);
                out.push(diagnosis);
            }
        };
        if let Some(not_before) = cert.not_before_utc.as_deref()
            && let Some(days) = crate::time::days_until_from_rfc3339(not_before)
            && (days > 0 || (days == 0 && !crate::time::rfc3339_is_in_past(not_before)))
        {
            let starts = if days == 0 {
                "starts later today".to_string()
            } else {
                format!("starts in {days} day(s)")
            };
            push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Certificate,
                rule: "certificate_not_yet_valid",
                confidence: Confidence::Medium,
                summary: format!(
                    "Certificate for {} is not yet valid ({starts}, subject {})",
                    t.sni, cert.subject
                ),
                evidence: vec![Evidence {
                    detail: format!("peer certificate notBefore is in the future: {not_before}"),
                }],
                possible_causes: vec![
                    "certificate issued with a future notBefore (misissuance)".into(),
                    "server or client clock skew".into(),
                    "certificate deployed before its validity window began".into(),
                ],
            });
        }
        let Some(not_after) = cert.not_after_utc.as_deref() else {
            continue;
        };
        let Some(days) = crate::time::days_until_from_rfc3339(not_after) else {
            continue;
        };
        let expired = days < 0 || (days == 0 && crate::time::rfc3339_is_in_past(not_after));
        if expired {
            let ago = if days == 0 {
                "today".to_string()
            } else {
                format!("{} day(s) ago", -days)
            };
            push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Certificate,
                rule: "certificate_expired",
                confidence: Confidence::High,
                summary: format!("Certificate for {} expired {ago} (subject {})", t.sni, cert.subject),
                evidence: vec![Evidence {
                    detail: format!("peer certificate notAfter is in the past: {not_after}"),
                }],
                possible_causes: vec![
                    "certificate not renewed before its notAfter".into(),
                    "operator is serving a stale/revoked deployment".into(),
                ],
            });
        } else if days <= crate::cert::CERT_EXPIRY_WINDOW_DAYS {
            let when = if days == 0 {
                "today".to_string()
            } else {
                format!("in {days} day(s)")
            };
            push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::Certificate,
                rule: "certificate_expiring",
                confidence: Confidence::Medium,
                summary: format!("Certificate for {} expires {when} (subject {})", t.sni, cert.subject),
                evidence: vec![Evidence {
                    detail: format!("peer certificate notAfter is {when}: {not_after}"),
                }],
                possible_causes: vec!["certificate approaching its renewal date".into()],
            });
        }
    }
}

pub(super) fn certificate_coverage_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut reported: Vec<String> = Vec::new();
    for t in input.tls.iter().chain(input.http.iter().filter_map(|h| h.tls.as_ref())) {
        let Some(cert) = t.certificate.as_ref() else { continue };
        if cert.sans.is_empty() {
            let summary = format!(
                "Certificate for {} has no Subject Alternative Names (subject {})",
                t.sni, cert.subject
            );
            if !reported.contains(&summary) {
                reported.push(summary.clone());
                out.push(Diagnosis {
                    severity: Severity::Medium,
                    category: DiagnosticCategory::Certificate,
                    rule: "certificate_missing_sans",
                    confidence: Confidence::Medium,
                    summary,
                    evidence: vec![Evidence {
                        detail: "the served certificate lists no SANs to match the presented hostname".into(),
                    }],
                    possible_causes: vec![
                        "mis-issued certificate without SANs (needs SANs for modern validation)".into(),
                        "server is presenting the wrong leaf certificate".into(),
                    ],
                });
            }
            continue;
        }
        if !cert.covers_hostname(&t.sni) {
            let summary = format!(
                "Certificate for {} does not cover the presented hostname (subject {})",
                t.sni, cert.subject
            );
            if !reported.contains(&summary) {
                reported.push(summary.clone());
                out.push(Diagnosis {
                    severity: Severity::Medium,
                    category: DiagnosticCategory::Certificate,
                    rule: "certificate_san_mismatch",
                    confidence: Confidence::Medium,
                    summary,
                    evidence: vec![Evidence {
                        detail: format!("SANs {} do not match presented SNI {}", cert.sans.join(", "), t.sni),
                    }],
                    possible_causes: vec![
                        "wrong-host or shared-host certificate presented".into(),
                        "wildcard/exact SAN mismatch for the requested hostname".into(),
                        "connection is to an IP that the certificate does not cover".into(),
                    ],
                });
            }
        }
    }
}

pub(super) fn redirect_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let redirects: Vec<String> = input
        .http
        .iter()
        .filter(|h| h.failure.is_none())
        .filter_map(|h| {
            let status = h.status?;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let target = h.location.as_deref().unwrap_or("(no Location header)");
                Some(format!("{} -> {status} {target}", h.destination))
            } else {
                None
            }
        })
        .collect();
    if !redirects.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_redirect",
            confidence: Confidence::Low,
            summary: format!("HTTP {} which redirected", input.hostname),
            evidence: vec![Evidence {
                detail: format!("redirect observed ({})", redirects.join("; ")),
            }],
            possible_causes: vec![
                "captive portal / login wall intercepting the request".into(),
                "site or resource permanently moved".into(),
                "authentication or session redirect".into(),
                "CDN / middleware rewriting the URL".into(),
            ],
        });
    }
}

#[allow(clippy::too_many_lines)] // three independent consistency signals inline
pub(super) fn http_consistency_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut per_dest: std::collections::BTreeMap<std::net::SocketAddr, Vec<&HttpObservation>> =
        std::collections::BTreeMap::new();
    for h in input.http {
        if h.failure.is_none() && h.status.is_some() && h.protocol.is_some() && h.body_bytes.is_some() {
            per_dest.entry(h.destination).or_default().push(h);
        }
    }
    let proto_divergences: Vec<String> = per_dest
        .iter()
        .filter_map(|(dest, obs)| {
            let mut protocols = std::collections::BTreeSet::new();
            for h in obs {
                protocols.insert(h.protocol.as_deref().unwrap_or("?"));
            }
            if protocols.len() < 2 {
                return None;
            }
            let distinct: std::collections::BTreeSet<u16> = obs.iter().filter_map(|h| h.status).collect();
            if distinct.len() > 1 {
                let joined = obs
                    .iter()
                    .map(|h| format!("{} -> {}", h.protocol.as_deref().unwrap_or("?"), h.status.unwrap_or(0)))
                    .collect::<Vec<_>>()
                    .join(", ");
                Some(format!("{dest}: {joined}"))
            } else {
                None
            }
        })
        .collect();

    let mut per_proto_family: std::collections::BTreeMap<
        (String, bool),
        std::collections::BTreeMap<std::net::SocketAddr, u16>,
    > = std::collections::BTreeMap::new();
    for h in input.http {
        if h.failure.is_none() && h.status.is_some() && h.protocol.is_some() && h.body_bytes.is_some() {
            per_proto_family
                .entry((h.protocol.clone().unwrap(), h.destination.is_ipv4()))
                .or_default()
                .insert(h.destination, h.status.unwrap_or(0));
        }
    }
    let family_divergence: Option<String> = {
        let protocols: std::collections::BTreeSet<&str> =
            per_proto_family.keys().map(|(protocol, _)| protocol.as_str()).collect();
        let mut details = Vec::new();
        for protocol in protocols {
            let statuses = |ipv4: bool| -> std::collections::BTreeSet<u16> {
                per_proto_family
                    .get(&(protocol.to_string(), ipv4))
                    .into_iter()
                    .flat_map(|by_addr| by_addr.values().copied())
                    .collect()
            };
            let v4 = statuses(true);
            let v6 = statuses(false);
            if v4.is_empty() || v6.is_empty() || v4.len() != 1 || v6.len() != 1 || v4 == v6 {
                continue;
            }
            let v4_status = v4.iter().next().copied().unwrap_or(0);
            let v6_status = v6.iter().next().copied().unwrap_or(0);
            details.push(format!("{protocol}: IPv4({v4_status}) vs IPv6({v6_status})"));
        }
        (!details.is_empty()).then(|| details.join("; "))
    };

    if !proto_divergences.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_protocol_divergence",
            confidence: Confidence::Medium,
            summary: format!("HTTP status differs across protocols for {}", input.hostname),
            evidence: proto_divergences
                .into_iter()
                .map(|d| Evidence {
                    detail: format!("cross-protocol: {d}"),
                })
                .collect(),
            possible_causes: vec![
                "CDN edge / WAF applying different rules to different protocols".into(),
                "A/B or partial deployment across edges or servers".into(),
                "rate-limiting or auth gating one protocol but not another".into(),
            ],
        });
    }
    if let Some(detail) = family_divergence {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_address_family_divergence",
            confidence: Confidence::Medium,
            summary: format!("HTTP behavior differs between IPv4 and IPv6 for {}", input.hostname),
            evidence: vec![Evidence {
                detail: format!("cross-address-family: {detail}"),
            }],
            possible_causes: vec![
                "per-family cloud edge with a different origin state".into(),
                "IPv6-specific WAF / ACL rules".into(),
                "A/B or partial deployment across families".into(),
            ],
        });
    }

    let address_divergences: Vec<String> = per_proto_family
        .iter()
        .filter_map(|((proto, _ipv4), by_addr)| {
            if by_addr.len() < 2 {
                return None;
            }
            let distinct: std::collections::BTreeSet<u16> = by_addr.values().copied().collect();
            if distinct.len() < 2 {
                return None;
            }
            let joined = by_addr
                .iter()
                .map(|(addr, s)| format!("{addr} -> {s}"))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("{proto}: {joined}"))
        })
        .collect();
    if !address_divergences.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Http,
            rule: "http_address_divergence",
            confidence: Confidence::Medium,
            summary: format!("HTTP status differs across {}'s addresses", input.hostname),
            evidence: address_divergences
                .into_iter()
                .map(|d| Evidence {
                    detail: format!("cross-address: {d}"),
                })
                .collect(),
            possible_causes: vec![
                "partial deployment across edges or backends".into(),
                "per-node WAF / routing differences".into(),
                "load-balancer health-check / draining member".into(),
                "one CDN edge / origin failing".into(),
            ],
        });
    }
}

fn failure_summary_opt(p: &ProbeResult) -> String {
    if p.failure_counts.is_empty() {
        "no classified failures".to_string()
    } else {
        p.failure_counts
            .iter()
            .map(|f| format!("{}: {}", f.kind, f.count))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests;
