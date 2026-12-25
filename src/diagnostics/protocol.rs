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
    for h in input.http.iter().filter(|o| o.tls.is_none()) {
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

pub(super) fn http_layer_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut failing: Vec<String> = Vec::new();
    for h in input.http {
        let post_connect_evidence =
            h.tls.is_some() || h.failure.as_ref().is_some_and(|e| e.stage == Some(ProbeStage::Http));
        let inherited_tcp = h.failure.is_some()
            && !post_connect_evidence
            && input.tcp.iter().any(|t| t.destination == h.destination && !t.success);
        let own_failure = h.failure.as_ref().is_some_and(|e| {
            if h.protocol.as_deref() == Some("HTTP/3") {
                if h.tls.is_some() {
                    !matches!(
                        e.kind,
                        FailureKind::Quic | FailureKind::TlsHandshake | FailureKind::Certificate
                    )
                } else {
                    matches!(e.kind, FailureKind::Http | FailureKind::Protocol)
                }
            } else if h.tls.is_some() {
                !matches!(
                    e.kind,
                    FailureKind::Quic | FailureKind::TlsHandshake | FailureKind::Certificate
                )
            } else {
                match e.kind {
                    FailureKind::Http | FailureKind::Protocol => true,
                    FailureKind::Timeout => !matches!(e.stage, Some(ProbeStage::Tcp | ProbeStage::Tls)),
                    _ => false,
                }
            }
        });
        let layer_failed = (own_failure && !inherited_tcp) || h.status.is_some_and(|s| s >= 400);
        if layer_failed {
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
            && days > 0
        {
            push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Certificate,
                rule: "certificate_not_yet_valid",
                confidence: Confidence::Medium,
                summary: format!(
                    "Certificate for {} is not yet valid (starts in {days} day(s), subject {})",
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
        if !crate::cert::cert_covers_hostname(&t.sni, &cert.sans) {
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
    let content = |s: u16| (200..300).contains(&s);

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
            let up = obs.iter().any(|h| content(h.status.expect("status checked")));
            let down = obs.iter().any(|h| !content(h.status.expect("status checked")));
            if up && down {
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

    let family_status = |ipv4: bool| -> Vec<u16> {
        input
            .http
            .iter()
            .filter(|h| h.failure.is_none() && h.body_bytes.is_some() && h.destination.is_ipv4() == ipv4)
            .filter_map(|h| h.status)
            .collect()
    };
    let v4 = family_status(true);
    let v6 = family_status(false);
    let fam_content = |statuses: &[u16]| statuses.iter().any(|s| content(*s));
    let family_divergence: Option<String> = if !v4.is_empty() && !v6.is_empty() && fam_content(&v4) != fam_content(&v6)
    {
        let render = |name: &str, raw: &[u16]| {
            format!(
                "{name}({})",
                raw.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
            )
        };
        Some(format!("{} vs {}", render("IPv4", &v4), render("IPv6", &v6)))
    } else {
        None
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
    let address_divergences: Vec<String> = per_proto_family
        .iter()
        .filter_map(|((proto, _ipv4), by_addr)| {
            if by_addr.len() < 2 {
                return None;
            }
            let up = by_addr.values().any(|s| content(*s));
            let down = by_addr.values().any(|s| !content(*s));
            if !(up && down) {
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
mod tests {
    use super::*;
    use crate::model::probe::StatusCount;
    use crate::model::{
        FailureCount, FailureKind, HttpObservation, LatencyStats, ProbeError, TcpObservation, TlsObservation,
    };

    fn http(dest: &str, protocol: &str, status: Option<u16>, failure: Option<&str>) -> HttpObservation {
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
            body_bytes: Some(status.map_or(0, |_| 100)),
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: status.map(|_| 20),
            failure: failure.map(|m| ProbeError {
                kind: FailureKind::Http,
                message: m.into(),
                stage: None,
            }),
        }
    }

    fn http_failure(dest: &str, protocol: &str, kind: FailureKind) -> HttpObservation {
        let mut obs = http(dest, protocol, None, Some("stage failure"));
        obs.failure = Some(ProbeError {
            kind,
            message: "stage failure".into(),
            stage: None,
        });
        obs
    }

    fn probes(failures: usize, attempts: usize) -> ProbeResult {
        let mut stats = LatencyStats::default();
        for _ in 0..(attempts - failures) {
            stats.push(10);
        }
        ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts,
            successes: attempts - failures,
            failures,
            success_rate: (attempts - failures) as f64 / attempts as f64,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: if failures > 0 {
                vec![FailureCount {
                    kind: FailureKind::Timeout,
                    count: failures,
                }]
            } else {
                Vec::new()
            },
            status_counts: Vec::new(),
        }
    }

    fn probe_flapping(statuses: &[(u16, usize)]) -> ProbeResult {
        let attempts: usize = statuses.iter().map(|(_, c)| c).sum();
        let mut stats = LatencyStats::default();
        for _ in 0..attempts {
            stats.push(10);
        }
        ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts,
            successes: attempts,
            failures: 0,
            success_rate: 1.0,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: Vec::new(),
            status_counts: statuses
                .iter()
                .map(|(s, c)| StatusCount { status: *s, count: *c })
                .collect(),
        }
    }

    fn probe_latency(samples: &[u64]) -> ProbeResult {
        let mut stats = LatencyStats::default();
        for &s in samples {
            stats.push(s);
        }
        ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts: samples.len(),
            successes: samples.len(),
            failures: 0,
            success_rate: 1.0,
            latency: stats.summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: Vec::new(),
            status_counts: Vec::new(),
        }
    }

    fn input<'a>(
        tls: &'a [TlsObservation],
        http: &'a [HttpObservation],
        probes: &'a [ProbeResult],
    ) -> DiagnosticInput<'a> {
        DiagnosticInput {
            hostname: "example.com",
            dns: &[],
            tcp: &[],
            tls,
            http,
            probes,
        }
    }

    #[test]
    fn http3_post_handshake_timeout_is_http_not_quic() {
        let tls_ok = TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: None,
            alpn: Some("h3".into()),
            certificate: None,
            latency_ms: Some(5),
            failure: None,
        };
        let h3_timeout = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: Some(tls_ok),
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
                message: "http/3 response from 1.1.1.1:443 timed out".into(),
                stage: None,
            }),
        };
        let obs = [http("1.1.1.1:443", "HTTP/1.1", Some(200), None), h3_timeout.clone()];
        let mut http_out = Vec::new();
        http_layer_rules(&input(&[], &obs, &[]), &mut http_out);
        assert!(
            http_out.iter().any(|d| d.category == DiagnosticCategory::Http),
            "post-handshake HTTP/3 timeout must be an HTTP-layer error: {http_out:?}"
        );
        let mut quic_out = Vec::new();
        quic_rules(&input(&[], &obs, &[]), &mut quic_out);
        assert!(
            quic_out.is_empty(),
            "a QUIC handshake that succeeded must not yield a QUIC-path verdict: {quic_out:?}"
        );
        let mut pre_handshake = h3_timeout;
        pre_handshake.tls = None;
        let obs = [http("1.1.1.1:443", "HTTP/1.1", Some(200), None), pre_handshake];
        let mut http_out = Vec::new();
        http_layer_rules(&input(&[], &obs, &[]), &mut http_out);
        assert!(http_out.is_empty(), "pre-handshake timeout is not HTTP: {http_out:?}");
        let mut quic_out = Vec::new();
        quic_rules(&input(&[], &obs, &[]), &mut quic_out);
        assert!(
            quic_out.iter().any(|d| d.category == DiagnosticCategory::Quic),
            "pre-handshake timeout must be a QUIC verdict: {quic_out:?}"
        );
    }

    #[test]
    fn tls_layer_reports_http_probe_tls_failure_even_when_general_tls_succeeds() {
        let tls_ok = TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: None,
            alpn: Some("h2".into()),
            certificate: None,
            latency_ms: Some(5),
            failure: None,
        };
        let http_fail = http_failure("1.1.1.1:443", "HTTP/1.1", FailureKind::TlsHandshake);
        let mut out = Vec::new();
        tls_layer_rules(
            &input(std::slice::from_ref(&tls_ok), std::slice::from_ref(&http_fail), &[]),
            &mut out,
        );
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Tls)
            .expect("HTTP-stage TLS failure must raise a TLS diagnosis");
        assert!(d.summary.contains("1.1.1.1:443"), "{d:?}");

        let mut tls_fail = tls_ok;
        tls_fail.success = false;
        tls_fail.failure = Some(ProbeError {
            kind: FailureKind::TlsHandshake,
            message: "handshake failed".into(),
            stage: None,
        });
        let mut out = Vec::new();
        tls_layer_rules(&input(&[tls_fail], &[http_fail], &[]), &mut out);
        assert_eq!(
            out.iter().filter(|d| d.category == DiagnosticCategory::Tls).count(),
            1,
            "one destination must yield one TLS verdict: {out:?}"
        );
    }

    #[test]
    fn quic_certificate_failure_is_tls_not_quic_path() {
        let h1_ok = http("1.1.1.1:443", "HTTP/1.1", Some(200), None);
        let h3_cert = http_failure("1.1.1.1:443", "HTTP/3", FailureKind::Certificate);
        let obs = [h1_ok, h3_cert];

        let mut tls_out = Vec::new();
        tls_layer_rules(&input(&[], &obs, &[]), &mut tls_out);
        let tls_verdict = tls_out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Tls)
            .expect("a pre-handshake certificate rejection is a TLS verdict");
        assert!(
            tls_verdict.summary.contains("QUIC"),
            "HTTP/3 TLS failure must not claim TCP established: {tls_verdict:?}"
        );
        assert!(
            !tls_verdict.summary.contains("where TCP connects"),
            "QUIC has no TCP connection: {tls_verdict:?}"
        );

        let mut quic_out = Vec::new();
        quic_rules(&input(&[], &obs, &[]), &mut quic_out);
        assert!(
            quic_out.is_empty(),
            "a certificate rejection must not be reported as QUIC path filtering: {quic_out:?}"
        );
    }

    #[test]
    fn quic_fires_when_http3_fails_but_tcp_http_ok() {
        let obs = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/3", None, Some("quic handshake failed")),
        ];
        let mut out = Vec::new();
        quic_rules(&input(&[], &obs, &[]), &mut out);
        let q = out.iter().find(|d| d.category == DiagnosticCategory::Quic);
        assert!(q.is_some(), "QUIC diagnosis should fire: {out:?}");
        assert_eq!(q.unwrap().confidence, Confidence::Medium);
    }

    #[test]
    fn quic_does_not_fire_when_no_http3_or_http_fails() {
        let only_h3_fail = [http("1.1.1.1:443", "HTTP/3", None, Some("fail"))];
        let mut out = Vec::new();
        quic_rules(&input(&[], &only_h3_fail, &[]), &mut out);
        assert_eq!(out, Vec::<Diagnosis>::new());
    }

    #[test]
    fn http_layer_fires_on_server_error_status() {
        let obs = [http("1.1.1.1:443", "HTTP/1.1", Some(500), None)];
        let mut out = Vec::new();
        http_layer_rules(&input(&[], &obs, &[]), &mut out);
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Http));
    }

    #[test]
    fn http_layer_fires_on_transport_failure() {
        let obs = [http("2.2.2.2:443", "HTTP/1.1", None, Some("request failed"))];
        let mut out = Vec::new();
        http_layer_rules(&input(&[], &obs, &[]), &mut out);
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Http));
    }

    #[test]
    fn http_layer_ignores_failures_owned_by_other_layers() {
        let with_kind = |kind| HttpObservation {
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
                kind,
                message: "another layer's failure".into(),
                stage: None,
            }),
        };
        let tcp_ok = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: true,
            latency_ms: Some(5),
            failure: None,
        }];
        for kind in [
            FailureKind::Quic,
            FailureKind::TlsHandshake,
            FailureKind::Certificate,
            FailureKind::Timeout,
        ] {
            let mut out = Vec::new();
            http_layer_rules(
                &DiagnosticInput {
                    hostname: "example.com",
                    dns: &[],
                    tcp: &tcp_ok,
                    tls: &[],
                    http: &[with_kind(kind)],
                    probes: &[],
                },
                &mut out,
            );
            assert!(out.is_empty(), "{kind:?} must not be re-raised as an HTTP-layer error");
        }

        let mut out = Vec::new();
        http_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_ok,
                tls: &[],
                http: &[with_kind(FailureKind::Http)],
                probes: &[],
            },
            &mut out,
        );
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Http));
    }

    #[test]
    fn redirect_fires_on_3xx_with_location() {
        let obs = [HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(302),
            location: Some("https://example.com/login".into()),
            headers: Vec::new(),
            body_bytes: Some(0),
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(20),
            failure: None,
        }];
        let mut out = Vec::new();
        redirect_rules(&input(&[], &obs, &[]), &mut out);
        let r = out.iter().find(|d| d.summary.contains("redirected"));
        assert!(r.is_some(), "redirect diagnosis should fire: {out:?}");
        assert_eq!(r.unwrap().severity, Severity::Low);
        assert!(
            out.iter().any(|d| d
                .evidence
                .iter()
                .any(|e| e.detail.contains("https://example.com/login"))),
            "redirect evidence should name the Location target: {out:?}"
        );
    }

    #[test]
    fn redirect_silent_on_2xx_and_on_failure() {
        let ok = [http("1.1.1.1:443", "HTTP/1.1", Some(200), None)];
        let mut out = Vec::new();
        redirect_rules(&input(&[], &ok, &[]), &mut out);
        assert!(out.is_empty(), "2xx must not raise a redirect diagnosis: {out:?}");

        let failed = [http("1.1.1.1:443", "HTTP/1.1", None, Some("request failed"))];
        let mut out = Vec::new();
        redirect_rules(&input(&[], &failed, &[]), &mut out);
        assert!(
            out.is_empty(),
            "failed probe must not raise a redirect diagnosis: {out:?}"
        );
    }

    #[test]
    fn consistency_flags_cross_protocol_status_divergence() {
        let obs = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/2", Some(403), None),
            http("1.1.1.1:443", "HTTP/3", Some(200), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &obs, &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.summary.contains("differs across protocols"))
            .expect("cross-protocol verdict");
        assert_eq!(d.severity, Severity::Low);
        assert_eq!(d.confidence, Confidence::Medium);
        assert!(
            d.evidence
                .iter()
                .any(|e| e.detail.contains("1.1.1.1:443") && e.detail.contains("403")),
            "evidence should name the divergent destination and status: {out:?}"
        );
    }

    #[test]
    fn consistency_flags_cross_family_status_divergence() {
        let obs = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("[2606:4700::1]:443", "HTTP/1.1", Some(503), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &obs, &[]), &mut out);
        assert!(
            out.iter().any(|d| d.summary.contains("differs between IPv4 and IPv6")),
            "cross-family verdict missing: {out:?}"
        );
    }

    #[test]
    fn consistency_flags_cross_address_status_divergence() {
        let obs = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.2:443", "HTTP/1.1", Some(503), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &obs, &[]), &mut out);
        assert!(
            out.iter().any(|d| d.summary.contains("differs across"))
                || out.iter().any(|d| d.summary.contains("addresses")),
            "cross-address verdict missing: {out:?}"
        );
        let d = out.iter().find(|d| d.summary.contains("addresses")).expect("verdict");
        assert_eq!(d.severity, Severity::Low);
        assert_eq!(d.confidence, Confidence::Medium);
        assert!(
            d.evidence
                .iter()
                .any(|e| e.detail.contains("1.1.1.1:443 -> 200") && e.detail.contains("1.1.1.2:443 -> 503")),
            "evidence should name both divergent addresses and statuses: {out:?}"
        );
    }

    #[test]
    fn consistency_stays_quiet_for_single_address_or_uniform_addresses() {
        let single = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/2", Some(503), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &single, &[]), &mut out);
        assert!(
            !out.iter().any(|d| d.summary.contains("addresses")),
            "single-address must not be cross-address: {out:?}"
        );

        let uniform = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.2:443", "HTTP/1.1", Some(200), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &uniform, &[]), &mut out);
        assert!(
            !out.iter().any(|d| d.summary.contains("addresses")),
            "uniform across addresses must not fire: {out:?}"
        );
    }

    #[test]
    fn consistency_is_quiet_on_healthy_and_non_completed_paths() {
        let healthy = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/2", Some(200), None),
            http("[2606:4700::1]:443", "HTTP/1.1", Some(200), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &healthy, &[]), &mut out);
        assert!(out.is_empty(), "all-2xx must not raise consistency: {out:?}");

        let neg = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/2", None, Some("h2 negotiation failed")),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &neg, &[]), &mut out);
        assert!(
            !out.iter().any(|d| d.summary.contains("across protocols")),
            "negotiation failure must not be a cross-protocol divergence: {out:?}"
        );

        let mut stalled = http("1.1.1.1:443", "HTTP/1.1", Some(200), None);
        stalled.body_bytes = None;
        let completed = http("1.1.1.1:443", "HTTP/2", Some(503), None);
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &[stalled, completed], &[]), &mut out);
        assert!(
            out.is_empty(),
            "a stalled body must not create a status divergence: {out:?}"
        );

        let same_proto = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/1.1", Some(500), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &same_proto, &[]), &mut out);
        assert!(
            !out.iter().any(|d| d.summary.contains("across protocols")),
            "single protocol must not be a cross-protocol signal: {out:?}"
        );
    }

    #[test]
    fn http_layer_counts_request_timeouts_for_tls_but_not_quic() {
        let tcp_ok = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: true,
            latency_ms: Some(5),
            failure: None,
        }];
        let obs = |protocol: &str| HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some(protocol.into()),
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
                message: "request timed out".into(),
                stage: None,
            }),
        };
        for protocol in ["HTTP/1.1", "HTTP/2"] {
            let mut out = Vec::new();
            http_layer_rules(
                &DiagnosticInput {
                    hostname: "example.com",
                    dns: &[],
                    tcp: &tcp_ok,
                    tls: &[],
                    http: &[obs(protocol)],
                    probes: &[],
                },
                &mut out,
            );
            assert!(
                out.iter().any(|d| d.category == DiagnosticCategory::Http),
                "{protocol} request timeout must count as an HTTP-layer error"
            );
        }
        let mut out = Vec::new();
        http_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_ok,
                tls: &[],
                http: &[obs("HTTP/3")],
                probes: &[],
            },
            &mut out,
        );
        assert!(
            !out.iter().any(|d| d.category == DiagnosticCategory::Http),
            "an HTTP/3 timeout is the QUIC path, not an HTTP-layer error: {out:?}"
        );
    }

    #[test]
    fn http_layer_ignores_failure_inherited_from_tcp() {
        let obs = [http("2.2.2.2:443", "HTTP/1.1", None, Some("connect failed"))];
        let tcp_fail = [TcpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "timeout".into(),
                stage: None,
            }),
        }];
        let mut out = Vec::new();
        http_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_fail,
                tls: &[],
                http: &obs,
                probes: &[],
            },
            &mut out,
        );
        assert!(out.is_empty(), "inherited TCP failure must not raise HTTP diagnosis");

        let tcp_ok = [TcpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            success: true,
            latency_ms: Some(5),
            failure: None,
        }];
        let mut out = Vec::new();
        http_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_ok,
                tls: &[],
                http: &obs,
                probes: &[],
            },
            &mut out,
        );
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Http));
    }

    #[test]
    fn http_layer_ignores_success() {
        let obs = [http("1.1.1.1:443", "HTTP/2", Some(204), None)];
        let mut out = Vec::new();
        http_layer_rules(&input(&[], &obs, &[]), &mut out);
        assert_eq!(out, Vec::<Diagnosis>::new());
    }

    #[test]
    fn truncated_body_rule_fires_when_headers_arrive_but_body_stalls() {
        let truncated = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: None, // headers received, body never completed
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(30),
            failure: None,
        };
        let mut out = Vec::new();
        truncated_body_rules(&input(&[], &[truncated], &[]), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Http);
        assert!(d.is_some(), "truncated body must be diagnosed: {out:?}");
        assert!(out[0].evidence[0].detail.contains("stalled"));

        let completed = http("1.1.1.1:443", "HTTP/1.1", Some(200), None);
        let mut out = Vec::new();
        truncated_body_rules(&input(&[], &[completed], &[]), &mut out);
        assert!(out.is_empty(), "completed body must not be truncated: {out:?}");
    }

    #[test]
    fn tls_layer_requires_tcp_connected_on_same_address() {
        let fail = TlsObservation {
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
                message: "failed".into(),
                stage: None,
            }),
        };
        let tcp_ok = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: true,
            latency_ms: Some(5),
            failure: None,
        }];
        let mut out = Vec::new();
        tls_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_ok,
                tls: std::slice::from_ref(&fail),
                http: &[],
                probes: &[],
            },
            &mut out,
        );
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Tls));

        let tcp_fail = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "timeout".into(),
                stage: None,
            }),
        }];
        let inherited_tls = TlsObservation {
            failure: Some(ProbeError {
                kind: FailureKind::NetworkUnreachable,
                message: "network unreachable".into(),
                stage: None,
            }),
            ..fail.clone()
        };
        let mut out = Vec::new();
        tls_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_fail,
                tls: &[inherited_tls],
                http: &[],
                probes: &[],
            },
            &mut out,
        );
        assert_eq!(out, Vec::<Diagnosis>::new());

        let mut out = Vec::new();
        tls_layer_rules(
            &DiagnosticInput {
                hostname: "example.com",
                dns: &[],
                tcp: &tcp_fail,
                tls: &[fail],
                http: &[],
                probes: &[],
            },
            &mut out,
        );
        assert!(out.iter().any(|d| d.category == DiagnosticCategory::Tls));
    }

    #[test]
    fn intermittent_skips_zero_success_repeat_when_another_repeat_succeeded() {
        let dest: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
        let tcp_ok = [TcpObservation {
            destination: dest,
            success: true,
            latency_ms: Some(5),
            failure: None,
        }];
        let tcp_repeat = ProbeResult {
            destination: dest,
            attempts: 3,
            successes: 3,
            failures: 0,
            success_rate: 1.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: Vec::new(),
            status_counts: Vec::new(),
        };
        let http_repeat_failed = ProbeResult {
            destination: dest,
            attempts: 3,
            successes: 0,
            failures: 3,
            success_rate: 0.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![FailureCount {
                kind: FailureKind::TlsHandshake,
                count: 3,
            }],
            status_counts: Vec::new(),
        };
        let input = DiagnosticInput {
            hostname: "example.com",
            dns: &[],
            tcp: &tcp_ok,
            tls: &[],
            http: &[],
            probes: &[tcp_repeat, http_repeat_failed],
        };
        let mut out = Vec::new();
        check_intermittent_rules(&input, &mut out);
        assert!(
            out.iter().all(|d| d.category != DiagnosticCategory::Intermittent),
            "a layer-specific 0/N repeat alongside a successful repeat is not intermittent: {out:?}"
        );
    }

    #[test]
    fn intermittent_requires_multiple_attempts_with_both_outcomes() {
        let all_fail = [probes(3, 3)];
        let mut out = Vec::new();
        check_intermittent_rules(&input(&[], &[], &all_fail), &mut out);
        assert_eq!(
            out,
            Vec::<Diagnosis>::new(),
            "all-failure with no successes is not intermittent"
        );

        let mixed = [probes(1, 4)];
        let mut out = Vec::new();
        check_intermittent_rules(&input(&[], &[], &mixed), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "mixed failure must be intermittent");
        assert_eq!(d.unwrap().confidence, Confidence::High);
        assert_eq!(d.unwrap().evidence.len(), 2);
    }

    #[test]
    fn http_status_flapping_fires_when_transport_is_healthy() {
        let flap = [probe_flapping(&[(200, 8), (503, 2)])];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "status flapping should fire: {out:?}");
        assert!(d.unwrap().summary.contains("flapping"));
        assert!(
            out[0].evidence.iter().any(|e| e.detail.contains("200x8, 503x2")),
            "evidence should carry the distribution: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_fires_across_non_2xx_classes() {
        let flap = [probe_flapping(&[(403, 2), (503, 1)])];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "403/503 class flapping should fire: {out:?}");
        assert!(
            d.unwrap().evidence.iter().any(|e| e.detail.contains("403x2, 503x1")),
            "evidence should carry the distribution: {out:?}"
        );

        let mut latency = probe_flapping(&[(403, 2), (503, 1)]);
        let mut stats = LatencyStats::default();
        for v in [10, 12, 120] {
            stats.push(v);
        }
        latency.latency = stats.summarize();
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &[latency]), &mut out);
        assert!(
            out.is_empty(),
            "non-2xx class flapping must be owned by the status rule, not claimed as a stable-class latency tail: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_silent_for_single_class_or_single_attempt() {
        let stable = [probe_flapping(&[(200, 5)])];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &stable), &mut out);
        assert!(out.is_empty(), "uniform 2xx must not flap: {out:?}");

        let all_err = [probe_flapping(&[(503, 5)])];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &all_err), &mut out);
        assert!(out.is_empty(), "uniform 5xx must not flap: {out:?}");

        let single = [probe_flapping(&[(200, 1)])];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &single), &mut out);
        assert!(out.is_empty(), "single attempt cannot flap: {out:?}");
    }

    #[test]
    fn http_status_flapping_silent_when_transport_attempts_fail() {
        let mut flap = probe_flapping(&[(200, 8), (503, 2)]);
        flap.failures = 2;
        flap.successes = 8;
        flap.success_rate = 8.0 / 10.0;
        flap.failure_counts = vec![crate::model::FailureCount {
            kind: FailureKind::Timeout,
            count: 2,
        }];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &[flap]), &mut out);
        assert!(
            out.iter()
                .all(|d| d.category != DiagnosticCategory::Intermittent || !d.summary.contains("flapping")),
            "transport failures must not be re-claimed as status flapping: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_deduped_per_destination() {
        let flap = [
            probe_flapping(&[(200, 5), (503, 1)]),
            probe_flapping(&[(200, 5), (503, 1)]),
        ];
        let mut out = Vec::new();
        check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent && d.summary.contains("flapping"))
            .count();
        assert_eq!(n, 1, "one flapping destination must yield one verdict: {out:?}");
    }

    #[test]
    fn latency_instability_defers_to_status_flapping_on_the_same_probe() {
        let mut flap = probe_flapping(&[(200, 2), (503, 1)]);
        let mut stats = LatencyStats::default();
        for v in [10, 12, 120] {
            stats.push(v);
        }
        flap.latency = stats.summarize();
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &[flap]), &mut out);
        assert!(
            out.is_empty(),
            "a status-flapping probe must not also be reported as latency instability: {out:?}"
        );
    }

    #[test]
    fn latency_instability_fires_on_long_slow_tail() {
        let slow = [probe_latency(&[10, 12, 120])];
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &slow), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "latency instability should fire: {out:?}");
        assert!(d.unwrap().summary.contains("p95 120 ms vs p50 12 ms"));
    }

    #[test]
    fn intermittent_rules_share_dedup_across_rule_families() {
        let flap = probe_flapping(&[(200, 2), (503, 1)]);
        let slow = probe_latency(&[10, 12, 120]);
        let probes = [flap, slow];
        let input = input(&[], &[], &probes);
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        status_flapping_rules(&input, &mut out, &mut seen);
        latency_instability_rules(&input, &mut out, &mut seen);
        let intermittent = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent)
            .count();
        assert_eq!(
            intermittent, 1,
            "cross-rule intermittent verdicts must be deduplicated by destination: {out:?}"
        );
        assert!(out[0].summary.contains("flapping"));
    }

    #[test]
    fn latency_instability_deduped_per_destination() {
        let probes = [probe_latency(&[10, 12, 120]), probe_latency(&[11, 13, 130])];
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &probes), &mut out);
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent)
            .count();
        assert_eq!(n, 1, "one unstable destination must yield one verdict: {out:?}");
    }

    #[test]
    fn latency_instability_silent_for_tight_and_stable_and_short() {
        let tight = [probe_latency(&[10, 11, 12])];
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &tight), &mut out);
        assert!(out.is_empty(), "tight latency must not fire: {out:?}");

        let two = [probe_latency(&[10, 120])];
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &two), &mut out);
        assert!(out.is_empty(), "two attempts must not fire: {out:?}");

        let mut failing = probe_latency(&[10, 12, 120]);
        failing.failures = 1;
        failing.successes = 2;
        failing.success_rate = 2.0 / 3.0;
        let mut out = Vec::new();
        check_latency_instability_rules(&input(&[], &[], &[failing]), &mut out);
        assert!(out.is_empty(), "transport failures must not fire here: {out:?}");
    }

    fn tls_with_cert(not_after: &str) -> TlsObservation {
        TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: Some("AES_256_GCM".into()),
            alpn: Some("h2".into()),
            certificate: Some(crate::model::CertificateSummary {
                subject: "CN=example.com".into(),
                issuer: "CN=CA".into(),
                not_before_utc: None,
                not_after_utc: Some(not_after.into()),
                sans: Vec::new(),
            }),
            latency_ms: Some(7),
            failure: None,
        }
    }

    #[test]
    fn certificate_lifetime_raises_expired_and_expiring() {
        let expired = [tls_with_cert(&crate::time::rfc3339_days_from_now(-5))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&expired, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("expired verdict");
        assert_eq!(d.severity, Severity::Medium);
        assert_eq!(d.confidence, Confidence::High);
        assert!(d.summary.contains("expired"), "summary names expiry: {}", d.summary);

        let near = [tls_with_cert(&crate::time::rfc3339_days_from_now(5))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&near, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("near verdict");
        assert_eq!(d.severity, Severity::Low);
        assert!(d.summary.contains("expires in"), "summary names expiry: {}", d.summary);

        let today = [tls_with_cert(&crate::time::rfc3339_days_from_now(0))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&today, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("today verdict");
        assert!(
            d.summary.contains("expires today"),
            "today phrased clearly: {}",
            d.summary
        );
        assert!(
            !d.summary.contains("0 day"),
            "no awkward '0 day(s)' phrasing: {}",
            d.summary
        );
        assert!(d.evidence.first().is_some_and(|e| e.detail.contains("today")));

        let far = [tls_with_cert(&crate::time::rfc3339_days_from_now(400))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&far, &[], &[]), &mut out);
        assert!(out.is_empty(), "far expiry must not raise a verdict: {out:?}");
    }

    #[test]
    fn certificate_expired_earlier_today_reads_expired_not_expires_today() {
        let obs = [tls_with_cert(&crate::time::rfc3339_relative(-3600))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&obs, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("expired verdict");
        assert!(d.summary.contains("expired"), "summary reads expired: {}", d.summary);
        assert_eq!(d.severity, Severity::Medium);
        assert_eq!(d.confidence, Confidence::High);
        assert!(
            !d.summary.contains("expires today"),
            "an already-passed notAfter must not be phrased as future: {}",
            d.summary
        );
    }

    #[test]
    fn certificate_lifetime_deduped_per_observation() {
        let mut a = tls_with_cert(&crate::time::rfc3339_days_from_now(5));
        let b = tls_with_cert(&crate::time::rfc3339_days_from_now(5));
        a.destination = "2.2.2.2:443".parse().unwrap();
        let obs = [a, b];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&obs, &[], &[]), &mut out);
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Certificate)
            .count();
        assert_eq!(n, 1, "one expiring cert must yield one verdict: {out:?}");
    }

    #[test]
    fn certificate_lifetime_raises_not_yet_valid() {
        let tls_with_bounds = |not_before: &str, not_after: &str| TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: Some("AES_256_GCM".into()),
            alpn: Some("h2".into()),
            certificate: Some(crate::model::CertificateSummary {
                subject: "CN=example.com".into(),
                issuer: "CN=CA".into(),
                not_before_utc: Some(not_before.into()),
                not_after_utc: Some(not_after.into()),
                sans: Vec::new(),
            }),
            latency_ms: Some(7),
            failure: None,
        };

        let not_yet = [tls_with_bounds(
            &crate::time::rfc3339_days_from_now(10),
            &crate::time::rfc3339_days_from_now(400),
        )];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&not_yet, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("not-yet-valid verdict");
        assert_eq!(d.severity, Severity::Medium);
        assert_eq!(d.confidence, Confidence::Medium);
        assert!(
            d.summary.contains("not yet valid"),
            "summary names the not-yet-valid state: {}",
            d.summary
        );

        let started = [tls_with_bounds(
            &crate::time::rfc3339_days_from_now(-100),
            &crate::time::rfc3339_days_from_now(400),
        )];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&started, &[], &[]), &mut out);
        assert!(
            !out.iter().any(|d| d.summary.contains("not yet valid")),
            "past notBefore must not raise not-yet-valid: {out:?}"
        );
    }

    #[test]
    fn certificate_coverage_raises_wrong_host_wildcard_and_ip_mismatch() {
        let cert_with_sans = |sans: Vec<String>| TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: Some("AES_256_GCM".into()),
            alpn: Some("h2".into()),
            certificate: Some(crate::model::CertificateSummary {
                subject: "CN=other.invalid".into(),
                issuer: "CN=CA".into(),
                not_before_utc: None,
                not_after_utc: Some(crate::time::rfc3339_days_from_now(400)),
                sans,
            }),
            latency_ms: Some(7),
            failure: None,
        };

        let mut out = Vec::new();
        certificate_coverage_rules(
            &input(&[cert_with_sans(vec!["other.invalid".into()])], &[], &[]),
            &mut out,
        );
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("wrong-host verdict");
        assert_eq!(d.severity, Severity::Medium);
        assert!(d.summary.contains("does not cover"), "summary: {}", d.summary);

        let mut out = Vec::new();
        certificate_coverage_rules(
            &input(&[cert_with_sans(vec!["*.other.invalid".into()])], &[], &[]),
            &mut out,
        );
        assert!(
            out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
            "wrong-apex wildcard mismatch must raise: {out:?}"
        );

        let mut out = Vec::new();
        certificate_coverage_rules(
            &input(
                &[cert_with_sans(vec!["example.com".into(), "*.example.com".into()])],
                &[],
                &[],
            ),
            &mut out,
        );
        assert!(
            out.iter().all(|d| d.category != DiagnosticCategory::Certificate),
            "covering cert must not raise: {out:?}"
        );

        let mut out = Vec::new();
        certificate_coverage_rules(&input(&[cert_with_sans(Vec::new())], &[], &[]), &mut out);
        assert!(
            out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
            "cert with no SANs must be flagged: {out:?}"
        );
    }
}
