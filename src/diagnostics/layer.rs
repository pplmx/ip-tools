//! Protocol-layer diagnostic rules: TLS, HTTP, QUIC and intermittent probes.

use super::DiagnosticInput;
use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, Evidence, FailureKind, HttpObservation, ProbeError, ProbeResult,
    Severity,
};

/// Whether a TLS observation's failure proves the handshake stage was reached:
/// TLS/certificate errors, or a timeout whose message names the TLS handshake
/// (a TCP-connect timeout has a different stage message and remains a
/// connection-layer failure).
pub(super) fn is_tls_handshake_failure(error: &ProbeError) -> bool {
    matches!(error.kind, FailureKind::TlsHandshake | FailureKind::Certificate)
        || (error.kind == FailureKind::Timeout && error.message.starts_with("tls handshake to "))
}

/// TLS-stage failures whose own classification proves the handshake stage was
/// reached (`TlsHandshake`/`Certificate`, or a `Timeout` naming the TLS
/// handshake rather than TCP connect). Deriving the stage from the TLS
/// observation itself avoids letting a transient disagreement with a separate
/// TCP probe phase hide a real handshake failure.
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
    // An HTTP probe carries its own TLS handshake: HTTP/1.1 and HTTP/2 offer
    // narrower ALPN sets than the standalone TLS probe, and HTTP/3 performs
    // its handshake over QUIC. A TLS/certificate failure there with no
    // completed handshake (`tls: None`) is a TLS-layer verdict even when the
    // standalone TLS probe succeeded (or was not provided).
    for h in input.http.iter().filter(|o| o.tls.is_none()) {
        if h.failure.as_ref().is_some_and(is_tls_handshake_failure) {
            let dest = h.destination.to_string();
            if !failing.contains(&dest) {
                failing.push(dest);
            }
        }
    }
    if !failing.is_empty() {
        out.push(Diagnosis {
            severity: Severity::Medium,
            category: DiagnosticCategory::Tls,
            confidence: Confidence::Medium,
            summary: format!("TLS handshake fails where TCP connects ({})", failing.join(", ")),
            evidence: vec![Evidence {
                detail: "TCP established, TLS handshake did not".into(),
            }],
            possible_causes: vec![
                "server TLS configuration / disabled TLS".into(),
                "certificate validation failure".into(),
                "SNI/ALPN mismatch".into(),
                "middlebox interfering with TLS".into(),
            ],
        });
    }
}

/// HTTP-layer errors (non-2xx status or an HTTP-protocol-layer failure).
pub(super) fn http_layer_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let mut failing: Vec<String> = Vec::new();
    for h in input.http {
        // Where TCP could not connect at all, the HTTP observation merely
        // inherits the TCP failure (no request was attempted): that is a
        // reachability issue reported at the TCP layer, not an HTTP-layer
        // error. Only count it here when TCP actually connected.
        // A failure that occurred after this observation's own TCP connection
        // (recorded `tls: Some`, or an HTTP-stage message) is not inherited
        // from the separate TCP probe phase; only fall back to that phase's
        // verdict when the observation has no own stage proof. A failure
        // message beginning with `tcp connect` is the probe's own connect
        // step, not an HTTP error.
        let post_connect_evidence = h.tls.is_some()
            || h.failure
                .as_ref()
                .is_some_and(|e| e.message.starts_with("http") || e.message.starts_with("HTTP/1.1"));
        let inherited_tcp = h.failure.is_some()
            && !post_connect_evidence
            && input.tcp.iter().any(|t| t.destination == h.destination && !t.success);
        // Failures owned by another layer's rule must not be re-reported
        // here: a QUIC transport failure is the `quic_rules` verdict and a
        // TLS handshake / certificate failure is `tls_layer_rules`' — the
        // same cause must not be double-counted as an HTTP-layer error.
        // Stage is derived from this observation: for HTTP/3, a failure after
        // `tls: Some` (QUIC handshake complete) is an HTTP/3-layer failure,
        // while a pre-handshake timeout/QUIC/TLS error belongs to the QUIC or
        // TLS rule. For HTTP/1.1+/2-over-TLS, `tls: Some` proves TCP+TLS
        // completed; with `tls: None`, a TLS/certificate failure belongs to
        // the TLS rule and a TCP-connect failure (kind or message) to the
        // reachability rule, while an HTTP-stage failure belongs here (plain
        // HTTP has `tls: None` by design).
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
                    FailureKind::Timeout => {
                        !e.message.starts_with("tcp connect to ") && !e.message.starts_with("tls handshake to ")
                    }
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

/// HTTP responses whose headers arrived but whose body never completed.
///
/// With the probes' body-completion semantics, `status` present + no
/// `body_bytes` means the response head was received and then the body read
/// stalled until the probe bound: a truncated/streaming response, not a
/// clean exchange.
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

/// QUIC/HTTP3 failing while the TCP path succeeds.
pub(super) fn quic_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let tcp_http_ok = input
        .http
        .iter()
        .any(|h| h.failure.is_none() && h.status.is_some_and(|s| s < 400));
    let quic_http = input.http.iter().filter(|h| h.protocol.as_deref() == Some("HTTP/3"));
    let quic_ok = quic_http.clone().any(|h| h.failure.is_none());
    let has_quic = quic_http.clone().count() > 0;
    // Only a pre-handshake QUIC failure (`tls: None`) is a transport-path
    // verdict. A failure after the QUIC handshake completed (`tls: Some`,
    // e.g. an h3 response timeout) is owned by the HTTP-layer rule instead.
    let quic_transport_failed = quic_http.clone().any(|h| {
        h.tls.is_none()
            && h.failure.as_ref().is_some_and(|e| {
                !matches!(
                    e.kind,
                    FailureKind::Protocol | FailureKind::Other | FailureKind::TlsHandshake | FailureKind::Certificate
                )
            })
    });
    if has_quic && tcp_http_ok && !quic_ok && quic_transport_failed {
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Quic,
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

/// Intermittent connectivity from repeated-probe results.
pub(super) fn intermittent_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    // `diagnose` feeds one repeat per transport AND per HTTP protocol into
    // `input.probes` (tcp_repeat + http_repeat on the same destination), and
    // every one of them can independently trip this rule. One flaky address
    // yields one verdict, not a stacked pair of identical rows — the extra
    // probe types are separate *evidence* for the same Intermittent category.
    let single_shot_ok = |dest: std::net::SocketAddr| {
        input.tcp.iter().any(|o| o.destination == dest && o.success)
            || input.tls.iter().any(|o| o.destination == dest && o.success)
            || input
                .http
                .iter()
                .any(|o| o.destination == dest && o.failure.is_none() && o.status.is_some() && o.body_bytes.is_some())
    };
    let mut reported: Vec<std::net::SocketAddr> = Vec::new();
    for p in input.probes {
        if p.attempts <= 1 || p.failures == 0 || reported.contains(&p.destination) {
            continue;
        }
        // `diagnose` supplies a TCP repeat and an HTTP repeat for the same
        // destination. If any repeat for that destination succeeded, a 0/N
        // repeat is a layer-specific failure (e.g. deterministic TLS
        // handshake failure while raw TCP is stable), not "all repeated
        // probes failed" intermittency — layer rules own it.
        let other_repeat_succeeded = input
            .probes
            .iter()
            .any(|other| other.destination == p.destination && other.successes > 0);
        if p.successes > 0 {
            reported.push(p.destination);
            let rate = p.success_rate * 100.0;
            out.push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Intermittent,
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
            // Every stability attempt failed even though at least one
            // single-shot observation of the same address succeeded. Without
            // this branch the other repeat rules require either a success or
            // zero failures, so a 0/N repeat could fall through to Healthy.
            reported.push(p.destination);
            out.push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Intermittent,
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

/// Number of distinct HTTP status classes (1xx..5xx) present in a repeat's
/// status distribution. A count above one means the status class changed
/// between attempts (e.g. 200/503 or 403/503); a single class is stable even
/// when detail codes differ within it (e.g. 200 vs 201).
fn status_class_count(p: &ProbeResult) -> usize {
    let mut classes = std::collections::BTreeSet::new();
    for sc in &p.status_counts {
        classes.insert(sc.status / 100);
    }
    classes.len()
}

/// HTTP status flapping on a repeat probe: the transport layer succeeded on
/// every attempt yet the observed HTTP statuses span more than one status
/// class (e.g. 2xx vs 5xx, or 4xx vs 5xx). Transport pass/fail hides this —
/// `intermittent_rules` only fires when attempts actually fail — so an
/// endpoint that returns 200 half the time and 503 the other half (flapping
/// backend, A/B deployment, capacity / rate-limit cycling) is otherwise
/// silent even though it is genuinely unhealthy for users.
pub(super) fn http_status_flapping_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    // `diagnose` feeds one repeat per transport AND per HTTP protocol into
    // `input.probes` on the same destination; both can observe the same
    // flapping endpoint. One flapping destination yields one verdict, not a
    // stacked pair of identical rows — the same dedup the sibling
    // same-category rules apply.
    let mut reported: Vec<std::net::SocketAddr> = Vec::new();
    for p in input.probes {
        if p.attempts < 2 || p.status_counts.is_empty() {
            continue;
        }
        // The transport must have succeeded on every classified attempt: an
        // endpoint whose attempts actually fail is `intermittent_rules`'
        // verdict (Severity Medium, its own evidence), and counting both here
        // would stack two Intermittent rows for one destination while making
        // the status rule's "transport succeeded on every attempt" evidence a
        // lie (the exact failure `latency_instability_rules` also excludes).
        if p.failures > 0 || reported.contains(&p.destination) {
            continue;
        }
        if status_class_count(p) > 1 {
            reported.push(p.destination);
            let distribution = p
                .status_counts
                .iter()
                .map(|s| format!("{}x{}", s.status, s.count))
                .collect::<Vec<_>>()
                .join(", ");
            out.push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::Intermittent,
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

/// Latency instability on a repeat probe: the transport succeeded and the
/// HTTP status class did not flip (or the transport-only probe has no status
/// data), yet the per-attempt latency has a long right tail (p95 far above
/// p50). Transport pass/fail and status classes both hide this — the endpoint
/// never fails and always returns the same status class, so only the latency
/// distribution reveals that it is flapping (a degraded backend under load,
/// capacity / rate-limit throttling, a congested or flapping path). Uses the
/// jitter/p95 data the repeat probes already populate, so it is a pure signal
/// on existing observations.
pub(super) fn latency_instability_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    // `diagnose` feeds one repeat per transport AND per HTTP protocol into
    // `input.probes` on the same destination; a congested/flapping path slows
    // both the TCP connect and the HTTP transfer, so both can independently
    // trip this rule. One unstable destination yields one verdict (the same
    // dedup `intermittent_rules` applies), not a stacked pair of rows.
    let mut reported: Vec<std::net::SocketAddr> = Vec::new();
    for p in input.probes {
        if p.attempts < 3 || p.failures > 0 || p.latency.count < 3 {
            continue;
        }
        // Status-class flapping belongs to `http_status_flapping_rules`; both
        // rules would otherwise fire on the same probe and this rule's
        // evidence would falsely claim the HTTP status class was stable.
        if status_class_count(p) > 1 {
            continue;
        }
        // Ratio of the 95th percentile to the median is a scale-free tail
        // measure: a healthy distribution is tight (ratio near 1), while a
        // bimodal or long-tailed one (some attempts much slower than the
        // median) is flapping and worth surfacing. 3x is a defensible "slow
        // tail" threshold that tolerates normal variance. A sub-millisecond
        // median (p50 == 0 on a fast endpoint) must not disqualify a real
        // slow tail, so the scale base is floored at 1 ms.
        let (Some(p50), Some(p95)) = (p.latency.p50, p.latency.p95) else {
            continue;
        };
        let base = p50.max(1);
        if p95 < base.saturating_mul(3) || reported.contains(&p.destination) {
            continue;
        }
        reported.push(p.destination);
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::Intermittent,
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

/// Automated certificate-lifetime diagnosis: a serving certificate that is
/// already expired, or expires within the same 30-day window the human TLS
/// report annotates, should surface from `diagnose` so an automated /
/// scripted health sweep can catch it — not just appear in the rendered cert
/// row. Uses the shared day-diff helper from the report layer so the engine
/// and the report agree on "expired" vs "expires in N day(s)".
pub(super) fn certificate_lifetime_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    // `diagnose` runs one TLS probe per resolved address with the same SNI, so
    // on a dual-stack host the same certificate is observed once per address.
    // Each observed cause yields one verdict (the cert's expiry facts are
    // identical across those observations), not a stacked row per address.
    // Keying on the rendered summary keeps genuinely different certificates
    // (a distinct subject on one address) reported separately.
    let mut reported: Vec<(String, String)> = Vec::new();
    // Include TLS certificate evidence embedded in HTTP observations (notably
    // HTTP/3/QUIC, which may present a different certificate on the UDP path
    // than the standalone TCP TLS probe saw).
    for t in input.tls.iter().chain(input.http.iter().filter_map(|h| h.tls.as_ref())) {
        let Some(cert) = t.certificate.as_ref() else { continue };
        let mut push = |diagnosis: Diagnosis| {
            let key = (t.sni.clone(), diagnosis.summary.clone());
            if !reported.contains(&key) {
                reported.push(key);
                out.push(diagnosis);
            }
        };
        // A certificate whose `notBefore` is in the future is NOT YET valid:
        // real clients (and any chain-validation path) will refuse it even
        // though an `--insecure` handshake completes, so this must not be
        // reported as Healthy. The cause is inherently ambiguous — server
        // misissuance vs. clock skew on either side — hence Medium confidence.
        // Integer-day granularity means only strictly-future dates are flagged
        // (a same-day notBefore avoids short-period clock jitter).
        if let Some(not_before) = cert.not_before_utc.as_deref()
            && let Some(days) = crate::time::days_until_from_rfc3339(not_before)
            && days > 0
        {
            push(Diagnosis {
                severity: Severity::Medium,
                category: DiagnosticCategory::Certificate,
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
        // `days == 0` spans the whole expiry day; a notAfter that is already
        // in the past (the certificate expired earlier today) is an actual
        // expiry with the harsher Medium/High verdict — not the Low "expires
        // today" the calendar-day diff alone would phrase it as. Matches
        // `render_cert`, which the human report uses for the same certificate.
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
            // Phrase a 0-day expiry as "today" to match the human TLS report's
            // `render_cert` (which renders `days == 0` as `expires today`), so
            // `diagnose` and `tls` agree on the same certificate's lifetime.
            let when = if days == 0 {
                "today".to_string()
            } else {
                format!("in {days} day(s)")
            };
            push(Diagnosis {
                severity: Severity::Low,
                category: DiagnosticCategory::Certificate,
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

/// Automated certificate hostname-coverage diagnosis: a serving certificate
/// whose SANs do not cover the SNI the client presented (a wrong-host cert, or
/// a wildcard/exact mismatch) is a real misconfiguration — especially under
/// `--insecure`, where chain validation is skipped and the mismatch would
/// otherwise be silent. Reuses the report's matcher so `diagnose` and the
/// human `covers <sni>: yes/no` row always agree.
pub(super) fn certificate_coverage_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    // Same per-address TLS observation dedup as the lifetime rules: a dual-stack
    // host presents the same wrong-host certificate on each address, and each
    // observed cause yields one verdict, not one per resolved address.
    let mut reported: Vec<String> = Vec::new();
    // Include HTTP-embedded TLS certificate evidence for parity with the
    // lifetime rule (HTTP/3 can observe a certificate the TCP TLS probe did
    // not see).
    for t in input.tls.iter().chain(input.http.iter().filter_map(|h| h.tls.as_ref())) {
        let Some(cert) = t.certificate.as_ref() else { continue };
        // A certificate with no SAN data cannot be matched; treat as not
        // covered (it would not validate for the host anyway).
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

/// Automated redirect observation into a diagnosis: a 3xx response with a
/// `Location` on a reachable host is a very common real-world signal — a
/// captive portal, a login/auth wall, a moved domain, or middleware rewriting
/// — that `diagnose` currently ignores. This surfaces it (Low) without ever
/// following the redirect (see DEC-003: a redirect is an observation, not
/// followed).
pub(super) fn redirect_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let redirects: Vec<String> = input
        .http
        .iter()
        .filter(|h| h.failure.is_none())
        .filter_map(|h| {
            let status = h.status?;
            // Only the codes that signal a followable redirect: 304 Not
            // Modified is a normal revalidation response (no redirect target),
            // and 300/305/306 are not redirects either — a cached 304 must
            // not be reported as "redirected".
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

/// Cross-path HTTP consistency: a host that returns a *different* response
/// class over one wire protocol than another on the same destination, or over
/// one address family than the other, is a real split-brain signal — a CDN edge
/// or WAF treating protocols or families differently, an A/B or partial
/// deployment, or a per-family cloud edge with a different origin state — yet
/// each path individually "works", so the engine would otherwise report it
/// Healthy.
///
/// Only *completed* responses (a status present, no failure) are compared, so
/// protocol-negotiation failures and stalled bodies stay owned by their own
/// layer rules; responses are bucketed 2xx-vs-non-2xx to avoid flagging benign
/// status-detail differences (e.g. 200 vs 204, or 301 vs 302).
#[allow(clippy::too_many_lines)] // three independent consistency signals inline
pub(super) fn http_consistency_rules(input: &DiagnosticInput, out: &mut Vec<Diagnosis>) {
    let content = |s: u16| (200..300).contains(&s);

    // Cross-protocol divergence on the same destination socket.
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
            // Two different wire protocols must actually be present for this to
            // be a cross-protocol signal (a lone observation is not a conflict).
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

    // Cross-address-family divergence: one family served at least one 2xx
    // while the other never did (both families must have at least one
    // completion). A within-family mix (200 and 500 on the same family) is an
    // address-level divergence the per-address rule reports — not a claim
    // about the family — so a family only diverges when it produced no 2xx
    // at all.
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

    // Cross-address divergence on the same protocol and family: different
    // addresses of the hostname (CDN edges, anycast, load-balanced backends)
    // return different response classes (one 2xx, another non-2xx). Each
    // address is probed independently, so the engine must compare them — a
    // partial deployment, edge outage or per-node WAF difference that the
    // per-address HTTP rows alone do not flag.
    // Grouped by (protocol, family) so a lone observation or the cross-family
    // / cross-protocol signs already reported do not double-fire.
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
            // Requires at least two distinct addresses to be a divergence.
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

/// Summarize the classified failure counts of a probe result.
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
            }),
        }
    }

    fn http_failure(dest: &str, protocol: &str, kind: FailureKind) -> HttpObservation {
        let mut obs = http(dest, protocol, None, Some("stage failure"));
        obs.failure = Some(ProbeError {
            kind,
            message: "stage failure".into(),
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

    /// A repeated HTTP probe that succeeded at the transport layer on every
    /// attempt but observed the given per-status counts (status *count*).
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

    /// A repeat probe that succeeded (transport + status stable) with the
    /// given per-attempt latencies, so a latency-instability test can control
    /// the tail directly.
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
        // The same timeout with no completed handshake is still the QUIC path.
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
        // HTTP/1.1 requests only ALPN http/1.1, while the standalone TLS probe
        // offers [h2, http/1.1]; a server can therefore fail the HTTP ALPN
        // handshake while the general TLS guess succeeds. The HTTP observation
        // carries no standalone TLS failure to inherit — it must still surface
        // as a TLS-layer verdict instead of disappearing.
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

        // When the standalone TLS probe also failed for the same address, the
        // two observations compose into one verdict, not duplicate rows.
        let mut tls_fail = tls_ok;
        tls_fail.success = false;
        tls_fail.failure = Some(ProbeError {
            kind: FailureKind::TlsHandshake,
            message: "handshake failed".into(),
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
        assert!(
            tls_out.iter().any(|d| d.category == DiagnosticCategory::Tls),
            "a pre-handshake certificate rejection is a TLS verdict: {tls_out:?}"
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
        // Without a healthy TCP/HTTP path, quic_rules stays silent.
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
        // A QUIC transport failure, a wall-clock QUIC handshake timeout, and
        // a TLS handshake/certificate failure each belong to their own layer
        // rule; on a TCP-connected address they must not be re-raised as an
        // HTTP-layer error too. (The HTTP/3 *timeout* matters: a silent-UDP
        // or stalled QUIC peer surfaces as `Timeout`, not `Quic`, and must
        // not be double-counted as an HTTP-layer error.)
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

        // A genuine HTTP-protocol-layer failure still raises it.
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
        // A successful 2xx carries no redirect signal.
        let ok = [http("1.1.1.1:443", "HTTP/1.1", Some(200), None)];
        let mut out = Vec::new();
        redirect_rules(&input(&[], &ok, &[]), &mut out);
        assert!(out.is_empty(), "2xx must not raise a redirect diagnosis: {out:?}");

        // A failed probe is owned by the HTTP-layer error rule, not a redirect
        // claim (the redirect rule only looks at completed observations).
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
        // Same destination, two wire protocols: HTTP/1.1 serves 200 while
        // HTTP/2 returns 403 — a real split-brain signal (e.g. a WAF/edge
        // treating protocols differently) that each path individually "works".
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
        // IPv4 serves 200 but IPv6 returns 503 on a dual-stack host — a
        // per-family edge/ACL difference the engine should surface.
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
        // Same protocol + same family, but two addresses of the hostname serve
        // different classes: one 200, one 503 — a partial deployment / edge
        // divergence across load-balanced addresses.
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
        // A single address (even with two protocols) is not a cross-address
        // signal — it may still be cross-protocol, but not cross-address.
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

        // Two addresses both 2xx -> no divergence.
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
        // All paths 2xx -> no consistency signal.
        let healthy = [
            http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
            http("1.1.1.1:443", "HTTP/2", Some(200), None),
            http("[2606:4700::1]:443", "HTTP/1.1", Some(200), None),
        ];
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &healthy, &[]), &mut out);
        assert!(out.is_empty(), "all-2xx must not raise consistency: {out:?}");

        // A failed HTTP/2 negotiation (no status) is another layer's verdict
        // and must not be counted as a cross-protocol divergence.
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

        // Headers received but a stalled/incomplete body is owned by
        // `truncated_body_rules`; it must not be compared as a completed
        // response even though it has a status and no failure.
        let mut stalled = http("1.1.1.1:443", "HTTP/1.1", Some(200), None);
        stalled.body_bytes = None;
        let completed = http("1.1.1.1:443", "HTTP/2", Some(503), None);
        let mut out = Vec::new();
        http_consistency_rules(&input(&[], &[stalled, completed], &[]), &mut out);
        assert!(
            out.is_empty(),
            "a stalled body must not create a status divergence: {out:?}"
        );

        // A single protocol with divergent statuses (e.g. 200 + 500 on HTTP/1.1)
        // is an HTTP-layer error (>=400), not a cross-protocol signal.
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
        // The layer boundary is per-transport: an HTTP/1.1+2 row whose request
        // timed out after TLS is the server not answering HTTP (a genuine
        // HTTP-layer signal, e.g. a port that accepts TLS but never serves
        // HTTP) — it fires. An HTTP/3 row whose *QUIC handshake* timed out is
        // the QUIC path (quic_rules' verdict) and must not fire (cc58b2d).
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
        // Where TCP could not connect at all, the HTTP observation merely
        // inherits that failure (no request was attempted): it is a
        // reachability issue reported at the TCP layer, not an HTTP-layer
        // error, and must not raise an HTTP diagnosis.
        let obs = [http("2.2.2.2:443", "HTTP/1.1", None, Some("connect failed"))];
        let tcp_fail = [TcpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "timeout".into(),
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

        // Where TCP actually connected, the same transport failure IS an
        // HTTP-layer signal.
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

        // A completed body (or a failure) must not trigger the rule.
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

        // A TLS observation that inherited a connection-layer failure is not
        // a TLS-stage verdict, even if the separate TCP probe phase failed.
        let tcp_fail = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "timeout".into(),
            }),
        }];
        let inherited_tls = TlsObservation {
            failure: Some(ProbeError {
                kind: FailureKind::NetworkUnreachable,
                message: "network unreachable".into(),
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

        // `TlsHandshake` proves the TLS probe's own TCP connect succeeded and
        // the handshake was attempted; a transient failure in the separate
        // TCP phase must not hide that real TLS-layer failure.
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
        intermittent_rules(&input, &mut out);
        assert!(
            out.iter().all(|d| d.category != DiagnosticCategory::Intermittent),
            "a layer-specific 0/N repeat alongside a successful repeat is not intermittent: {out:?}"
        );
    }

    #[test]
    fn intermittent_requires_multiple_attempts_with_both_outcomes() {
        let all_fail = [probes(3, 3)];
        let mut out = Vec::new();
        intermittent_rules(&input(&[], &[], &all_fail), &mut out);
        assert_eq!(
            out,
            Vec::<Diagnosis>::new(),
            "all-failure with no successes is not intermittent"
        );

        let mixed = [probes(1, 4)];
        let mut out = Vec::new();
        intermittent_rules(&input(&[], &[], &mixed), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "mixed failure must be intermittent");
        assert_eq!(d.unwrap().confidence, Confidence::High);
        // The failure distribution is reported in the evidence.
        assert_eq!(d.unwrap().evidence.len(), 2);
    }

    #[test]
    fn http_status_flapping_fires_when_transport_is_healthy() {
        // 100% transport success but statuses flap 200<->503: this is a real
        // user-visible instability that transport pass/fail alone hides.
        let flap = [probe_flapping(&[(200, 8), (503, 2)])];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &flap), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "status flapping should fire: {out:?}");
        assert!(d.unwrap().summary.contains("flapping"));
        // The status distribution is reported as evidence.
        assert!(
            out[0].evidence.iter().any(|e| e.detail.contains("200x8, 503x2")),
            "evidence should carry the distribution: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_fires_across_non_2xx_classes() {
        // 403 vs 503 are different HTTP status classes even though neither is
        // a 2xx success; a transport-healthy endpoint flipping between them is
        // still status-class instability (and must not be mislabelled as a
        // stable-class latency tail by the sibling rule).
        let flap = [probe_flapping(&[(403, 2), (503, 1)])];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &flap), &mut out);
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
        latency_instability_rules(&input(&[], &[], &[latency]), &mut out);
        assert!(
            out.is_empty(),
            "non-2xx class flapping must be owned by the status rule, not claimed as a stable-class latency tail: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_silent_for_single_class_or_single_attempt() {
        // All 2xx (no flap).
        let stable = [probe_flapping(&[(200, 5)])];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &stable), &mut out);
        assert!(out.is_empty(), "uniform 2xx must not flap: {out:?}");

        // All non-2xx consistently (that's a uniform server error, not a flap).
        let all_err = [probe_flapping(&[(503, 5)])];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &all_err), &mut out);
        assert!(out.is_empty(), "uniform 5xx must not flap: {out:?}");

        // Single attempt cannot "flap".
        let single = [probe_flapping(&[(200, 1)])];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &single), &mut out);
        assert!(out.is_empty(), "single attempt cannot flap: {out:?}");
    }

    #[test]
    fn http_status_flapping_silent_when_transport_attempts_fail() {
        // When the same flapping statuses come with failed attempts, the
        // failure is `intermittent_rules`' verdict (Severity Medium, evidence
        // of the transport flake) — status flapping must not re-fire on a
        // broken transport, or one destination stacks two Intermittent rows
        // and this rule's "transport succeeded on every attempt" evidence is
        // a lie.
        let mut flap = probe_flapping(&[(200, 8), (503, 2)]);
        flap.failures = 2;
        flap.successes = 8;
        flap.success_rate = 8.0 / 10.0;
        flap.failure_counts = vec![crate::model::FailureCount {
            kind: FailureKind::Timeout,
            count: 2,
        }];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &[flap]), &mut out);
        assert!(
            out.iter()
                .all(|d| d.category != DiagnosticCategory::Intermittent || !d.summary.contains("flapping")),
            "transport failures must not be re-claimed as status flapping: {out:?}"
        );
    }

    #[test]
    fn http_status_flapping_deduped_per_destination() {
        // `diagnose` feeds one repeat per transport AND per HTTP protocol on
        // the same destination; both observe the same flapping endpoint. One
        // flapping destination yields one verdict, not a stacked pair
        // (matching intermittent_rules / latency_instability_rules).
        let flap = [
            probe_flapping(&[(200, 5), (503, 1)]),
            probe_flapping(&[(200, 5), (503, 1)]),
        ];
        let mut out = Vec::new();
        http_status_flapping_rules(&input(&[], &[], &flap), &mut out);
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent && d.summary.contains("flapping"))
            .count();
        assert_eq!(n, 1, "one flapping destination must yield one verdict: {out:?}");
    }

    #[test]
    fn latency_instability_defers_to_status_flapping_on_the_same_probe() {
        // A flapping HTTP status often also has a long latency tail (the 503
        // backend is slow); that probe belongs to `http_status_flapping_rules`
        // and must not produce a second Intermittent row with false stable-
        // status evidence.
        let mut flap = probe_flapping(&[(200, 2), (503, 1)]);
        let mut stats = LatencyStats::default();
        for v in [10, 12, 120] {
            stats.push(v);
        }
        flap.latency = stats.summarize();
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &[flap]), &mut out);
        assert!(
            out.is_empty(),
            "a status-flapping probe must not also be reported as latency instability: {out:?}"
        );
    }

    #[test]
    fn latency_instability_fires_on_long_slow_tail() {
        // Transport healthy, status stable (empty status_counts = no HTTP
        // status signal), but the latency tail is long: two fast attempts and
        // one much slower one give a p95 well above p50.
        let slow = [probe_latency(&[10, 12, 120])];
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &slow), &mut out);
        let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
        assert!(d.is_some(), "latency instability should fire: {out:?}");
        assert!(d.unwrap().summary.contains("p95 120 ms vs p50 12 ms"));
    }

    #[test]
    fn latency_instability_deduped_per_destination() {
        // `diagnose` feeds one repeat per transport AND per HTTP protocol on
        // the same destination; a flapping path slows both, so both trip the
        // rule. One unstable destination yields one verdict, not a stacked
        // pair of identical rows (matching intermittent_rules).
        let probes = [probe_latency(&[10, 12, 120]), probe_latency(&[11, 13, 130])];
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &probes), &mut out);
        let n = out
            .iter()
            .filter(|d| d.category == DiagnosticCategory::Intermittent)
            .count();
        assert_eq!(n, 1, "one unstable destination must yield one verdict: {out:?}");
    }

    #[test]
    fn latency_instability_silent_for_tight_and_stable_and_short() {
        // Tight distribution: p95 ~ p50, no fire.
        let tight = [probe_latency(&[10, 11, 12])];
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &tight), &mut out);
        assert!(out.is_empty(), "tight latency must not fire: {out:?}");

        // A slow single outlier is not a "tail" across enough attempts, and
        // fewer than 3 attempts cannot establish a distribution.
        let two = [probe_latency(&[10, 120])];
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &two), &mut out);
        assert!(out.is_empty(), "two attempts must not fire: {out:?}");

        // Transport failures are owned by intermittent_rules, not this one.
        let mut failing = probe_latency(&[10, 12, 120]);
        failing.failures = 1;
        failing.successes = 2;
        failing.success_rate = 2.0 / 3.0;
        let mut out = Vec::new();
        latency_instability_rules(&input(&[], &[], &[failing]), &mut out);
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
        // An expired cert is a High-confidence Medium diagnosis.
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

        // A cert expiring within the 30-day window is a Low diagnosis.
        let near = [tls_with_cert(&crate::time::rfc3339_days_from_now(5))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&near, &[], &[]), &mut out);
        let d = out
            .iter()
            .find(|d| d.category == DiagnosticCategory::Certificate)
            .expect("near verdict");
        assert_eq!(d.severity, Severity::Low);
        assert!(d.summary.contains("expires in"), "summary names expiry: {}", d.summary);

        // A cert expiring today is phrased "today" (parity with the human TLS
        // report's `render_cert`), not the awkward "expires in 0 day(s)".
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

        // A comfortably-far cert does not raise a verdict.
        let far = [tls_with_cert(&crate::time::rfc3339_days_from_now(400))];
        let mut out = Vec::new();
        certificate_lifetime_rules(&input(&far, &[], &[]), &mut out);
        assert!(out.is_empty(), "far expiry must not raise a verdict: {out:?}");
    }

    #[test]
    fn certificate_expired_earlier_today_reads_expired_not_expires_today() {
        // `days_until_from_rfc3339` is calendar-day granularity: a cert whose
        // `notAfter` was this morning is `days == 0` all day but has passed.
        // A notAfter an hour in the past must read `expired` (Medium/High),
        // never the Low "expires today" — deterministically for any runtime,
        // whether the past hour lands on today or yesterday's calendar day.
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
        // `diagnose` runs one TLS probe per resolved address with the same
        // SNI, so a dual-stack host observes the same expiring certificate
        // once per address. One expiring cert yields one verdict, not a
        // stacked row per address.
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
        // A cert whose `notBefore` is in the future is not yet valid: even
        // though an --insecure handshake completes, real clients/validation
        // would refuse it, so diagnose must not report Healthy. The verdict
        // is a Medium Certificate diagnosis naming how far off validity is.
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

        // notBefore in the future -> Medium not-yet-valid verdict.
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

        // A cert already past its notBefore must not raise the verdict.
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
        // A cert whose SANs do not cover the presented SNI must raise a
        // Certificate diagnosis (the coverage check is separate from expiry,
        // which the lifetime rule owns).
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

        // Exact hostname mismatch -> raises.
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

        // Wildcard for the wrong apex -> raises.
        let mut out = Vec::new();
        certificate_coverage_rules(
            &input(&[cert_with_sans(vec!["*.other.invalid".into()])], &[], &[]),
            &mut out,
        );
        assert!(
            out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
            "wrong-apex wildcard mismatch must raise: {out:?}"
        );

        // A cert that DOES cover the hostname must not raise.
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

        // Empty SANs (no data to match) -> raises.
        let mut out = Vec::new();
        certificate_coverage_rules(&input(&[cert_with_sans(Vec::new())], &[], &[]), &mut out);
        assert!(
            out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
            "cert with no SANs must be flagged: {out:?}"
        );
    }
}
