use super::DiagnosticInput;
use super::protocol::{is_completed_http_ok, is_quic_transport_failure, is_tls_handshake_failure};
use crate::model::{Confidence, Diagnosis, DiagnosticCategory, Evidence, FailureKind, Severity, TcpObservation};

#[allow(clippy::too_many_lines)] // one independent-signal check per clause
pub(super) fn filtering_rules(input: &DiagnosticInput, dns_disagreement: bool, out: &mut Vec<Diagnosis>) {
    let mut signals = 0;
    let mut evidence = Vec::new();

    if dns_disagreement {
        signals += 1;
        evidence.push(Evidence {
            detail: "resolvers returned different address sets".into(),
        });
    }
    let path_failure = |o: &TcpObservation| {
        o.failure
            .as_ref()
            .is_some_and(|e| !matches!(e.kind, FailureKind::NetworkUnreachable | FailureKind::HostUnreachable))
    };
    let has_address_specific = input.tcp.iter().any(path_failure) && input.tcp.iter().any(|o| o.success);
    if has_address_specific {
        signals += 1;
        evidence.push(Evidence {
            detail: "address-specific reachability (some IPs fail, others pass)".into(),
        });
    }
    let has_reset = input.tcp.iter().any(|o| {
        o.failure
            .as_ref()
            .is_some_and(|e| e.kind == FailureKind::ConnectionReset)
    });
    if has_reset {
        signals += 1;
        evidence.push(Evidence {
            detail: "TCP resets observed".into(),
        });
    }
    let has_tls_fail = input
        .tls
        .iter()
        .any(|o| !o.success && o.failure.as_ref().is_some_and(is_tls_handshake_failure));
    if has_tls_fail {
        signals += 1;
        evidence.push(Evidence {
            detail: "TLS handshake failures observed".into(),
        });
    }
    let has_quic_only = input.http.iter().any(is_quic_transport_failure)
        && !input
            .http
            .iter()
            .any(|h| h.protocol.as_deref() == Some("HTTP/3") && h.failure.is_none())
        && input
            .http
            .iter()
            .any(|h| h.protocol.as_deref() != Some("HTTP/3") && is_completed_http_ok(h));
    if has_quic_only {
        signals += 1;
        evidence.push(Evidence {
            detail: "protocol-selective failure (QUIC only)".into(),
        });
    }
    let specific_failing: Vec<std::net::SocketAddr> = input
        .tcp
        .iter()
        .filter(|o| path_failure(o))
        .map(|o| o.destination)
        .collect();
    let has_repeat_fail = input
        .probes
        .iter()
        .any(|p| p.successes > 0 && p.failures > 0 && !specific_failing.contains(&p.destination));
    if has_repeat_fail {
        signals += 1;
        evidence.push(Evidence {
            detail: "failures reproducible across repeated attempts".into(),
        });
    }

    if signals >= 2 {
        let confidence = if signals >= 4 {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        out.push(Diagnosis {
            severity: Severity::Low,
            category: DiagnosticCategory::PossibleNetworkFiltering,
            rule: "possible_network_filtering",
            confidence,
            summary: format!(
                "Multiple independent signals are consistent with possible network filtering towards {}",
                input.hostname
            ),
            evidence,
            possible_causes: vec![
                "destination/cdn failure".into(),
                "routing asymmetry".into(),
                "packet loss / congestion".into(),
                "local or ISP firewall / proxy".into(),
                "IPv6 misconfiguration".into(),
                "TLS/HTTP protocol incompatibility".into(),
                "network filtering or censorship (not proven)".into(),
            ],
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        FailureKind, HttpObservation, LatencyStats, ProbeError, ProbeResult, TcpObservation, TlsObservation,
    };

    fn tcp(dest: &str, ok: bool, kind: FailureKind) -> TcpObservation {
        TcpObservation {
            destination: dest.parse().unwrap(),
            success: ok,
            latency_ms: ok.then_some(5),
            failure: (!ok).then(|| ProbeError {
                kind,
                message: format!("{kind}"),
                stage: None,
            }),
        }
    }

    fn tls_fail(dest: &str) -> TlsObservation {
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
                kind: FailureKind::TlsHandshake,
                message: "hs".into(),
                stage: None,
            }),
        }
    }

    fn http(dest: &str, protocol: &str, failed: bool) -> HttpObservation {
        HttpObservation {
            destination: dest.parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some(protocol.into()),
            status: failed.then_some(0).or(Some(200)),
            location: None,
            headers: Vec::new(),
            body_bytes: (!failed).then_some(0),
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(1),
            failure: failed.then(|| ProbeError {
                kind: FailureKind::Quic,
                message: "quic fail".into(),
                stage: None,
            }),
        }
    }

    fn probe(failures: usize) -> ProbeResult {
        ProbeResult {
            destination: "1.1.1.1:443".parse().unwrap(),
            attempts: 3,
            successes: 3 - failures,
            failures,
            success_rate: (3 - failures) as f64 / 3.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![crate::model::FailureCount {
                kind: FailureKind::Timeout,
                count: failures,
            }],
            status_counts: Vec::new(),
        }
    }

    fn input<'a>(
        tcp: &'a [TcpObservation],
        tls: &'a [TlsObservation],
        http: &'a [HttpObservation],
        probes: &'a [ProbeResult],
    ) -> DiagnosticInput<'a> {
        DiagnosticInput {
            hostname: "example.com",
            dns: &[],
            tcp,
            tls,
            http,
            probes,
        }
    }

    fn filtering<'a>(
        dns_disagreement: bool,
        tcp: &'a [TcpObservation],
        tls: &'a [TlsObservation],
        http: &'a [HttpObservation],
        probes: &'a [ProbeResult],
    ) -> Vec<Confidence> {
        let mut out = Vec::new();
        filtering_rules(&input(tcp, tls, http, probes), dns_disagreement, &mut out);
        out.into_iter()
            .map(|d| {
                assert_eq!(d.category, DiagnosticCategory::PossibleNetworkFiltering);
                d.confidence
            })
            .collect()
    }

    #[test]
    fn single_signal_does_not_fire() {
        let tcp = [tcp("1.1.1.1:443", false, FailureKind::ConnectionReset)];
        assert_eq!(filtering(false, &tcp, &[], &[], &[]), Vec::<Confidence>::new());
    }

    #[test]
    fn arguably_two_signals_yield_low_confidence() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("2.2.2.2:443", false, FailureKind::ConnectionReset),
        ];
        let lows = filtering(false, &tcp, &[], &[], &[]);
        assert_eq!(lows.len(), 1);
        assert_eq!(lows[0], Confidence::Low);
    }

    #[test]
    fn four_signals_raise_medium_confidence() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("2.2.2.2:443", false, FailureKind::ConnectionReset),
            tcp("3.3.3.3:443", true, FailureKind::Timeout),
        ];
        let tls = [tls_fail("3.3.3.3:443")];
        let meds = filtering(true, &tcp, &tls, &[], &[]);
        assert_eq!(meds.len(), 1);
        assert_eq!(meds[0], Confidence::Medium);
    }

    #[test]
    fn quic_only_failure_counts_as_a_signal() {
        let tcp = [tcp("1.1.1.1:443", false, FailureKind::ConnectionReset)];
        let http = [
            http("1.1.1.1:443", "HTTP/1.1", false),
            http("1.1.1.1:443", "HTTP/3", true),
        ];
        let lows = filtering(false, &tcp, &[], &http, &[]);
        assert_eq!(lows.len(), 1);
        assert_eq!(lows[0], Confidence::Low);
    }

    #[test]
    fn quic_only_requires_a_completed_ok_tcp_http_row() {
        let tcp = [tcp("1.1.1.1:443", false, FailureKind::ConnectionReset)];
        let mut h1 = http("1.1.1.1:443", "HTTP/1.1", false);
        h1.status = Some(503);
        let h3 = http("1.1.1.1:443", "HTTP/3", true);
        let lows = filtering(false, &tcp, &[], &[h1, h3], &[]);
        assert!(lows.is_empty(), "503 must not stack a QUIC-only signal: {lows:?}");
    }

    #[test]
    fn quic_tls_and_certificate_rejections_are_not_quic_only_signals() {
        for (label, kind) in [
            ("certificate", FailureKind::Certificate),
            ("tls handshake", FailureKind::TlsHandshake),
        ] {
            let tcp = [tcp("1.1.1.1:443", false, FailureKind::ConnectionReset)];
            let mut h3 = http("1.1.1.1:443", "HTTP/3", true);
            h3.failure = Some(ProbeError {
                kind,
                message: format!("{label} rejected"),
                stage: None,
            });
            let http = [http("1.1.1.1:443", "HTTP/1.1", false), h3];
            let lows = filtering(false, &tcp, &[], &http, &[]);
            assert!(
                lows.is_empty(),
                "a {label} failure must not count as QUIC-only filtering: {lows:?}"
            );
        }
    }

    #[test]
    fn quic_working_on_another_address_is_not_quic_only() {
        let tcp = [tcp("1.1.1.1:443", false, FailureKind::ConnectionReset)];
        let http = [
            http("1.1.1.1:443", "HTTP/1.1", false),
            http("1.1.1.1:443", "HTTP/3", true),
            http("2.2.2.2:443", "HTTP/1.1", false),
            http("2.2.2.2:443", "HTTP/3", false),
        ];
        let lows = filtering(false, &tcp, &[], &http, &[]);
        assert!(
            lows.is_empty(),
            "working QUIC must not stack a QUIC-only signal: {lows:?}"
        );
    }

    #[test]
    fn tls_failure_inherited_from_tcp_failure_is_not_a_signal() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("[2001:db8::1]:443", false, FailureKind::NetworkUnreachable),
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
        let lows = filtering(false, &tcp, &tls, &[], &[]);
        assert_eq!(lows.len(), 0, "inherited TLS failure must not add a signal");
    }

    #[test]
    fn all_failing_repeats_on_an_unreachable_address_are_not_a_signal() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("[2001:db8::1]:443", false, FailureKind::NetworkUnreachable),
        ];
        let probes = [ProbeResult {
            destination: "[2001:db8::1]:443".parse().unwrap(),
            attempts: 3,
            successes: 0,
            failures: 3,
            success_rate: 0.0,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: vec![crate::model::FailureCount {
                kind: FailureKind::NetworkUnreachable,
                count: 3,
            }],
            status_counts: Vec::new(),
        }];
        let lows = filtering(false, &tcp, &[], &[], &probes);
        assert_eq!(lows.len(), 0, "unreachable repeats must not add a signal");
    }

    #[test]
    fn local_unreachability_is_not_an_address_specific_path_signal() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("[2001:db8::1]:443", false, FailureKind::NetworkUnreachable),
            tcp("[2001:db8::2]:443", false, FailureKind::HostUnreachable),
        ];
        let probes = [probe(1)]; // genuine intermittency: 2/3 success
        let lows = filtering(false, &tcp, &[], &[], &probes);
        assert_eq!(
            lows.len(),
            0,
            "local unreachability must not be read as a destination-filtering signal"
        );
    }

    #[test]
    fn unreachable_plus_reset_still_fires_on_the_real_signals() {
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("2.2.2.2:443", false, FailureKind::ConnectionReset),
            tcp("[2001:db8::1]:443", false, FailureKind::NetworkUnreachable),
        ];
        let lows = filtering(false, &tcp, &[], &[], &[]);
        assert_eq!(lows.len(), 1);
        assert_eq!(lows[0], Confidence::Low);
    }

    #[test]
    fn repeat_failures_count_as_a_signal() {
        let probes = [probe(1)];
        let lows = filtering(false, &[], &[], &[], &probes);
        let count = lows.len();
        assert_eq!(count, 0);
        let tcp = [
            tcp("1.1.1.1:443", true, FailureKind::Timeout),
            tcp("2.2.2.2:443", false, FailureKind::Timeout),
        ];
        let lows = filtering(false, &tcp, &[], &[], &probes);
        assert_eq!(lows.len(), 1);
        assert_eq!(lows[0], Confidence::Low);
    }
}
