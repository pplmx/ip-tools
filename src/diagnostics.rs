//! Deterministic diagnostic engine.
//!
//! This module performs **no network I/O**. It takes normalized observations
//! and produces a set of evidence-based [`Diagnosis`]. It never claims
//! censorship from a single failure mode; it only raises
//! [`DiagnosticCategory::PossibleNetworkFiltering`] with low/medium confidence
//! when several independent signals align, and always lists the mundane
//! alternatives that also fit the evidence.
//!
//! The rule families live in submodules: `dns` (resolution), `connectivity`
//! (TCP reachability), `layer` (TLS/HTTP/QUIC/intermittent) and `filtering`
//! (conservative multi-signal analysis).

mod connectivity;
mod dns;
mod filtering;
mod layer;

use crate::model::{
    Confidence, Diagnosis, DiagnosticCategory, DnsObservation, Evidence, HttpObservation, ProbeResult, Severity,
    TcpObservation, TlsObservation,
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

/// Evaluate all rules against the observations and return the resulting
/// diagnoses, ordered deterministically. Returns a single healthy diagnosis
/// when nothing anomalous is found.
#[must_use]
pub fn diagnose(input: &DiagnosticInput) -> Vec<Diagnosis> {
    let mut out = Vec::new();
    let dns_signal = dns::dns_rules(input, &mut out);
    connectivity::connectivity_rules(input, &mut out);
    connectivity::family_rules(input, &mut out);
    layer::tls_layer_rules(input, &mut out);
    layer::certificate_lifetime_rules(input, &mut out);
    layer::certificate_coverage_rules(input, &mut out);
    layer::http_layer_rules(input, &mut out);
    layer::redirect_rules(input, &mut out);
    layer::http_consistency_rules(input, &mut out);
    layer::truncated_body_rules(input, &mut out);
    layer::quic_rules(input, &mut out);
    layer::intermittent_rules(input, &mut out);
    layer::http_status_flapping_rules(input, &mut out);
    layer::latency_instability_rules(input, &mut out);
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
                confidence: Confidence::Unknown,
                summary: format!("No protocol observations were provided for {}", input.hostname),
                evidence: Vec::new(),
                possible_causes: Vec::new(),
            });
        } else {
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
                confidence,
                summary: format!("No significant connectivity anomaly observed for {}", input.hostname),
                evidence: vec![Evidence {
                    detail: detail.to_string(),
                }],
                possible_causes: Vec::new(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsRecord, DnsRecordType, FailureCount, FailureKind, LatencyStats, ProbeError, ResolverKind};

    /// Wrap an IP string as an address record (A/AAAA).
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
        // A single observation must not claim High confidence (the model doc
        // forbids High from a single observation type): one address down is
        // a Medium verdict.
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

        // Several addresses failing identically corroborate each other → High.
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
        // The reverse asymmetry (IPv4 fails while IPv6 works — an IPv6-only
        // host) must be diagnosed with the *failing* family named in the
        // evidence, not just the IPv6-fails/IPv4-works direction.
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timeout".into(),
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
        // `diagnose --ipv4/--ipv6` scopes the pipeline to one address family,
        // so the engine only ever sees that family's observations. The
        // address-family rule compares v4 vs v6 groups; with a single family
        // present it must stay silent — an operator who explicitly chose one
        // family is not asking for an asymmetry verdict. Within-family rules
        // (partial connectivity between addresses of the same family) still
        // fire, because scoping the family does not excuse a real failure.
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
        // Reverse of `partial_connectivity_not_raised_*`: an IPv6-only host
        // whose IPv4 fails with NetworkUnreachable (a local no-route verdict,
        // not path evidence) must NOT be read as destination partial
        // connectivity; the address-family rule names the asymmetry instead.
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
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
        // A healthy dual-stack host whose IPv6 has no route (this machine's
        // exact condition): the IPv6 TCP observations fail with
        // NetworkUnreachable, which the host's own stack reports before any
        // packet is sent — a local routing verdict, not evidence about the
        // destination. The reachability rule must not read it as "only some
        // destination addresses work" (its causes are CDN node failure /
        // destination filtering / routing asymmetry): the address-family rule
        // already reports the local cause. See `ipv6_locally_unreachable_does_*`.
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::PartialConnectivity),
            "locally-unroutable family must not be read as destination partial connectivity: {out:?}"
        );
        // The correct, honest diagnosis for the failed family is still raised.
        assert!(categories(&out).contains(&DiagnosticCategory::AddressFamily));
    }

    #[test]
    fn both_families_locally_unreachable_are_not_reported_healthy() {
        // A dual-stack target probed from a host with no usable route for
        // either family: every TCP connect fails locally with ENETUNREACH.
        // The total-loss rule suppresses destination blame, so the family
        // rule must name the local no-route condition instead of Healthy.
        let tcp = [
            TcpObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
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
        // `diagnose --ipv6 <v6>` from a v4-only-routed host: every observation
        // is IPv6 (single family) and every one fails with a LOCAL no-route
        // verdict (NetworkUnreachable — no packet ever sent). Neither the
        // total-loss rule (its local-unreachability exclusion) nor the
        // two-family asymmetry rule (needs both families) fires, so the engine
        // must still name the local condition instead of falling through to
        // Healthy.
        let tcp = [
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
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
        // The total-loss branch previously ignored the local-unreachability
        // exclusion the partial branch honors: an IPv6-only hostname probed
        // from a v4-only-routed host (every address failing with ENETUNREACH
        // *before any packet is sent*) raised a false HIGH
        // `TotalConnectivityLoss` — "destination server down / wrong port /
        // firewall" — plus a `--strict` failure, when the correct verdict is
        // the local address-family one.
        let tcp = [
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::TotalConnectivityLoss),
            "a locally-unroutable family must not be read as total destination loss: {out:?}"
        );
        // But genuine path failures (packets sent, no answer) still raise it.
        let path_failures = [
            TcpObservation {
                destination: "1.1.1.1:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                }),
            },
            TcpObservation {
                destination: "1.1.1.2:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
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
        // One IPv4 address answers, another IPv4 address is locally
        // unreachable. The family counts as reachable for `family_rules`, so
        // neither the total/partial path rule nor the family rule names the
        // failed address unless connectivity_rules emits the local partial
        // condition itself.
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "1.1.1.2:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::HostUnreachable,
                    message: "host unreachable".into(),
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
        // As soon as one failing address shows a genuine path failure (a
        // timeout — a packet was sent and no answer came back), partial
        // connectivity is real and must still fire even if other failures on
        // the same destination are locally unreachable.
        let tcp = [
            tp("1.1.1.1:443", true),
            TcpObservation {
                destination: "[2001:db8::1]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::NetworkUnreachable,
                    message: "network unreachable".into(),
                }),
            },
            TcpObservation {
                destination: "[2001:db8::2]:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                }),
            },
        ];
        let out = diagnose(&input(&[], &tcp, &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::PartialConnectivity));
        // With more than one failing address the reachability rule still
        // claims High confidence — the local-unreachability addresses are also
        // genuinely unreachable, and at least one path failure is real.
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
            }),
        }];
        let out = diagnose(&input(&[], &tcp, &tls, &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::Tls));
    }

    #[test]
    fn http3_quic_path_failure_is_not_an_http_layer_error() {
        // An HTTP/3 probe whose QUIC handshake times out (e.g. a silent UDP
        // peer) is the QUIC path failing — `quic_rules`' verdict — not an
        // HTTP-layer error. It must not be double-counted as an Http
        // diagnosis while the healthy TCP+HTTPS path succeeds.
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
        // An HTTP/1.1 row whose TLS handshake stalled past the bound is a
        // `Timeout`, but its `tls handshake to ...` stage message keeps it
        // attributable to the TLS rule rather than double-counting it as an
        // HTTP-layer error on the embedded h1/h2 row.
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
        // System resolves A but fails AAAA; a configured resolver resolves
        // both. Comparing combined address sets used to call this resolver
        // disagreement and feed the filtering analysis. It is a partial
        // lookup failure, not contradictory answers.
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
                    kind: FailureKind::Dns,
                    message: "no AAAA records found for example.com".into(),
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
                    kind: FailureKind::Dns,
                    message: "no AAAA records found for example.com".into(),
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
        // An A-only host naturally has no AAAA records anywhere, but a
        // configured resolver timing out on AAAA is still a real resolver
        // failure and must not be suppressed as "host-wide NODATA".
        let custom = ResolverKind::Custom("10.0.0.53:53".parse().unwrap());
        let dns = [
            dns_ok("example.com", DnsRecordType::A, "1.1.1.1"),
            DnsObservation {
                hostname: "example.com".into(),
                resolver: ResolverKind::System,
                record_type: DnsRecordType::Aaaa,
                records: vec![],
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: FailureKind::Dns,
                    message: "no AAAA records found for example.com".into(),
                }),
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

        // A configured resolver's normal NODATA answer (no other resolver
        // returned records of that type) remains suppressed.
        let nodata_custom = [DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::Custom("10.0.0.53:53".parse().unwrap()),
            record_type: DnsRecordType::Aaaa,
            records: vec![],
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: FailureKind::Dns,
                message: "no AAAA records found for example.com".into(),
            }),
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
        // A single resolver returning both A and AAAA is answering normally,
        // not disagreeing with itself. Before this was fixed, the IPv4 set and
        // the IPv6 set were compared as separate "resolvers", flagging every
        // dual-stack hostname as disagreement and feeding a false filtering
        // signal.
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
        // A healthy dual-stack host whose IPv6 has no route (this machine's
        // exact condition): all IPv4 layers pass, IPv6 fails with
        // NetworkUnreachable at TCP/TLS/repeat. The single mundane cause must
        // not be read as "multiple independent filtering signals".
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
        // A single reset must NOT trigger a filtering conclusion.
        let tcp = [TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::ConnectionReset,
                message: "r".into(),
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
        // A configured DoH resolver failing while the system answer succeeds
        // is a real anomaly: the encrypted path the operator asked to verify
        // was not actually exercised.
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

        // The reverse situation — the system resolver cannot see an internal
        // name but the configured server resolves it — is normal split-horizon
        // DNS and must not be reported as a resolver outage.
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
        // An HTTP/3 observation can carry a certificate different from the
        // standalone TCP TLS probe (or be the only TLS evidence in a synthetic
        // input). The coverage rule must inspect both sources.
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
        // `diagnose <ip-literal> --reverse` on an address with no PTR record
        // reverse-resolves the literal to nothing (NXDOMAIN / no records), so
        // the DNS evidence stack holds only failed PTR observations with no
        // forward A/AAAA pair. An absent PTR is normal for many addresses, so
        // this must not be mistaken for "the hostname did not resolve" — no
        // HIGH Dns resolution-failure verdict, and `--strict` (keyed on HIGH)
        // stays unaffected.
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
            }),
        }];
        let out = diagnose(&input(&dns, &[], &[], &[], &[]));
        assert!(
            !categories(&out).contains(&DiagnosticCategory::Dns),
            "a failed PTR lookup is normal, not a resolution failure: {out:?}"
        );
        // A genuine forward A/AAAA failure still fires (regression guard).
        let out = diagnose(&input(&[dns_fail("example.com")], &[], &[], &[], &[]));
        assert!(categories(&out).contains(&DiagnosticCategory::Dns));
    }

    #[test]
    fn filtering_fires_with_multiple_signals_but_low_confidence() {
        // Resolver disagreement + address-specific reachability together are
        // consistent with possible filtering, but confidence must stay Low
        // (never High) and mundane causes must be listed.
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
        // The same flaky address can trip both the address-specific signal
        // (its single-shot path failure alongside another address's success)
        // and the repeat-flapping signal (2/3 in its own repeat). That is one
        // cause — the unreliable path — not two independent signals, so the
        // filtering verdict must not fire.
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
        // A 304 Not Modified is a cache-revalidation response with no redirect
        // target; it must not produce an "HTTP ... which redirected" verdict.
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
        // `diagnose` feeds both the TCP repeat and an HTTP repeat per
        // destination into `input.probes`; both can show flakiness for the
        // same address. One flaky destination yields one Intermittent verdict,
        // not a stacked pair of identical rows.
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
        // IPv4 = {one ok, one timeout}, IPv6 = {one ok}: the failing IPv4
        // address is a partial-connectivity event (the address-level rule
        // names it), not "IPv4 connectivity fails" — which must mean no
        // address of the family answered at all.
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
}
