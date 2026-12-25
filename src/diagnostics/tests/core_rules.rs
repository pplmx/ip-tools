use super::*;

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
