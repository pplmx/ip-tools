use super::*;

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
fn unclassified_failure_is_reported_alongside_a_specific_diagnosis() {
    let tcp = [tp("192.0.2.1:443", true)];
    let http = [
        http_obs("192.0.2.1:443", "HTTP/1.1", Some(500), None),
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
    assert!(
        out.iter().any(|d| d.rule == "http_layer_failure"),
        "HTTP 500 should still produce its specific diagnosis: {out:?}"
    );
    let unknown = out
        .iter()
        .find(|d| d.rule == "unknown_unclassified_failure")
        .expect("the uncovered HTTP/3 failure must not be dropped");
    let details = unknown
        .evidence
        .iter()
        .map(|e| e.detail.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        details.contains("HTTP/3") && details.contains("192.0.2.1:443") && details.contains("other"),
        "unclassified evidence must name the uncovered failure: {details}"
    );
    assert!(
        !details.contains("HTTP/1.1"),
        "the covered HTTP 500 failure must not be duplicated as unclassified: {details}"
    );
}

#[test]
fn ptr_only_dns_observation_does_not_raise_healthy_confidence() {
    let dns = [DnsObservation {
        hostname: "example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Ptr,
        records: vec![DnsRecord::Ptr("host.example.com".into())],
        ttl: Some(60),
        latency_ms: Some(5),
        error: None,
    }];
    let tcp = [tp("192.0.2.1:443", true)];
    let out = diagnose(&input(&dns, &tcp, &[], &[], &[]));
    let healthy = out.iter().find(|d| d.rule == "healthy").expect("healthy diagnosis");
    assert_eq!(
        healthy.confidence,
        Confidence::Low,
        "an optional PTR lookup must not count as a second healthy protocol layer: {out:?}"
    );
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
