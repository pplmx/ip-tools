use super::*;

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
    assert!(
        !categories(&out).contains(&DiagnosticCategory::Unknown),
        "system split-horizon miss must not fall through to an Unknown anomaly: {out:?}"
    );
    assert!(
        out.iter().any(|d| d.rule == "healthy"),
        "an explicit resolver answer must keep the target Healthy: {out:?}"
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
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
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
