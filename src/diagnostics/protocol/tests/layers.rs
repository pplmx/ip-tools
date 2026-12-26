use super::*;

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
fn consistency_does_not_misread_within_family_protocols_as_family_divergence() {
    let obs = [
        http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
        http("1.1.1.1:443", "HTTP/2", Some(404), None),
        http("[2606:4700::1]:443", "HTTP/1.1", Some(200), None),
    ];
    let mut out = Vec::new();
    http_consistency_rules(&input(&[], &obs, &[]), &mut out);
    assert!(
        out.iter().all(|d| d.rule != "http_address_family_divergence"),
        "a protocol present only in one family must not look like a family split: {out:?}"
    );
}

#[test]
fn consistency_skips_family_verdict_when_address_divergence_exists_within_a_family() {
    let obs = [
        http("1.1.1.1:443", "HTTP/1.1", Some(200), None),
        http("1.1.1.2:443", "HTTP/1.1", Some(503), None),
        http("[2606:4700::1]:443", "HTTP/1.1", Some(200), None),
    ];
    let mut out = Vec::new();
    http_consistency_rules(&input(&[], &obs, &[]), &mut out);
    assert!(
        out.iter().any(|d| d.rule == "http_address_divergence"),
        "within-family address divergence must still be reported: {out:?}"
    );
    assert!(
        out.iter().all(|d| d.rule != "http_address_family_divergence"),
        "ambiguous family status sets must not emit a family verdict: {out:?}"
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
        out.iter().any(|d| d.summary.contains("differs across")) || out.iter().any(|d| d.summary.contains("addresses")),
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
fn tls_layer_recognizes_failed_certificate_embedded_in_http_observation() {
    let failed_tls = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: false,
        version: None,
        cipher: None,
        alpn: None,
        certificate: Some(crate::model::CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: Some("2030-01-01T00:00:00Z".into()),
            sans: vec!["example.com".into()],
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::Certificate,
            message: "unknown issuer".into(),
            stage: None,
        }),
    };
    let mut http_obs = http("1.1.1.1:443", "HTTP/1.1", None, Some("certificate failed"));
    http_obs.failure = Some(ProbeError {
        kind: FailureKind::Certificate,
        message: "unknown issuer".into(),
        stage: None,
    });
    http_obs.tls = Some(failed_tls);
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
            tls: &[],
            http: &[http_obs],
            probes: &[],
        },
        &mut out,
    );
    assert!(
        out.iter().any(|d| d.category == DiagnosticCategory::Tls),
        "embedded failed TLS evidence must raise a TLS diagnosis: {out:?}"
    );
}

#[test]
fn http_layer_ignores_tcp_stage_failed_tls_evidence() {
    let failed_tls = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: false,
        version: None,
        cipher: None,
        alpn: None,
        certificate: None,
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::ConnectionRefused,
            message: "connection refused".into(),
            stage: Some(ProbeStage::Tcp),
        }),
    };
    let mut http_obs = http("1.1.1.1:443", "HTTP/1.1", None, Some("connection refused"));
    http_obs.failure = Some(ProbeError {
        kind: FailureKind::ConnectionRefused,
        message: "connection refused".into(),
        stage: Some(ProbeStage::Tcp),
    });
    http_obs.tls = Some(failed_tls);
    let tcp_fail = [TcpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        success: false,
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::ConnectionRefused,
            message: "connection refused".into(),
            stage: Some(ProbeStage::Tcp),
        }),
    }];
    let mut out = Vec::new();
    http_layer_rules(
        &DiagnosticInput {
            hostname: "example.com",
            dns: &[],
            tcp: &tcp_fail,
            tls: &[],
            http: &[http_obs],
            probes: &[],
        },
        &mut out,
    );
    assert!(
        !out.iter().any(|d| d.category == DiagnosticCategory::Http),
        "TCP-stage failure with embedded TLS data must not be an HTTP-layer error: {out:?}"
    );
}

#[test]
fn http_layer_ignores_local_io_failure() {
    let mut obs = http("1.1.1.1:443", "HTTP/1.1", Some(200), None);
    obs.failure = Some(ProbeError {
        kind: FailureKind::Io,
        message: "could not write response body".into(),
        stage: Some(ProbeStage::Http),
    });
    let mut out = Vec::new();
    http_layer_rules(&input(&[], &[obs], &[]), &mut out);
    assert!(
        out.is_empty(),
        "local I/O failure must not be an HTTP-layer diagnosis: {out:?}"
    );
}

#[test]
fn consistency_flags_differing_error_statuses() {
    let obs = [
        http("1.1.1.1:443", "HTTP/1.1", Some(403), None),
        http("1.1.1.1:443", "HTTP/2", Some(503), None),
    ];
    let mut out = Vec::new();
    http_consistency_rules(&input(&[], &obs, &[]), &mut out);
    let diagnosis = out
        .iter()
        .find(|d| d.rule == "http_protocol_divergence")
        .expect("distinct error statuses must be a protocol divergence");
    assert!(
        diagnosis
            .evidence
            .iter()
            .any(|e| e.detail.contains("403") && e.detail.contains("503")),
        "evidence must name both error statuses: {out:?}"
    );
}
