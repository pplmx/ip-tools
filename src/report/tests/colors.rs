use super::*;

#[test]
fn colored_renderers_inject_ansi_for_verdicts_and_status_classes() {
    let colored = colored();
    let plain = Style::plain();

    let tcp = [TcpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        success: true,
        latency_ms: Some(12),
        failure: None,
    }];
    let out = render_tcp(&colored, &tcp);
    assert!(out.contains("\x1b[32mPASS"), "PASS should be green: {out:?}");
    let plain_out = render_tcp(&plain, &tcp);
    assert!(
        !plain_out.contains('\u{1b}'),
        "plain must have no escapes: {plain_out:?}"
    );
    assert!(plain_out.contains("PASS      12 ms"), "PASS line shape: {plain_out:?}");
    let fails = [TcpObservation {
        destination: "2.2.2.2:443".parse().unwrap(),
        success: false,
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::ConnectionRefused,
            message: "refused".into(),
            stage: None,
        }),
    }];
    assert!(render_tcp(&colored, &fails).contains("\x1b[31m"));

    assert_eq!(render_status(colored, 200), "\x1b[32m200\x1b[0m");
    assert_eq!(render_status(colored, 302), "\x1b[33m302\x1b[0m");
    assert_eq!(render_status(colored, 503), "\x1b[31m503\x1b[0m");
    assert_eq!(render_status(plain, 200), "200");

    assert_eq!(render_severity_badge(colored, Severity::High), "\x1b[31mHIGH\x1b[0m");
    assert_eq!(
        render_severity_badge(colored, Severity::Medium),
        "\x1b[33mMEDIUM\x1b[0m"
    );
    assert_eq!(render_severity_badge(colored, Severity::Info), "\x1b[36mINFO\x1b[0m");
    assert_eq!(render_severity_badge(colored, Severity::Low), "LOW");
}

#[test]
fn unmeasured_latency_renders_dash_not_fabricated_zero() {
    let tcp = [TcpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        success: true,
        latency_ms: None,
        failure: None,
    }];
    let out = render_tcp(&Style::plain(), &tcp);
    assert!(out.contains("PASS      -"), "unmeasured PASS shows '-' not 0 ms: {out}");
    assert!(!out.contains("0 ms"), "no fabricated 0 ms: {out}");

    let tls = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: None,
        alpn: None,
        certificate: None,
        latency_ms: None,
        failure: None,
    };
    let tlso = render_tls(&Style::plain(), &[tls]);
    assert!(tlso.contains("latency: -"), "TLS latency is '-' not 0 ms: {tlso}");

    let http = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: None,
        headers: Vec::new(),
        body_bytes: None,
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: None,
        failure: None,
    };
    let hout = render_http(&Style::plain(), &[http]);
    assert!(hout.contains("latency: -"), "HTTP latency is '-' not 0 ms: {hout}");
}

#[test]
fn long_host_widens_column_so_status_aligns() {
    let short = [TcpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        success: true,
        latency_ms: Some(5),
        failure: None,
    }];
    let short_out = render_tcp(&Style::plain(), &short);
    assert!(
        short_out.contains("PASS      5 ms"),
        "short stays 24-wide: {short_out:?}"
    );

    let long = [
        TcpObservation {
            destination: "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443".parse().unwrap(),
            success: true,
            latency_ms: Some(5),
            failure: None,
        },
        TcpObservation {
            destination: "[2001:db8::1]:443".parse().unwrap(),
            success: true,
            latency_ms: Some(6),
            failure: None,
        },
    ];
    let long_out = render_tcp(&Style::plain(), &long);
    let col = |line: &str| line.find("PASS").expect("row has PASS");
    let mut lines = long_out.lines().filter(|l| l.contains("PASS"));
    let first = lines.next().expect("first PASS row");
    let second = lines.next().expect("second PASS row");
    assert_eq!(
        col(first),
        col(second),
        "PASS column must align under a long host:\n{long_out}"
    );
    assert_ne!(short_out, long_out);
}

#[test]
fn colored_render_equals_plain_after_stripping_escape_bytes() {
    let colored = colored();
    let plain = Style::plain();

    let tcp = [TcpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        success: true,
        latency_ms: Some(12),
        failure: None,
    }];
    let colored_tcp = render_tcp(&colored, &tcp);
    let plain_tcp = render_tcp(&plain, &tcp);
    assert_eq!(
        strip_sgr(&colored_tcp),
        plain_tcp,
        "TCP columns stable: {colored_tcp:?}"
    );

    let tcp_fail = [TcpObservation {
        destination: "2.2.2.2:443".parse().unwrap(),
        success: false,
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::ConnectionRefused,
            message: "refused".into(),
            stage: None,
        }),
    }];
    let colored_fail = render_tcp(&colored, &tcp_fail);
    let plain_fail = render_tcp(&plain, &tcp_fail);
    assert_eq!(
        strip_sgr(&colored_fail),
        plain_fail,
        "fail pad stable: {colored_fail:?}"
    );

    let http = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/2".into()),
        status: Some(503),
        location: None,
        headers: Vec::new(),
        body_bytes: None,
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: Some(9),
        failure: None,
    };
    let colored_http = render_http(&colored, std::slice::from_ref(&http));
    let plain_http = render_http(&plain, &[http]);
    assert_eq!(
        strip_sgr(&colored_http),
        plain_http,
        "HTTP columns stable: {colored_http:?}"
    );
}

fn strip_sgr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next(); // consume '['
            for inner in chars.by_ref() {
                if ('@'..='~').contains(&inner) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn colored_marks_route_losses_expiry_and_cert_coverage() {
    let colored = colored();

    let hops = [RouteHop {
        ttl: 2,
        addr: None,
        hostname: None,
        rtt_ms: None,
        lost: true,
    }];
    assert!(render_route(&colored, &hops).contains("\x1b[31m*\x1b[0m"));

    let repeat = RouteRepeat {
        runs: 2,
        hops: vec![
            crate::RouteHopStats {
                ttl: 1,
                answered: 0,
                addrs: Vec::new(),
                hostname: None,
                rtt: LatencyStats::default().summarize(),
                path_changed: false,
            },
            crate::RouteHopStats {
                ttl: 2,
                answered: 2,
                addrs: vec!["192.0.2.2".parse().unwrap()],
                hostname: None,
                rtt: LatencyStats::default().summarize(),
                path_changed: true,
            },
        ],
    };
    let out = render_route_repeat(&colored, &repeat);
    assert!(out.contains("\x1b[31m*\x1b[0m"), "lost-hop star red: {out:?}");
    assert!(out.contains("\x1b[31m2 (lost)\x1b[0m"), "lost marker red: {out:?}");
    assert!(
        out.contains("\x1b[33mpath changed\x1b[0m"),
        "path change yellow: {out:?}"
    );

    let expired = CertificateSummary {
        subject: "CN=x".into(),
        issuer: "CN=y".into(),
        not_before_utc: None,
        not_after_utc: Some(days_out_rfc3339(-3)),
        sans: Vec::new(),
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    assert!(render_cert(colored, &expired).contains("\x1b[31m (expired)\x1b[0m"));
    let near = CertificateSummary {
        not_after_utc: Some(days_out_rfc3339(5)),
        ..expired
    };
    assert!(render_cert(colored, &near).contains("\x1b[33m (expires in 5 days)\x1b[0m"));

    let tls_no = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "attacker.example".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: Some("x".into()),
        alpn: None,
        certificate: Some(CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=y".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: vec!["example.com".into()],
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: Some(1),
        failure: None,
    };
    assert!(render_tls(&colored, std::slice::from_ref(&tls_no)).contains("\x1b[31mno\x1b[0m"));
    assert!(render_tls(&colored, std::slice::from_ref(&tls_no)).contains("covers attacker.example: \x1b[31mno\x1b[0m"));
}

#[test]
fn render_cert_escapes_server_controlled_control_characters() {
    let cert = CertificateSummary {
        subject: "CN=evil\x1b[31m\nOK".into(),
        issuer: "CN=ca\r\x07".into(),
        not_before_utc: None,
        not_after_utc: None,
        sans: vec!["ok.example\x1b[0m".into()],
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    let out = render_cert(Style::plain(), &cert);
    assert!(!out.contains('\x1b'), "raw ESC must not reach the terminal: {out:?}");
    assert!(!out.contains('\n'), "newline must not split the row: {out:?}");
    assert!(out.contains("\\x1b"), "ESC must render visibly escaped: {out:?}");
    assert!(out.contains("\\n"), "newline must render visibly escaped: {out:?}");
}

#[test]
fn render_diagnoses_escapes_server_controlled_evidence() {
    let diagnosis = Diagnosis {
        severity: Severity::Medium,
        category: DiagnosticCategory::Certificate,
        rule: "certificate_expired",
        confidence: Confidence::Medium,
        summary: "bad cert\x1b[31m".into(),
        evidence: vec![Evidence {
            detail: "subject CN=x\nCN=y".into(),
        }],
        possible_causes: vec!["cause\x1b[0m".into()],
    };
    let out = render_diagnoses(&Style::plain(), &[diagnosis]);
    assert!(!out.contains('\x1b'), "raw ESC must not reach the terminal: {out:?}");
    assert!(
        out.contains("bad cert\\x1b[31m") && out.contains("CN=x\\nCN=y"),
        "diagnosis text must be escaped: {out:?}"
    );
}

#[test]
fn escape_control_chars_neutralizes_terminal_control_characters() {
    assert_eq!(escape_control_chars("ok"), "ok");
    assert_eq!(escape_control_chars("\x1b[31mFAIL\x1b[0m"), "\\x1b[31mFAIL\\x1b[0m");
    assert_eq!(escape_control_chars("line1\nline2"), "line1\\nline2");
    assert_eq!(escape_control_chars("a\tb"), "a\\tb");
    assert_eq!(escape_control_chars("nul\x00byte"), "nul\\x00byte");
}
