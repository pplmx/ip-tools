use super::*;

#[test]
fn render_probe_covers_full_stats_and_distribution() {
    let mut stats = LatencyStats::default();
    for v in [100u64, 200, 300, 400] {
        stats.push(v);
    }
    let result = ProbeResult {
        destination: "1.1.1.1:443".parse().unwrap(),
        attempts: 6,
        successes: 4,
        failures: 2,
        success_rate: 4.0 / 6.0,
        latency: stats.summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: vec![FailureCount {
            kind: FailureKind::Timeout,
            count: 2,
        }],
        status_counts: Vec::new(),
    };
    let no_latency = ProbeResult {
        destination: "2.2.2.2:443".parse().unwrap(),
        attempts: 2,
        successes: 0,
        failures: 2,
        success_rate: 0.0,
        latency: LatencyStats::default().summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: vec![],
        status_counts: Vec::new(),
    };
    let out = render_probe(&Style::plain(), &[result, no_latency]);
    assert!(out.contains("Repeated probes"));
    assert!(out.contains("attempts: 6"));
    assert!(out.contains("66.7%"));
    assert!(out.contains("p50:"));
    assert!(out.contains("p99:"));
    assert!(out.contains("jitter:"));
    assert!(out.contains("timeout: 2"));
    assert!(out.contains("0.0%"));
}

#[test]
fn render_dns_repeat_covers_success_latency_and_failures() {
    let mut stats = LatencyStats::default();
    for v in [10u64, 20, 30] {
        stats.push(v);
    }
    let ok = DnsRepeatResult {
        resolver: ResolverKind::Custom("9.9.9.9:53".parse().unwrap()),
        record_type: DnsRecordType::A,
        attempts: 4,
        successes: 3,
        failures: 1,
        success_rate: 3.0 / 4.0,
        latency: stats.summarize(),
        failure_counts: vec![FailureCount {
            kind: FailureKind::Dns,
            count: 1,
        }],
        ttl: Some(300),
    };
    let out = render_dns_repeat(&Style::plain(), "host.example", &[ok]);
    assert!(out.contains("Repeated DNS host.example"));
    assert!(out.contains("9.9.9.9:53 A"));
    assert!(out.contains("attempts: 4"));
    assert!(out.contains("success:  3 (75.0%)"));
    assert!(out.contains("failure:  1"));
    assert!(out.contains("dns: 1"));
    assert!(out.contains("ttl: 300 s"));
    assert!(out.contains("p50:"));
    assert!(
        out.contains("p90:"),
        "dns-repeat human view shows the p90 column:\n{out}"
    );
    assert!(out.contains("jitter:"));
}

#[test]
fn render_route_covers_hops_lost_and_empty() {
    let hops = [
        RouteHop {
            ttl: 1,
            addr: Some("192.0.2.1".parse().unwrap()),
            hostname: Some("r1.example.com".into()),
            rtt_ms: Some(3),
            lost: false,
        },
        RouteHop {
            ttl: 2,
            addr: Some("192.0.2.2".parse().unwrap()),
            hostname: None,
            rtt_ms: None,
            lost: true,
        },
        RouteHop {
            ttl: 3,
            addr: None,
            hostname: None,
            rtt_ms: None,
            lost: true,
        },
        RouteHop {
            ttl: 4,
            addr: Some("192.0.2.4".parse().unwrap()),
            hostname: None,
            rtt_ms: None,
            lost: false,
        },
    ];
    let out = render_route(&Style::plain(), &hops);
    assert!(out.contains("Traceroute"));
    assert!(out.contains("r1.example.com (192.0.2.1)"));
    assert!(out.contains("3 ms"));
    assert!(out.contains('*'));
    assert!(out.contains("192.0.2.4"));
}

#[test]
fn render_route_repeat_covers_answered_rate_and_path_change() {
    let mut stable = LatencyStats::default();
    stable.push(2);
    stable.push(4);
    let mut changed = LatencyStats::default();
    changed.push(9);
    let repeat = RouteRepeat {
        runs: 2,
        hops: vec![
            crate::RouteHopStats {
                ttl: 1,
                answered: 2,
                addrs: vec!["192.0.2.1".parse().unwrap()],
                hostname: Some("r1.example.com".into()),
                rtt: stable.summarize(),
                path_changed: false,
            },
            crate::RouteHopStats {
                ttl: 2,
                answered: 2,
                addrs: vec!["192.0.2.2".parse().unwrap(), "192.0.2.9".parse().unwrap()],
                hostname: None,
                rtt: changed.summarize(),
                path_changed: true,
            },
            crate::RouteHopStats {
                ttl: 3,
                answered: 0,
                addrs: Vec::new(),
                hostname: None,
                rtt: LatencyStats::default().summarize(),
                path_changed: false,
            },
        ],
    };
    let out = render_route_repeat(&Style::plain(), &repeat);
    assert!(out.contains("Traceroute (2 runs)"), "header missing: {out}");
    assert!(out.contains("r1.example.com (192.0.2.1)"), "host label missing: {out}");
    assert!(out.contains("2/2 answered"), "answered rate missing: {out}");
    assert!(out.contains("min 2 ms"), "min latency missing: {out}");
    assert!(out.contains("max 4 ms"), "max latency missing: {out}");
    assert!(out.contains("path changed"), "divergent hop must be flagged: {out}");
    assert!(out.contains("0/2 (lost)"), "fully-lost hop must render as lost: {out}");
    let answered_line = out.lines().find(|l| l.contains("2/2 answered")).expect("answered row");
    let lost_line = out.lines().find(|l| l.contains("(lost)")).expect("lost row");
    let answered_rate = answered_line.find("2/2 answered").expect("rate col in answered row");
    let lost_rate = lost_line.find("0/2").expect("rate col in lost row");
    assert_eq!(
        answered_rate, lost_rate,
        "the answer-rate columns must align across answered and lost rows:\n{out}"
    );
}

#[test]
fn render_diagnoses_covers_healthy_and_anomalous() {
    let healthy = Diagnosis {
        severity: Severity::Info,
        category: DiagnosticCategory::Healthy,
        rule: "healthy",
        confidence: Confidence::High,
        summary: "everything fine".into(),
        evidence: vec![Evidence {
            detail: "dns ok".into(),
        }],
        possible_causes: vec![],
    };
    let anomaly = Diagnosis {
        severity: Severity::High,
        category: DiagnosticCategory::TotalConnectivityLoss,
        rule: "total_connectivity_loss",
        confidence: Confidence::Medium,
        summary: "no tcp".into(),
        evidence: vec![Evidence {
            detail: "0/3 reachable".into(),
        }],
        possible_causes: vec!["server down".into(), "firewall".into()],
    };
    assert!(
        !render_diagnoses(&Style::plain(), std::slice::from_ref(&healthy)).contains("Anomalies:"),
        "healthy run must have no trailer"
    );
    let out = render_diagnoses(&Style::plain(), &[healthy, anomaly]);
    assert!(out.contains("Diagnosis"));
    assert!(out.contains("[INFO] healthy (HIGH confidence)"));
    assert!(out.contains("[HIGH] total_connectivity_loss (MEDIUM confidence)"));
    assert!(out.contains("Evidence:"));
    assert!(out.contains("Possible causes:"));
    assert!(out.contains("firewall"));
    assert!(out.contains("Anomalies: 1 (HIGH: 1)"), "verdict trailer missing: {out}");
}

#[test]
fn diagnoses_verdict_trailer_aggregates_severities_and_colors_high_red() {
    let mk = |severity, category| Diagnosis {
        severity,
        category,
        rule: "test_rule",
        confidence: Confidence::Low,
        summary: "s".into(),
        evidence: Vec::new(),
        possible_causes: Vec::new(),
    };
    let mixed = [
        mk(Severity::High, DiagnosticCategory::TotalConnectivityLoss),
        mk(Severity::Medium, DiagnosticCategory::Certificate),
        mk(Severity::Info, DiagnosticCategory::Healthy),
    ];
    let plain = render_diagnoses(&Style::plain(), &mixed);
    assert!(
        plain.contains("Anomalies: 2 (HIGH: 1, MEDIUM: 1)"),
        "severity aggregation missing: {plain}"
    );
    let colored = render_diagnoses(&Style::colored_for_tests(), &mixed);
    assert!(
        colored.contains("\x1b[31mAnomalies: 2 (HIGH: 1, MEDIUM: 1)\x1b[0m"),
        "trailer must be red when any High anomaly is present: {colored:?}"
    );
    let med = [mk(Severity::Medium, DiagnosticCategory::Certificate)];
    let colored_med = render_diagnoses(&Style::colored_for_tests(), &med);
    assert!(
        colored_med.contains("\x1b[33mAnomalies: 1 (MEDIUM: 1)\x1b[0m"),
        "trailer must be yellow without High: {colored_med:?}"
    );
}

#[test]
fn to_json_emits_valid_serializable_json() {
    #[derive(serde::Serialize)]
    struct Probe {
        dest: String,
        ok: bool,
    }
    let json = to_json(&Probe {
        dest: "1.1.1.1:443".into(),
        ok: true,
    })
    .expect("serializable probe");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["dest"], "1.1.1.1:443");
    assert_eq!(parsed["ok"], true);
    let empty: Vec<u64> = Vec::new();
    assert_eq!(to_json(&empty).expect("empty array serializes"), "[]");
}

#[test]
fn to_json_escapes_c1_and_bidi_controls_without_changing_values() {
    let value = serde_json::json!({
        "text": "a\u{202e}b\u{85}c",
        "nested": ["\u{2028}", "\u{1b}[31m", "emoji \u{1f600}"],
    });
    let json = to_json(&value).expect("serializable JSON");
    assert!(!json.contains('\u{202e}'), "raw bidi override leaked: {json:?}");
    assert!(!json.contains('\u{85}'), "raw C1 control leaked: {json:?}");
    assert!(!json.contains('\u{2028}'), "raw line separator leaked: {json:?}");
    assert!(json.contains("\\u202e"), "bidi escape expected: {json}");
    assert!(json.contains("\\u0085"), "C1 escape expected: {json}");
    let decoded: serde_json::Value = serde_json::from_str(&json).expect("escaped JSON stays valid");
    assert_eq!(decoded, value, "escaping must preserve the decoded JSON value");
}

#[test]
fn days_from_civil_inverts_known_dates() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 1, 1), 10_957);
    assert_eq!(days_from_civil(2000, 1, 2), 10_958);
    assert!(days_from_civil(2026, 7, 29) > days_from_civil(2026, 7, 1));
}

#[test]
fn days_until_measures_expiry_relative_to_today() {
    assert!(days_until_from_rfc3339("1970-01-01T00:00:00Z").is_some_and(|d| d < -1000));

    let now_days = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs()
            / 86_400,
    )
    .expect("days fit i64");
    let (y, m, d) = civil_from_days(now_days + 5);
    let rfc = format!("{y:04}-{m:02}-{d:02}T00:00:00Z");
    assert_eq!(days_until_from_rfc3339(&rfc), Some(5), "5 days out: {rfc}");

    assert_eq!(days_until_from_rfc3339("garbage"), None);
    assert_eq!(days_until_from_rfc3339("not-a-date"), None);
}

#[test]
fn render_cert_shows_serial_key_and_signature_metadata() {
    let cert = CertificateSummary {
        subject: "CN=example.com".into(),
        issuer: "CN=CA".into(),
        serial_number: Some("01:ab:cd".into()),
        signature_algorithm: Some("ecdsa-with-SHA384".into()),
        public_key_algorithm: Some("ECDSA".into()),
        public_key_bits: Some(384),
        not_before_utc: None,
        not_after_utc: None,
        sans: Vec::new(),
        ip_sans: Vec::new(),
    };
    let out = render_cert(Style::plain(), &cert);
    assert_eq!(
        out,
        "CN=example.com issued by CN=CA; serial 01:ab:cd; key ECDSA 384-bit; sig ecdsa-with-SHA384"
    );
    let escaped = CertificateSummary {
        serial_number: Some("01\u{1b}[31m".into()),
        ..cert
    };
    let out = render_cert(Style::plain(), &escaped);
    assert!(!out.contains('\u{1b}'), "serial must be escaped: {out:?}");
    assert!(out.contains("01\\x1b[31m"), "{out}");
}

#[test]
fn render_cert_annotates_expiry_lifetime() {
    let cert = |days: i64| CertificateSummary {
        subject: "CN=x".into(),
        issuer: "CN=y".into(),
        not_before_utc: Some("2026-01-01T00:00:00Z".into()),
        not_after_utc: Some(days_out_rfc3339(days)),
        sans: Vec::new(),
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    let far = render_cert(Style::plain(), &cert(400));
    assert!(!far.contains("expires in"), "far expiry has no annotation: {far}");
    assert!(!far.contains("expired"), "far expiry has no annotation: {far}");
    let near = render_cert(Style::plain(), &cert(5));
    assert!(near.contains("expires in 5 days"), "near expiry annotated: {near}");
    let today = render_cert(Style::plain(), &cert(0));
    assert!(today.contains("expires today"), "today expiry phrased clearly: {today}");
    let past = render_cert(Style::plain(), &cert(-3));
    assert!(past.contains("expired"), "expired annotated: {past}");
    let not_yet_valid = CertificateSummary {
        subject: "CN=x".into(),
        issuer: "CN=y".into(),
        not_before_utc: Some(rfc3339_relative(3600)),
        not_after_utc: None,
        sans: Vec::new(),
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    let future = render_cert(Style::plain(), &not_yet_valid);
    assert!(
        future.contains("(not yet valid)"),
        "future notBefore must be annotated: {future}"
    );
}

#[test]
fn rfc3339_in_past_compares_instants_not_calendar_days() {
    assert!(rfc3339_is_in_past("2000-01-01T00:00:00Z"));
    assert!(!rfc3339_is_in_past("2999-01-01T00:00:00Z"));
    assert!(!rfc3339_is_in_past("garbage"));
    assert!(!rfc3339_is_in_past("2026-99-99T99:99:99Z"));
    assert!(!rfc3339_is_in_past("2026-01-01T00:00:00"));
    assert_eq!(days_until_from_rfc3339("2026-01-01garbage"), None);
}

#[test]
fn render_cert_reads_a_passed_same_day_expiry_as_expired() {
    let cert = CertificateSummary {
        subject: "CN=x".into(),
        issuer: "CN=y".into(),
        not_before_utc: None,
        not_after_utc: Some(rfc3339_relative(-3600)),
        sans: Vec::new(),
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    let plain = render_cert(Style::plain(), &cert);
    assert!(
        plain.contains(" (expired)"),
        "passed same-day expiry reads expired: {plain}"
    );
    assert!(!plain.contains("expires today"), "not phrased as future: {plain}");
    let colored = render_cert(colored(), &cert);
    assert!(
        colored.contains("\x1b[31m (expired)\x1b[0m"),
        "colored annotation is red when expired: {colored:?}"
    );
}

#[test]
fn render_cert_shows_subject_alternative_names() {
    let with_sans = CertificateSummary {
        subject: "CN=example.com".into(),
        issuer: "CN=CA".into(),
        not_before_utc: None,
        not_after_utc: None,
        sans: vec!["example.com".into(), "127.0.0.1".into()],
        ip_sans: vec!["127.0.0.1".into()],
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    let out = render_cert(Style::plain(), &with_sans);
    assert!(
        out.contains("; sans: example.com, 127.0.0.1"),
        "SANs should be rendered: {out}"
    );

    let none = CertificateSummary {
        subject: "CN=x".into(),
        issuer: "CN=y".into(),
        not_before_utc: None,
        not_after_utc: None,
        sans: Vec::new(),
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    assert_eq!(render_cert(Style::plain(), &none), "CN=x issued by CN=y");
}

#[test]
fn certificate_summary_coverage_keeps_san_types_distinct() {
    let mut summary = CertificateSummary {
        subject: "CN=example.com".into(),
        issuer: "CN=CA".into(),
        not_before_utc: None,
        not_after_utc: None,
        sans: vec!["127.0.0.1".into(), "example.com".into()],
        ip_sans: Vec::new(),
        serial_number: None,
        signature_algorithm: None,
        public_key_algorithm: None,
        public_key_bits: None,
    };
    assert!(
        !summary.covers_hostname("127.0.0.1"),
        "a DNS SAN that looks like an IP literal must not cover an IP SNI"
    );
    assert!(summary.covers_hostname("example.com"));
    summary.ip_sans.push("127.0.0.1".into());
    assert!(summary.covers_hostname("127.0.0.1"));
    assert!(summary.covers_hostname("[127.0.0.1]"));
}

#[test]
fn render_tls_failure_keeps_captured_certificate_evidence() {
    let rejected = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: false,
        version: None,
        cipher: None,
        alpn: None,
        certificate: Some(CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: vec!["other.example".into()],
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::Certificate,
            message: "certificate verify failed".into(),
            stage: None,
        }),
    };
    let out = render_tls(&Style::plain(), std::slice::from_ref(&rejected));
    assert!(out.contains("cert :"), "captured certificate must render: {out}");
    assert!(out.contains("CN=example.com"), "subject must render: {out}");
    assert!(
        out.contains("covers example.com: no"),
        "coverage verdict must render: {out}"
    );
    assert!(
        out.contains("certificate verify failed"),
        "failure must still render: {out}"
    );
}

#[test]
fn render_tls_reports_cert_hostname_coverage_verdict() {
    let covered = TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: Some("TLS_AES_128_GCM_SHA256".into()),
        alpn: None,
        certificate: Some(CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: vec!["example.com".into(), "127.0.0.1".into()],
            ip_sans: vec!["127.0.0.1".into()],
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: Some(7),
        failure: None,
    };
    assert!(render_tls(&Style::plain(), std::slice::from_ref(&covered)).contains("covers example.com: yes"));

    let mut mismatch = covered;
    mismatch.sni = "attacker.example".into();
    assert!(render_tls(&Style::plain(), std::slice::from_ref(&mismatch)).contains("covers attacker.example: no"));
}
