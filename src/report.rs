//! Human and JSON rendering of observations. Human renderers color only via
//! [`crate::style::Style`]; JSON carries the complete serde model.

mod diagnose;
mod dns;
mod http;
mod probe;
mod route;
mod tcp;
mod tls;

pub use crate::cert::cert_covers_hostname;
pub use diagnose::render_diagnoses;
pub use dns::{render_dns, render_dns_repeat};
pub use http::{render_http, render_http_plain};
pub use probe::render_probe;
pub use route::{render_route, render_route_repeat};
pub use tcp::render_tcp;
pub use tls::render_tls;

#[cfg(test)]
pub(crate) use crate::text::escape_control_chars;
#[cfg(test)]
pub(crate) use crate::time::{
    civil_from_days, days_from_civil, days_until_from_rfc3339, rfc3339_is_in_past, rfc3339_relative,
};
#[cfg(test)]
pub(crate) use diagnose::render_severity_badge;
#[cfg(test)]
pub(crate) use http::render_status;
#[cfg(test)]
pub(crate) use tls::render_cert;

/// Whether the presented SNI/host differs from the destination IP.
pub(super) fn presented_name_differs(presented: &str, destination: std::net::SocketAddr) -> bool {
    let trimmed = crate::target::strip_host_brackets(presented);
    trimmed
        .parse::<std::net::IpAddr>()
        .map_or(!trimmed.is_empty(), |ip| ip != destination.ip())
}

/// Render a latency as `N ms`, or `-` when unmeasured.
pub(super) fn ms_or_dash(ms: Option<u64>) -> String {
    ms.map_or_else(|| "-".to_string(), |n| format!("{n} ms"))
}

/// Serialize a serde value as pretty JSON.
///
/// # Errors
///
/// Returns the serializer error.
pub fn to_json<T: serde::Serialize>(value: &T) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CertificateSummary, Confidence, Diagnosis, DiagnosticCategory, DnsObservation, DnsRecord, DnsRecordType,
        DnsRepeatResult, Evidence, FailureCount, FailureKind, HttpObservation, LatencyStats, ProbeError, ProbeResult,
        ResolverKind, Severity, TcpObservation, TlsObservation,
    };
    use crate::style::Style;
    use crate::{RouteHop, RouteRepeat};

    fn dns_obs(
        resolver: ResolverKind,
        rt: DnsRecordType,
        addrs: &[&str],
        ms: Option<u64>,
        error: Option<&str>,
    ) -> DnsObservation {
        DnsObservation {
            hostname: "example.com".into(),
            resolver,
            record_type: rt,
            ttl: Some(60),
            records: addrs
                .iter()
                .map(|a| match a.parse::<std::net::IpAddr>().unwrap() {
                    std::net::IpAddr::V4(v) => DnsRecord::A(v),
                    std::net::IpAddr::V6(v) => DnsRecord::Aaaa(v),
                })
                .collect(),
            latency_ms: ms,
            error: error.map(|m| ProbeError {
                kind: FailureKind::Dns,
                message: m.into(),
                stage: None,
            }),
        }
    }

    fn tls(cert: bool) -> TlsObservation {
        TlsObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: cert,
            version: cert.then(|| "TLSv1.3".into()),
            cipher: cert.then(|| "TLS_AES_128_GCM_SHA256".into()),
            alpn: cert.then(|| "h2".into()),
            certificate: cert.then(|| CertificateSummary {
                subject: "CN=example.com".into(),
                issuer: "CN=issuer".into(),
                not_before_utc: Some("2026-01-01T00:00:00Z".into()),
                not_after_utc: Some("2027-01-01T00:00:00Z".into()),
                sans: vec!["example.com".into(), "www.example.com".into()],
            }),
            latency_ms: cert.then_some(42),
            failure: (!cert).then(|| ProbeError {
                kind: FailureKind::TlsHandshake,
                message: "handshake failed".into(),
                stage: None,
            }),
        }
    }

    #[test]
    fn render_dns_covers_success_and_failure() {
        let obs = [
            dns_obs(
                ResolverKind::System,
                DnsRecordType::A,
                &["1.1.1.1", "8.8.8.8"],
                Some(5),
                None,
            ),
            dns_obs(
                ResolverKind::Custom("9.9.9.9:53".parse().unwrap()),
                DnsRecordType::Aaaa,
                &[],
                Some(7),
                None,
            ),
            dns_obs(ResolverKind::System, DnsRecordType::Aaaa, &[], None, Some("no answer")),
        ];
        let out = render_dns(&Style::plain(), "example.com", &obs);
        assert!(out.contains("DNS example.com"));
        assert!(out.contains("system"));
        assert!(out.contains("1.1.1.1"));
        assert!(out.contains("8.8.8.8"));
        assert!(out.contains("9.9.9.9:53"));
        assert!(out.contains('A'));
        assert!(out.contains("AAAA"));
        assert!(out.contains("no answer"));
    }

    #[test]
    fn render_dns_handles_empty_and_no_records() {
        let obs = [dns_obs(ResolverKind::System, DnsRecordType::A, &[], None, None)];
        assert!(render_dns(&Style::plain(), "example.com", &obs).contains("no records"));
        assert!(render_dns(&Style::plain(), "example.com", &[]).contains("DNS example.com"));
    }

    #[test]
    fn render_dns_keeps_every_observation_not_just_the_first_per_resolver() {
        let ptr = |addr: &str, target: &str| DnsObservation {
            hostname: addr.to_string(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Ptr,
            records: vec![DnsRecord::Ptr(target.to_string())],
            ttl: Some(60),
            latency_ms: Some(2),
            error: None,
        };
        let obs = [ptr("192.0.2.1", "one.example"), ptr("192.0.2.2", "two.example")];
        let out = render_dns(&Style::plain(), "example.com", &obs);
        assert!(
            out.contains("192.0.2.1 :: one.example"),
            "the first reverse row must carry its address label: {out}"
        );
        assert!(
            out.contains("192.0.2.2 :: two.example"),
            "the second reverse row must not be dropped: {out}"
        );
    }

    #[test]
    fn render_dns_treats_zero_padded_ipv6_header_and_canonical_observation_as_same() {
        let ptr = DnsObservation {
            hostname: "2001:db8::1".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Ptr,
            records: vec![DnsRecord::Ptr("host.example".into())],
            ttl: Some(60),
            latency_ms: Some(2),
            error: None,
        };
        let out = render_dns(&Style::plain(), "[2001:0db8::1]", &[ptr]);
        assert!(
            !out.contains("2001:db8::1 :: "),
            "canonical reverse address must not be repeated as a label: {out}"
        );
        assert!(out.contains("PTR : host.example"), "{out}");
    }

    #[test]
    fn render_dns_does_not_double_name_a_bracketed_ipv6_literal() {
        let ptr = |addr: &str, target: &str| DnsObservation {
            hostname: addr.to_string(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Ptr,
            records: vec![DnsRecord::Ptr(target.to_string())],
            ttl: Some(60),
            latency_ms: Some(2),
            error: None,
        };
        let out = render_dns(&Style::plain(), "[::1]", &[ptr("::1", "localhost")]);
        assert!(
            !out.contains("::1 :: "),
            "the bracketed header and the bare-IP observation are the same address, no label: {out}"
        );
        assert!(out.contains("PTR : localhost"), "the record must render plainly: {out}");

        let out = render_dns(&Style::plain(), "::1", &[ptr("[::1]", "localhost")]);
        assert!(!out.contains("[::1] ::"), "no label either way: {out}");

        let out = render_dns(&Style::plain(), "[::1]", &[ptr("::1", "localhost")]);
        let mixed = render_dns(&Style::plain(), "[::1]", &[ptr("192.0.2.9", "other.example")]);
        assert!(
            mixed.contains("192.0.2.9 :: other.example"),
            "a different address must still be labelled: {mixed}"
        );
        assert!(!out.contains("::1 :: "), "same-address must stay unlabelled: {out}");
    }

    #[test]
    fn render_dns_shows_non_address_record_types() {
        let mx = DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Mx,
            ttl: Some(60),
            records: vec![DnsRecord::Mx {
                preference: 10,
                exchange: "mail.example.com".into(),
            }],
            latency_ms: Some(4),
            error: None,
        };
        let txt = DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Txt,
            ttl: Some(60),
            records: vec![DnsRecord::Txt("v=spf1 include:spf.example ~all".into())],
            latency_ms: Some(4),
            error: None,
        };
        let out = render_dns(&Style::plain(), "example.com", &[mx, txt]);
        assert!(out.contains("MX"), "MX row missing: {out}");
        assert!(out.contains("10 mail.example.com"), "MX record missing: {out}");
        assert!(out.contains("TXT"), "TXT row missing: {out}");
        assert!(
            out.contains("\"v=spf1 include:spf.example ~all\""),
            "TXT record missing: {out}"
        );
    }

    #[test]
    fn render_dns_shows_caa_and_srv() {
        let caa = DnsObservation {
            hostname: "example.com".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Caa,
            ttl: Some(60),
            records: vec![DnsRecord::Caa {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            }],
            latency_ms: Some(4),
            error: None,
        };
        let srv = DnsObservation {
            hostname: "_sip._tcp.example.com".into(),
            resolver: ResolverKind::System,
            record_type: DnsRecordType::Srv,
            ttl: Some(60),
            records: vec![DnsRecord::Srv {
                priority: 1,
                weight: 2,
                port: 5060,
                target: "sip.example.com".into(),
            }],
            latency_ms: Some(4),
            error: None,
        };
        let out = render_dns(&Style::plain(), "example.com", &[caa, srv]);
        assert!(out.contains("CAA"), "CAA row missing: {out}");
        assert!(out.contains("0 issue letsencrypt.org"), "CAA record missing: {out}");
        assert!(out.contains("SRV"), "SRV row missing: {out}");
        assert!(out.contains("1 2 5060 sip.example.com"), "SRV record missing: {out}");
    }

    #[test]
    fn render_tcp_covers_pass_fail_and_kinds() {
        let obs = [
            TcpObservation {
                destination: "1.1.1.1:443".parse().unwrap(),
                success: true,
                latency_ms: Some(12),
                failure: None,
            },
            TcpObservation {
                destination: "2.2.2.2:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::ConnectionRefused,
                    message: "refused".into(),
                    stage: None,
                }),
            },
            TcpObservation {
                destination: "3.3.3.3:443".parse().unwrap(),
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind: FailureKind::Timeout,
                    message: "timed out".into(),
                    stage: None,
                }),
            },
        ];
        let out = render_tcp(&Style::plain(), &obs);
        assert!(out.contains("TCP connect"));
        assert!(out.contains("PASS"));
        assert!(out.contains("12 ms"));
        assert!(out.contains("connection refused"));
        assert!(out.contains("timeout"));
        let bare = [TcpObservation {
            destination: "4.4.4.4:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: None,
        }];
        assert!(render_tcp(&Style::plain(), &bare).contains("failed"));
    }

    #[test]
    fn render_tls_covers_success_and_failure() {
        let out = render_tls(&Style::plain(), &[tls(true), tls(false)]);
        assert!(out.contains("TLS handshake"));
        assert!(out.contains("TLSv1.3"));
        assert!(out.contains("cipher: TLS_AES_128_GCM_SHA256"));
        assert!(out.contains("ALPN: h2"));
        assert!(out.contains("cert :"));
        assert!(out.contains("CN=example.com"));
        assert!(out.contains("issued by"));
        assert!(out.contains("handshake failed"));
        let no_validity = render_cert(
            Style::plain(),
            &CertificateSummary {
                subject: "CN=x".into(),
                issuer: "CN=y".into(),
                not_before_utc: None,
                not_after_utc: None,
                sans: Vec::new(),
            },
        );
        assert_eq!(no_validity, "CN=x issued by CN=y");
        assert!(out.contains("latency: 42 ms"));
    }

    #[test]
    fn render_http_covers_success_redirect_and_failure() {
        let ok = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: Some(tls(true)),
            protocol: Some("HTTP/2".into()),
            status: Some(200),
            location: Some("https://example.com/login".into()),
            headers: Vec::new(),
            body_bytes: Some(1234),
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(30),
            failure: None,
        };
        let err = HttpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/2".into()),
            status: None,
            location: None,
            headers: Vec::new(),
            body_bytes: None,
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Http,
                message: "request failed".into(),
                stage: None,
            }),
        };
        let no_status = HttpObservation {
            destination: "3.3.3.3:443".parse().unwrap(),
            host: "example.com".into(),
            method: "HEAD".into(),
            path: "/".into(),
            tls: None,
            protocol: None,
            status: None,
            location: None,
            headers: Vec::new(),
            body_bytes: None,
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: Some(1),
            failure: None,
        };
        let truncated = HttpObservation {
            destination: "4.4.4.4:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: None,
            status: Some(301),
            location: None,
            headers: Vec::new(),
            body_bytes: None,
            body_capped: false,
            body_snippet: None,
            ttfb_ms: None,
            latency_ms: None,
            failure: None,
        };
        let out = render_http(&Style::plain(), &[ok, err, no_status, truncated]);
        assert!(out.contains("example.com"));
        assert!(out.contains("HTTP/2"));
        assert!(out.contains("200"));
        assert!(out.contains("redirect: https://example.com/login"));
        assert!(out.contains("body: 1234 bytes"));
        assert!(
            out.contains("cert : CN=example.com"),
            "http report must show the cert: {out}"
        );
        assert!(
            out.contains("covers example.com: yes"),
            "http report must show a covers verdict: {out}"
        );
        assert!(out.contains("request failed"));
        assert!(out.contains("HTTP/2 http"), "failure row must name the protocol: {out}");
        assert!(out.contains("no status"));
        assert!(out.contains("HTTP/1.1"));
        assert!(out.contains("301"));
        assert!(out.contains("body: incomplete"), "stalled body must be visible: {out}");
    }

    #[test]
    fn render_http_labels_a_cleartext_block_http() {
        let plain = HttpObservation {
            destination: "192.0.2.1:80".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: Some(2),
            body_capped: false,
            body_snippet: Some("ok".into()),
            ttfb_ms: None,
            latency_ms: Some(10),
            failure: None,
        };
        let out = render_http_plain(&Style::plain(), std::slice::from_ref(&plain));
        assert!(
            out.starts_with("HTTP\n"),
            "a cleartext block must be labelled HTTP, not HTTPS: {out}"
        );
        let with_tls = HttpObservation {
            tls: Some(crate::model::TlsObservation {
                destination: "192.0.2.1:443".parse().unwrap(),
                sni: "example.com".into(),
                success: true,
                version: Some("TLSv1.3".into()),
                cipher: Some("AES_256_GCM".into()),
                alpn: Some("h2".into()),
                certificate: None,
                latency_ms: Some(5),
                failure: None,
            }),
            ..plain
        };
        assert!(
            render_http(&Style::plain(), std::slice::from_ref(&with_tls)).starts_with("HTTPS\n"),
            "a TLS block keeps the HTTPS label"
        );
        let failed_tls = HttpObservation {
            tls: None,
            failure: Some(crate::model::ProbeError {
                kind: crate::model::FailureKind::TlsHandshake,
                message: "tls handshake eof".into(),
                stage: None,
            }),
            ..with_tls
        };
        assert!(
            render_http(&Style::plain(), std::slice::from_ref(&failed_tls)).starts_with("HTTPS\n"),
            "a TLS run with a failed handshake must keep the HTTPS label"
        );
    }

    #[test]
    fn render_http_keeps_retained_evidence_on_failed_observation() {
        let failed = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: Some(tls(true)),
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: Some("https://example.com/next".into()),
            headers: vec![("server".into(), "fixture".into())],
            body_bytes: None,
            body_capped: false,
            body_snippet: Some("abc…".into()),
            ttfb_ms: Some(12),
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Http,
                message: "body reset".into(),
                stage: None,
            }),
        };
        let out = render_http(&Style::plain(), &[failed]);
        assert!(out.contains("HTTP/1.1 http (body reset)"), "{out}");
        assert!(out.contains("HTTP/1.1 200"), "retained status missing: {out}");
        assert!(out.contains("redirect: https://example.com/next"), "{out}");
        assert!(out.contains("TLS: TLSv1.3"), "retained TLS missing: {out}");
        assert!(out.contains("cert : CN=example.com"), "retained cert missing: {out}");
        assert!(
            out.contains("covers example.com: yes"),
            "retained coverage missing: {out}"
        );
        assert!(out.contains("server: fixture"), "retained headers missing: {out}");
        assert!(out.contains("body: incomplete"), "incomplete body missing: {out}");
        assert!(out.contains("body content: abc…"), "retained snippet missing: {out}");
        assert!(out.contains("ttfb:    12 ms"), "retained TTFB missing: {out}");
        assert!(
            !out.contains("latency:"),
            "absent success latency should not print a dash on a failed row: {out}"
        );
    }

    #[test]
    fn render_http_shows_body_content_snippet() {
        let ok = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: Some(2),
            body_capped: false,
            body_snippet: Some("ok".into()),
            ttfb_ms: None,
            latency_ms: Some(10),
            failure: None,
        };
        let out = render_http(&Style::plain(), &[ok]);
        assert!(
            out.contains("body content: ok"),
            "small body snippet must be visible: {out}"
        );

        let truncated = HttpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: Some(2048),
            body_capped: false,
            body_snippet: Some("xxxx…".into()),
            ttfb_ms: None,
            latency_ms: Some(10),
            failure: None,
        };
        let out = render_http(&Style::plain(), &[truncated]);
        assert!(
            out.contains("body content: xxxx…"),
            "truncated snippet with … must be visible: {out}"
        );
    }

    #[test]
    fn render_http_marks_a_capped_body_as_not_the_true_size() {
        let capped = HttpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            host: "example.com".into(),
            method: "GET".into(),
            path: "/".into(),
            tls: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(200),
            location: None,
            headers: Vec::new(),
            body_bytes: Some(1024 * 1024),
            body_capped: true,
            body_snippet: Some("0000…".into()),
            ttfb_ms: None,
            latency_ms: Some(10),
            failure: None,
        };
        let out = render_http(&Style::plain(), std::slice::from_ref(&capped));
        assert!(
            out.contains("body (capped): 1048576 bytes"),
            "capped body must be marked, not presented as the true size: {out}"
        );
        assert!(
            !out.contains("\n    body: 1048576 bytes"),
            "a capped body must not read as `body: N bytes`: {out}"
        );
        let mut complete = capped;
        complete.body_capped = false;
        let out = render_http(&Style::plain(), &[complete]);
        assert!(
            out.contains("\n    body: 1048576 bytes"),
            "an uncapped body at the same count stays the true size: {out}"
        );
    }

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
    fn render_cert_annotates_expiry_lifetime() {
        let cert = |days: i64| CertificateSummary {
            subject: "CN=x".into(),
            issuer: "CN=y".into(),
            not_before_utc: Some("2026-01-01T00:00:00Z".into()),
            not_after_utc: Some(days_out_rfc3339(days)),
            sans: Vec::new(),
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
        };
        assert_eq!(render_cert(Style::plain(), &none), "CN=x issued by CN=y");
    }

    #[test]
    fn cert_covers_hostname_matches_rfc6125_semantics() {
        let sans = |s: &[&str]| s.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(cert_covers_hostname(
            "example.com",
            &sans(&["example.com", "www.example.com"])
        ));
        assert!(cert_covers_hostname("EXAMPLE.COM", &sans(&["example.com"])));
        assert!(cert_covers_hostname("api.example.com", &sans(&["*.example.com"])));
        assert!(!cert_covers_hostname("a.b.example.com", &sans(&["*.example.com"])));
        assert!(!cert_covers_hostname("example.com", &sans(&["*.example.com"])));
        assert!(!cert_covers_hostname(".example.com", &sans(&["*.example.com"])));
        assert!(cert_covers_hostname("127.0.0.1", &sans(&["127.0.0.1"])));
        assert!(!cert_covers_hostname("192.0.2.1", &sans(&["127.0.0.1"])));
        assert!(!cert_covers_hostname("other.example", &sans(&["example.com"])));
        assert!(cert_covers_hostname("example.com.", &sans(&["example.com"])));
        assert!(cert_covers_hostname("EXAMPLE.COM", &sans(&["example.com."])));
        assert!(cert_covers_hostname("127.0.0.1.", &sans(&["127.0.0.1"])));
    }

    #[test]
    fn cert_covers_hostname_matches_bracketed_ipv6_literal_sni() {
        let sans = |s: &[&str]| s.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(cert_covers_hostname("[2001:db8::1]", &sans(&["2001:db8::1"])));
        assert!(!cert_covers_hostname("[2001:db8::1]", &sans(&["2001:db8::2"])));
        assert!(cert_covers_hostname("[127.0.0.1]", &sans(&["127.0.0.1"])));
        assert!(cert_covers_hostname("2001:db8::1", &sans(&["2001:db8::1"])));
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
            }),
            latency_ms: Some(7),
            failure: None,
        };
        assert!(render_tls(&Style::plain(), std::slice::from_ref(&covered)).contains("covers example.com: yes"));

        let mut mismatch = covered;
        mismatch.sni = "attacker.example".into();
        assert!(render_tls(&Style::plain(), std::slice::from_ref(&mismatch)).contains("covers attacker.example: no"));
    }

    fn days_out_rfc3339(offset: i64) -> String {
        let now_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs()
            / 86_400;
        let (y, m, d) = civil_from_days(i64::try_from(now_days).expect("days fit i64") + offset);
        format!("{y:04}-{m:02}-{d:02}T23:59:59Z")
    }

    fn colored() -> Style {
        Style::colored_for_tests()
    }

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
            }),
            latency_ms: Some(1),
            failure: None,
        };
        assert!(render_tls(&colored, std::slice::from_ref(&tls_no)).contains("\x1b[31mno\x1b[0m"));
        assert!(
            render_tls(&colored, std::slice::from_ref(&tls_no)).contains("covers attacker.example: \x1b[31mno\x1b[0m")
        );
    }

    #[test]
    fn render_cert_escapes_server_controlled_control_characters() {
        let cert = CertificateSummary {
            subject: "CN=evil\x1b[31m\nOK".into(),
            issuer: "CN=ca\r\x07".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: vec!["ok.example\x1b[0m".into()],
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
}
