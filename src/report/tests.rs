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
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: cert.then_some(42),
        failure: (!cert).then(|| ProbeError {
            kind: FailureKind::TlsHandshake,
            message: "handshake failed".into(),
            stage: None,
        }),
    }
}

fn colored() -> Style {
    Style::colored_for_tests()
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

mod colors;
mod render_dns;
mod render_misc;
mod render_protocols;
