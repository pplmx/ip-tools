use super::*;
use crate::model::{
    DnsRecord, DnsRecordType, FailureCount, FailureKind, LatencyStats, ProbeError, ProbeStage, ResolverKind,
};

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
            stage: None,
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
            stage: None,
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

mod core_rules;
mod net_rules;
mod unknown_rules;
