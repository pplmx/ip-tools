use super::*;
use crate::model::probe::StatusCount;
use crate::model::{
    FailureCount, FailureKind, HttpObservation, LatencyStats, ProbeError, TcpObservation, TlsObservation,
};

fn http(dest: &str, protocol: &str, status: Option<u16>, failure: Option<&str>) -> HttpObservation {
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
        body_bytes: Some(status.map_or(0, |_| 100)),
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: status.map(|_| 20),
        failure: failure.map(|m| ProbeError {
            kind: FailureKind::Http,
            message: m.into(),
            stage: None,
        }),
    }
}

fn http_failure(dest: &str, protocol: &str, kind: FailureKind) -> HttpObservation {
    let mut obs = http(dest, protocol, None, Some("stage failure"));
    obs.failure = Some(ProbeError {
        kind,
        message: "stage failure".into(),
        stage: None,
    });
    obs
}

fn probes(failures: usize, attempts: usize) -> ProbeResult {
    let mut stats = LatencyStats::default();
    for _ in 0..(attempts - failures) {
        stats.push(10);
    }
    ProbeResult {
        destination: "1.1.1.1:443".parse().unwrap(),
        attempts,
        successes: attempts - failures,
        failures,
        success_rate: (attempts - failures) as f64 / attempts as f64,
        latency: stats.summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: if failures > 0 {
            vec![FailureCount {
                kind: FailureKind::Timeout,
                count: failures,
            }]
        } else {
            Vec::new()
        },
        status_counts: Vec::new(),
    }
}

fn probe_flapping(statuses: &[(u16, usize)]) -> ProbeResult {
    let attempts: usize = statuses.iter().map(|(_, c)| c).sum();
    let mut stats = LatencyStats::default();
    for _ in 0..attempts {
        stats.push(10);
    }
    ProbeResult {
        destination: "1.1.1.1:443".parse().unwrap(),
        attempts,
        successes: attempts,
        failures: 0,
        success_rate: 1.0,
        latency: stats.summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: Vec::new(),
        status_counts: statuses
            .iter()
            .map(|(s, c)| StatusCount { status: *s, count: *c })
            .collect(),
    }
}

fn probe_latency(samples: &[u64]) -> ProbeResult {
    let mut stats = LatencyStats::default();
    for &s in samples {
        stats.push(s);
    }
    ProbeResult {
        destination: "1.1.1.1:443".parse().unwrap(),
        attempts: samples.len(),
        successes: samples.len(),
        failures: 0,
        success_rate: 1.0,
        latency: stats.summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: Vec::new(),
        status_counts: Vec::new(),
    }
}

fn input<'a>(tls: &'a [TlsObservation], http: &'a [HttpObservation], probes: &'a [ProbeResult]) -> DiagnosticInput<'a> {
    DiagnosticInput {
        hostname: "example.com",
        dns: &[],
        tcp: &[],
        tls,
        http,
        probes,
    }
}

mod cert;
mod intermittent;
mod layers;
