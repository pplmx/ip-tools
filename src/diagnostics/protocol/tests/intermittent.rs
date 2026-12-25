use super::*;

#[test]
fn intermittent_skips_zero_success_repeat_when_another_repeat_succeeded() {
    let dest: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
    let tcp_ok = [TcpObservation {
        destination: dest,
        success: true,
        latency_ms: Some(5),
        failure: None,
    }];
    let tcp_repeat = ProbeResult {
        destination: dest,
        attempts: 3,
        successes: 3,
        failures: 0,
        success_rate: 1.0,
        latency: LatencyStats::default().summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: Vec::new(),
        status_counts: Vec::new(),
    };
    let http_repeat_failed = ProbeResult {
        destination: dest,
        attempts: 3,
        successes: 0,
        failures: 3,
        success_rate: 0.0,
        latency: LatencyStats::default().summarize(),
        ttfb: LatencyStats::default().summarize(),
        failure_counts: vec![FailureCount {
            kind: FailureKind::TlsHandshake,
            count: 3,
        }],
        status_counts: Vec::new(),
    };
    let input = DiagnosticInput {
        hostname: "example.com",
        dns: &[],
        tcp: &tcp_ok,
        tls: &[],
        http: &[],
        probes: &[tcp_repeat, http_repeat_failed],
    };
    let mut out = Vec::new();
    check_intermittent_rules(&input, &mut out);
    assert!(
        out.iter().all(|d| d.category != DiagnosticCategory::Intermittent),
        "a layer-specific 0/N repeat alongside a successful repeat is not intermittent: {out:?}"
    );
}

#[test]
fn intermittent_requires_multiple_attempts_with_both_outcomes() {
    let all_fail = [probes(3, 3)];
    let mut out = Vec::new();
    check_intermittent_rules(&input(&[], &[], &all_fail), &mut out);
    assert_eq!(
        out,
        Vec::<Diagnosis>::new(),
        "all-failure with no successes is not intermittent"
    );

    let mixed = [probes(1, 4)];
    let mut out = Vec::new();
    check_intermittent_rules(&input(&[], &[], &mixed), &mut out);
    let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
    assert!(d.is_some(), "mixed failure must be intermittent");
    assert_eq!(d.unwrap().confidence, Confidence::High);
    assert_eq!(d.unwrap().evidence.len(), 2);
}

#[test]
fn http_status_flapping_fires_when_transport_is_healthy() {
    let flap = [probe_flapping(&[(200, 8), (503, 2)])];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
    let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
    assert!(d.is_some(), "status flapping should fire: {out:?}");
    assert!(d.unwrap().summary.contains("flapping"));
    assert!(
        out[0].evidence.iter().any(|e| e.detail.contains("200x8, 503x2")),
        "evidence should carry the distribution: {out:?}"
    );
}

#[test]
fn http_status_flapping_fires_across_non_2xx_classes() {
    let flap = [probe_flapping(&[(403, 2), (503, 1)])];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
    let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
    assert!(d.is_some(), "403/503 class flapping should fire: {out:?}");
    assert!(
        d.unwrap().evidence.iter().any(|e| e.detail.contains("403x2, 503x1")),
        "evidence should carry the distribution: {out:?}"
    );

    let mut latency = probe_flapping(&[(403, 2), (503, 1)]);
    let mut stats = LatencyStats::default();
    for v in [10, 12, 120] {
        stats.push(v);
    }
    latency.latency = stats.summarize();
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &[latency]), &mut out);
    assert!(
        out.is_empty(),
        "non-2xx class flapping must be owned by the status rule, not claimed as a stable-class latency tail: {out:?}"
    );
}

#[test]
fn http_status_flapping_silent_for_single_class_or_single_attempt() {
    let stable = [probe_flapping(&[(200, 5)])];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &stable), &mut out);
    assert!(out.is_empty(), "uniform 2xx must not flap: {out:?}");

    let all_err = [probe_flapping(&[(503, 5)])];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &all_err), &mut out);
    assert!(out.is_empty(), "uniform 5xx must not flap: {out:?}");

    let single = [probe_flapping(&[(200, 1)])];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &single), &mut out);
    assert!(out.is_empty(), "single attempt cannot flap: {out:?}");
}

#[test]
fn http_status_flapping_silent_when_transport_attempts_fail() {
    let mut flap = probe_flapping(&[(200, 8), (503, 2)]);
    flap.failures = 2;
    flap.successes = 8;
    flap.success_rate = 8.0 / 10.0;
    flap.failure_counts = vec![crate::model::FailureCount {
        kind: FailureKind::Timeout,
        count: 2,
    }];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &[flap]), &mut out);
    assert!(
        out.iter()
            .all(|d| d.category != DiagnosticCategory::Intermittent || !d.summary.contains("flapping")),
        "transport failures must not be re-claimed as status flapping: {out:?}"
    );
}

#[test]
fn http_status_flapping_deduped_per_destination() {
    let flap = [
        probe_flapping(&[(200, 5), (503, 1)]),
        probe_flapping(&[(200, 5), (503, 1)]),
    ];
    let mut out = Vec::new();
    check_status_flapping_rules(&input(&[], &[], &flap), &mut out);
    let n = out
        .iter()
        .filter(|d| d.category == DiagnosticCategory::Intermittent && d.summary.contains("flapping"))
        .count();
    assert_eq!(n, 1, "one flapping destination must yield one verdict: {out:?}");
}

#[test]
fn latency_instability_defers_to_status_flapping_on_the_same_probe() {
    let mut flap = probe_flapping(&[(200, 2), (503, 1)]);
    let mut stats = LatencyStats::default();
    for v in [10, 12, 120] {
        stats.push(v);
    }
    flap.latency = stats.summarize();
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &[flap]), &mut out);
    assert!(
        out.is_empty(),
        "a status-flapping probe must not also be reported as latency instability: {out:?}"
    );
}

#[test]
fn latency_instability_fires_on_long_slow_tail() {
    let slow = [probe_latency(&[10, 12, 120])];
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &slow), &mut out);
    let d = out.iter().find(|d| d.category == DiagnosticCategory::Intermittent);
    assert!(d.is_some(), "latency instability should fire: {out:?}");
    assert!(d.unwrap().summary.contains("p95 120 ms vs p50 12 ms"));
}

#[test]
fn intermittent_rules_share_dedup_across_rule_families() {
    let flap = probe_flapping(&[(200, 2), (503, 1)]);
    let slow = probe_latency(&[10, 12, 120]);
    let probes = [flap, slow];
    let input = input(&[], &[], &probes);
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    status_flapping_rules(&input, &mut out, &mut seen);
    latency_instability_rules(&input, &mut out, &mut seen);
    let intermittent = out
        .iter()
        .filter(|d| d.category == DiagnosticCategory::Intermittent)
        .count();
    assert_eq!(
        intermittent, 1,
        "cross-rule intermittent verdicts must be deduplicated by destination: {out:?}"
    );
    assert!(out[0].summary.contains("flapping"));
}

#[test]
fn latency_instability_deduped_per_destination() {
    let probes = [probe_latency(&[10, 12, 120]), probe_latency(&[11, 13, 130])];
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &probes), &mut out);
    let n = out
        .iter()
        .filter(|d| d.category == DiagnosticCategory::Intermittent)
        .count();
    assert_eq!(n, 1, "one unstable destination must yield one verdict: {out:?}");
}

#[test]
fn latency_instability_silent_for_tight_and_stable_and_short() {
    let tight = [probe_latency(&[10, 11, 12])];
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &tight), &mut out);
    assert!(out.is_empty(), "tight latency must not fire: {out:?}");

    let two = [probe_latency(&[10, 120])];
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &two), &mut out);
    assert!(out.is_empty(), "two attempts must not fire: {out:?}");

    let mut failing = probe_latency(&[10, 12, 120]);
    failing.failures = 1;
    failing.successes = 2;
    failing.success_rate = 2.0 / 3.0;
    let mut out = Vec::new();
    check_latency_instability_rules(&input(&[], &[], &[failing]), &mut out);
    assert!(out.is_empty(), "transport failures must not fire here: {out:?}");
}
