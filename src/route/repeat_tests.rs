use super::{
    RouteRepeatCoverage, TracerouteConfig, aggregate_runs, record_run_coverage, traceroute, traceroute_repeat,
    traceroute_repeat_with_coverage,
};
use crate::RouteHop;
use std::time::Duration;

fn hop(ttl: u8, addr: Option<&str>, rtt_ms: Option<u64>, lost: bool) -> RouteHop {
    RouteHop {
        ttl,
        addr: addr.map(|s| s.parse().unwrap()),
        hostname: None,
        rtt_ms,
        lost,
    }
}

#[test]
fn stable_path_aggregates_a_single_router() {
    let runs = vec![
        vec![
            hop(1, Some("192.0.2.1"), Some(3), false),
            hop(2, Some("192.0.2.2"), Some(9), false),
        ],
        vec![
            hop(1, Some("192.0.2.1"), Some(5), false),
            hop(2, Some("192.0.2.2"), Some(11), false),
        ],
    ];
    let rep = aggregate_runs(&runs);
    assert_eq!(rep.runs, 2);
    assert_eq!(rep.hops.len(), 2);
    let h1 = &rep.hops[0];
    assert_eq!(h1.ttl, 1);
    assert_eq!(h1.answered, 2);
    assert_eq!(h1.addrs, vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
    assert!(!h1.path_changed, "a stable router must not flag a path change");
    assert_eq!(h1.rtt.count, 2);
    assert_eq!(h1.rtt.min, Some(3));
    assert_eq!(h1.rtt.max, Some(5));
}

#[test]
fn divergent_path_lists_both_routers_and_flags_change() {
    let runs = vec![
        vec![hop(1, Some("192.0.2.1"), Some(2), false)],
        vec![hop(1, Some("192.0.2.9"), Some(4), false)],
    ];
    let rep = aggregate_runs(&runs);
    assert_eq!(rep.hops.len(), 1);
    let h = &rep.hops[0];
    assert_eq!(h.answered, 2);
    assert_eq!(h.addrs.len(), 2);
    assert!(h.path_changed, "two distinct routers must flag a path change");
    assert_eq!(h.rtt.min, Some(2));
    assert_eq!(h.rtt.max, Some(4));
}

#[test]
fn lost_hops_count_answered_and_stay_empty() {
    let runs = vec![
        vec![hop(1, Some("192.0.2.1"), Some(3), false), hop(2, None, None, true)],
        vec![hop(1, None, None, true), hop(2, None, None, true)],
    ];
    let rep = aggregate_runs(&runs);
    assert_eq!(rep.hops.len(), 2);
    let h1 = &rep.hops[0];
    assert_eq!(h1.answered, 1, "hop answered in one of two runs");
    assert_eq!(h1.addrs, vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(h1.rtt.count, 1);
    let h2 = &rep.hops[1];
    assert_eq!(h2.answered, 0, "a fully-lost hop never answers");
    assert_eq!(h2.addrs, Vec::<std::net::IpAddr>::new());
}

#[test]
fn runs_with_different_hop_sets_union_by_ttl() {
    let runs = vec![
        vec![
            hop(1, Some("192.0.2.1"), Some(2), false),
            hop(2, Some("192.0.2.2"), Some(3), false),
        ],
        vec![hop(1, Some("192.0.2.1"), Some(1), false)],
    ];
    let rep = aggregate_runs(&runs);
    assert_eq!(rep.hops.len(), 2, "both hops are in the union");
    assert_eq!(rep.hops[0].answered, 2);
    assert_eq!(rep.hops[1].answered, 1, "hop 2 only answered in the first run");
}

#[test]
fn traceroute_repeat_rejects_zero_runs() {
    let err = traceroute_repeat("127.0.0.1".parse().unwrap(), TracerouteConfig::default(), 0)
        .expect_err("zero runs must be rejected");
    assert!(err.contains("at least 1"), "{err}");
}

#[test]
fn traceroute_rejects_invalid_configs_before_opening_a_socket() {
    let target = "127.0.0.1".parse().unwrap();
    let base = TracerouteConfig::default();
    let invalid = [
        (TracerouteConfig { max_hops: 0, ..base }, "max_hops must be at least 1"),
        (
            TracerouteConfig {
                probes_per_hop: 0,
                ..base
            },
            "probes_per_hop must be at least 1",
        ),
        (
            TracerouteConfig {
                timeout: Duration::ZERO,
                ..base
            },
            "timeout must be greater than zero",
        ),
    ];
    for (cfg, expected) in invalid {
        let err = traceroute(target, &cfg).expect_err("invalid config must be rejected");
        assert!(err.contains(expected), "{err}");
    }
    let err = traceroute_repeat_with_coverage(target, TracerouteConfig { max_hops: 0, ..base }, 1)
        .expect_err("repeat must reject invalid config");
    assert!(err.contains("max_hops"), "{err}");
}

#[test]
fn repeat_coverage_counts_each_run_that_lost_a_hop_or_missed_the_target() {
    let destination = "192.0.2.9".parse().unwrap();
    let mut coverage = RouteRepeatCoverage {
        runs_with_lost_hops: 0,
        runs_reaching_target: 0,
    };
    let runs = [
        vec![
            hop(1, Some("192.0.2.1"), Some(1), false),
            hop(2, Some("192.0.2.9"), Some(2), false),
        ],
        vec![hop(1, None, None, true), hop(2, Some("192.0.2.9"), Some(2), false)],
        vec![hop(1, Some("192.0.2.1"), Some(1), false)],
    ];
    for run in &runs {
        record_run_coverage(&mut coverage, run, destination);
    }
    assert_eq!(coverage.runs_with_lost_hops, 1);
    assert_eq!(coverage.runs_reaching_target, 2);
}
