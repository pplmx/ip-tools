use super::output::{csv_field, failure_counts_csv, push_csv_error, push_csv_unresolved_row, push_latency_csv};
use super::{ProbeFlowConfig, run_probe_flow};
use clap::ArgMatches;
use ip_x::model::ProbeResult;
use ip_x::probe as ip_probe;
use ip_x::report::render_probe;
use ip_x::style::Style;
use std::process::ExitCode;

#[derive(Clone, Debug, Default)]
struct ProbeExpectation {
    status: Option<super::StatusSpec>,
    rate: Option<f64>,
}

impl ProbeExpectation {
    fn violation(&self, r: &ProbeResult) -> Option<String> {
        let mut reasons = Vec::new();
        if let Some(spec) = &self.status {
            if r.status_counts.is_empty() {
                reasons.push("no response to assert on (every attempt failed)".to_string());
            } else {
                let outside: Vec<String> = r
                    .status_counts
                    .iter()
                    .filter(|sc| !spec.matches(sc.status))
                    .map(|sc| format!("{}x{}", sc.status, sc.count))
                    .collect();
                if !outside.is_empty() {
                    reasons.push(format!(
                        "statuses {{{}}} outside expected {}",
                        outside.join(", "),
                        spec.describes()
                    ));
                }
                if r.failures > 0 {
                    reasons.push(format!(
                        "{} of {} attempt(s) failed to complete",
                        r.failures, r.attempts
                    ));
                }
            }
        }
        if let Some(min) = self.rate
            && r.success_rate < min
        {
            reasons.push(format!(
                "success rate {:.1}% (expected ≥ {:.1}%)",
                r.success_rate * 100.0,
                min * 100.0
            ));
        }
        if reasons.is_empty() {
            None
        } else {
            Some(format!("{}: {}", r.destination, reasons.join(", ")))
        }
    }
}

pub(super) fn parse_expect_rate(spec: &str) -> Result<f64, String> {
    let s = spec.trim();
    let rate = if let Some(pct) = s.strip_suffix('%') {
        let pct: f64 = pct.trim().parse().map_err(|_| {
            format!("invalid --expect-rate '{spec}': expected a fraction like 0.97 or a percent like 97%")
        })?;
        if !pct.is_finite() || pct <= 0.0 || pct > 100.0 {
            return Err(format!("invalid --expect-rate '{spec}': a percent must be in (0, 100]"));
        }
        pct / 100.0
    } else {
        let v: f64 = s.parse().map_err(|_| {
            format!("invalid --expect-rate '{spec}': expected a fraction like 0.97 or a percent like 97%")
        })?;
        if !v.is_finite() || v <= 0.0 || v > 1.0 {
            return Err(format!(
                "invalid --expect-rate '{spec}': a fraction must be in (0, 1], e.g. 0.97 for 97%"
            ));
        }
        v
    };
    Ok(rate)
}

fn parse_probe_expectation(sub_m: &ArgMatches, protocol: &str) -> Result<Option<ProbeExpectation>, String> {
    let status = match sub_m.try_get_one::<String>("expect-status").ok().flatten() {
        Some(spec) => {
            if !matches!(protocol, "http" | "http2" | "http3") {
                return Err("--expect-status only applies to --protocol http|http2|http3 (a tcp/tls repeat has no HTTP status to assert on)".into());
            }
            Some(super::parse_status_spec(spec)?)
        }
        None => None,
    };
    let rate = match sub_m.try_get_one::<String>("expect-rate").ok().flatten() {
        Some(spec) => Some(parse_expect_rate(spec)?),
        None => None,
    };
    if status.is_none() && rate.is_none() {
        Ok(None)
    } else {
        Ok(Some(ProbeExpectation { status, rate }))
    }
}

#[allow(clippy::too_many_lines)] // one match arm per protocol is clearest inline
pub(super) async fn run_probe(sub_m: &ArgMatches, style: Style) -> ExitCode {
    if let Err(e) = super::check_stdin_conflict(sub_m) {
        return super::usage_error(e);
    }
    if let Some(code) = super::check_plain_insecure(sub_m) {
        return code;
    }
    let count = *sub_m.get_one::<usize>("count").expect("count has default");
    let method = sub_m.get_one::<String>("method").expect("method has default").clone();
    let path = sub_m.get_one::<String>("path").expect("path has default").clone();
    let insecure = sub_m.get_flag("insecure");
    let tls_protocol = super::parse_tls_protocol(sub_m);
    let protocol = sub_m
        .get_one::<String>("protocol")
        .expect("protocol has default")
        .clone();
    let plain = sub_m.get_flag("plain");
    if plain && protocol.as_str() != "http" {
        return super::usage_error("--plain only applies to --protocol http (cleartext HTTP/1.1)");
    }
    let is_http = matches!(protocol.as_str(), "http" | "http2" | "http3");
    if !is_http {
        let explicitly_given =
            |name: &str| matches!(sub_m.value_source(name), Some(clap::parser::ValueSource::CommandLine));
        if explicitly_given("method")
            || explicitly_given("path")
            || explicitly_given("header")
            || explicitly_given("body")
        {
            return super::usage_error(format!(
                "--method/--path/--header/--body only apply to --protocol http|http2|http3 (the {protocol} repeat sends no HTTP request)"
            ));
        }
        if protocol.as_str() == "tcp" && explicitly_given("tls-version") {
            return super::usage_error(
                "--tls-version only applies to --protocol tls|http|http2|http3 (a tcp repeat has no TLS handshake)",
            );
        }
        if protocol.as_str() == "tcp" && explicitly_given("sni") {
            return super::usage_error("--sni does not apply to --protocol tcp (a tcp repeat has no TLS handshake)");
        }
        let no_encrypted_resolver =
            sub_m.get_many::<String>("doh").is_none() && sub_m.get_many::<String>("dot").is_none();
        if protocol.as_str() == "tcp" && explicitly_given("insecure") && no_encrypted_resolver {
            return super::usage_error(
                "--insecure does not apply to --protocol tcp (a tcp repeat has no TLS handshake); it only disables --doh/--dot endpoint certificate checks",
            );
        }
    }
    if protocol.as_str() == "http3"
        && matches!(
            sub_m.value_source("tls-version"),
            Some(clap::parser::ValueSource::CommandLine)
        )
    {
        return super::usage_error("--tls-version does not apply to --protocol http3 (QUIC is always TLS 1.3)");
    }
    let expectations = match parse_probe_expectation(sub_m, &protocol) {
        Ok(e) => e,
        Err(e) => return super::usage_error(e),
    };
    let expect_check =
        expectations.map(|e| -> super::ExpectCheck<ProbeResult> { Box::new(move |r: &ProbeResult| e.violation(r)) });
    let headers = match super::parse_custom_headers(sub_m) {
        Ok(v) => v,
        Err(e) => return super::usage_error(e),
    };
    if matches!(protocol.as_str(), "http2" | "http3")
        && let Err(e) = ip_x::http::validate_h2_h3_request_headers(&headers)
    {
        return super::usage_error(e);
    }
    let body = match super::parse_body(sub_m) {
        Ok(b) => b,
        Err(e) => return super::usage_error(e),
    };
    run_probe_flow(
        sub_m,
        ProbeFlowConfig {
            style,
            render: render_probe,
            sort_key: |result: &ProbeResult| result.destination,
            failed: |result: &ProbeResult| result.failures > 0,
            csv_render: Some(render_probe_csv),
            expect: expect_check,
            probe: move |host: String, dest: std::net::SocketAddr, timeout: std::time::Duration| {
                let method = method.clone();
                let path = path.clone();
                let protocol = protocol.clone();
                let headers = headers.clone();
                let body = body.clone();
                async move {
                    let header_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    match protocol.as_str() {
                        "tls" => {
                            ip_probe::tls_repeat_with_version(dest, &host, count, timeout, insecure, tls_protocol).await
                        }
                        "http" => {
                            if plain {
                                ip_probe::http_repeat_plain(
                                    dest,
                                    &host,
                                    &method,
                                    &path,
                                    &header_refs,
                                    body.as_deref(),
                                    count,
                                    timeout,
                                )
                                .await
                            } else {
                                ip_probe::http_repeat_with_version(
                                    dest,
                                    &host,
                                    &method,
                                    &path,
                                    &header_refs,
                                    body.as_deref(),
                                    count,
                                    timeout,
                                    insecure,
                                    tls_protocol,
                                )
                                .await
                            }
                        }
                        "http2" => {
                            ip_probe::http2_repeat_with_version(
                                dest,
                                &host,
                                &method,
                                &path,
                                &header_refs,
                                body.as_deref(),
                                count,
                                timeout,
                                insecure,
                                tls_protocol,
                            )
                            .await
                        }
                        "http3" => {
                            ip_probe::http3_repeat(
                                dest,
                                &host,
                                &method,
                                &path,
                                &header_refs,
                                body.as_deref(),
                                count,
                                timeout,
                                insecure,
                            )
                            .await
                        }
                        _ => ip_probe::tcp_repeat(dest, count, timeout).await,
                    }
                }
            },
        },
    )
    .await
}

fn render_probe_csv(per_target: &[(String, Vec<ProbeResult>)], unresolved: &[(String, String)]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "host,destination,attempts,success_rate,latency_mean_ms,latency_min_ms,latency_p50_ms,latency_p90_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,latency_jitter_ms,ttfb_mean_ms,ttfb_min_ms,ttfb_p50_ms,ttfb_p90_ms,ttfb_p95_ms,ttfb_p99_ms,ttfb_max_ms,ttfb_jitter_ms,failures,failure_counts,statuses,error\n",
    );
    for (host, results) in per_target {
        for r in results {
            out.push_str(&csv_field(host));
            out.push(',');
            out.push_str(&csv_field(&r.destination.to_string()));
            out.push(',');
            out.push_str(&r.attempts.to_string());
            out.push(',');
            let _ = write!(out, "{:.4}", r.success_rate);
            out.push(',');
            push_latency_csv(&mut out, &r.latency);
            push_latency_csv(&mut out, &r.ttfb);
            out.push_str(&r.failures.to_string());
            out.push(',');
            out.push_str(&csv_field(&failure_counts_csv(&r.failure_counts)));
            out.push(',');
            let statuses = r
                .status_counts
                .iter()
                .map(|s| format!("{}x{}", s.status, s.count))
                .collect::<Vec<_>>()
                .join(";");
            out.push_str(&csv_field(&statuses));
            push_csv_error(&mut out, None);
            out.push('\n');
        }
    }
    for (host, error) in unresolved {
        push_csv_unresolved_row(&mut out, host, 22, error);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ProbeExpectation, parse_expect_rate, render_probe_csv};
    use ip_x::model::probe::StatusCount;
    use ip_x::model::{FailureCount, FailureKind, LatencyStats, ProbeResult};
    use std::net::SocketAddr;

    fn addr() -> SocketAddr {
        "192.0.2.1:443".parse().expect("fixed test addr")
    }

    fn result(rate: f64, statuses: &[(u16, usize)]) -> ProbeResult {
        ProbeResult {
            destination: addr(),
            attempts: statuses.iter().map(|(_, c)| c).sum(),
            successes: 0,
            failures: 0,
            success_rate: rate,
            latency: LatencyStats::default().summarize(),
            ttfb: LatencyStats::default().summarize(),
            failure_counts: Vec::new(),
            status_counts: statuses
                .iter()
                .map(|(s, c)| StatusCount { status: *s, count: *c })
                .collect(),
        }
    }

    #[test]
    fn expect_rate_parses_fractions_and_percents() {
        let near = |a: f64, b: f64| (a - b).abs() < f64::EPSILON;
        assert!(near(parse_expect_rate("0.97").expect("fraction"), 0.97));
        assert!(near(parse_expect_rate(".97").expect("leading-dot fraction"), 0.97));
        assert!(near(parse_expect_rate("1").expect("whole fraction"), 1.0));
        assert!(near(parse_expect_rate("97%").expect("percent"), 0.97));
        assert!(near(parse_expect_rate("100%").expect("full percent"), 1.0));
        assert!(near(parse_expect_rate(" 0.5 ").expect("trimmed"), 0.5));
    }

    #[test]
    fn expect_rate_rejects_vacuous_and_malformed_specs() {
        for bad in ["0", "0.0", "0%", "2", "1.5", "150%", "abc", "", "%", "-0.5"] {
            assert!(
                parse_expect_rate(bad).is_err(),
                "--expect-rate {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn probe_expectation_status_accepts_a_clean_distribution() {
        let e = ProbeExpectation {
            status: Some(super::super::StatusSpec::Class(2)),
            rate: None,
        };
        assert_eq!(
            e.violation(&result(1.0, &[(200, 60)])),
            None,
            "all-200 distribution satisfies 2xx"
        );
        assert_eq!(
            e.violation(&result(1.0, &[(200, 59), (204, 1)])),
            None,
            "204 satisfies 2xx alongside 200"
        );
    }

    #[test]
    fn probe_expectation_status_rejects_mixed_and_empty_distributions() {
        let e = ProbeExpectation {
            status: Some(super::super::StatusSpec::Class(2)),
            rate: None,
        };
        let v = e.violation(&result(1.0, &[(200, 57), (503, 3)]));
        assert!(
            v.as_deref().is_some_and(|m| m.contains("503x3") && m.contains("2xx")),
            "a 503 in the distribution must violate a 2xx assertion: {v:?}"
        );
        let v = e.violation(&result(0.0, &[]));
        assert!(
            v.as_deref().is_some_and(|m| m.contains("no response to assert on")),
            "an address with zero completed responses must violate: {v:?}"
        );
    }

    #[test]
    fn probe_expectation_status_rejects_incomplete_attempts_even_with_expected_status() {
        let e = ProbeExpectation {
            status: Some(super::super::StatusSpec::Class(2)),
            rate: None,
        };
        let mut r = result(0.5, &[(200, 2)]);
        r.attempts = 3;
        r.successes = 1;
        r.failures = 2;
        let v = e.violation(&r).expect("failed attempts must violate the status gate");
        assert!(
            v.contains("2 of 3 attempt(s) failed to complete"),
            "failure count must be named: {v}"
        );
    }

    #[test]
    fn probe_expectation_rate_gates_the_aggregate() {
        let e = ProbeExpectation {
            status: None,
            rate: Some(0.97),
        };
        assert_eq!(e.violation(&result(1.0, &[])), None, "100% meets a 97% bar");
        assert_eq!(e.violation(&result(0.97, &[])), None, "exactly at the bar passes");
        let v = e.violation(&result(0.9, &[]));
        assert!(
            v.as_deref().is_some_and(|m| m.contains("90.0%") && m.contains("97.0%")),
            "a 90% rate must violate a 97% bar: {v:?}"
        );
    }

    #[test]
    fn probe_expectation_status_and_rate_compose() {
        let e = ProbeExpectation {
            status: Some(super::super::StatusSpec::Class(2)),
            rate: Some(1.0),
        };
        assert_eq!(e.violation(&result(1.0, &[(200, 5)])), None, "clean health");
        let v = e.violation(&result(0.8, &[(200, 4), (503, 1)]));
        assert!(
            v.as_deref()
                .is_some_and(|m| m.contains("503x1") && m.contains("success rate 80.0%")),
            "a 503 and a low rate must both be reported: {v:?}"
        );
    }

    #[test]
    fn render_probe_csv_exposes_full_distributions() {
        let mut r = result(0.5, &[(200, 1), (503, 1)]);
        r.attempts = 2;
        r.successes = 1;
        r.failures = 1;
        r.success_rate = 0.5;
        let mut latency = LatencyStats::default();
        latency.push(10);
        r.latency = latency.summarize();
        let mut ttfb = LatencyStats::default();
        ttfb.push(4);
        r.ttfb = ttfb.summarize();
        r.failure_counts = vec![FailureCount {
            kind: FailureKind::Timeout,
            count: 1,
        }];

        let csv = render_probe_csv(&[("example.com".into(), vec![r])], &[]);
        let mut lines = csv.lines();
        let header = lines.next().expect("header");
        assert_eq!(header.split(',').count(), 24, "header: {header}");
        assert!(header.contains("latency_p90_ms") && header.contains("latency_p99_ms"));
        assert!(header.contains("ttfb_p90_ms") && header.contains("failure_counts"));
        let row: Vec<&str> = lines.next().expect("row").split(',').collect();
        assert_eq!(row.len(), 24, "row: {row:?}");
        assert_eq!(row[0], "example.com");
        assert_eq!(row[20], "1");
        assert_eq!(row[21], "timeout=1");
        assert_eq!(row[22], "200x1;503x1");
        assert_eq!(row[23], "");

        let csv = render_probe_csv(&[], &[("bad.example".into(), "resolver failed".into())]);
        let mut lines = csv.lines();
        let _ = lines.next().expect("header");
        let row: Vec<&str> = lines.next().expect("unresolved row").split(',').collect();
        assert_eq!(row.len(), 24, "unresolved row: {row:?}");
        assert_eq!(row[0], "bad.example");
        assert!(row[1..23].iter().all(|field| field.is_empty()), "row: {row:?}");
        assert_eq!(row[23], "resolver failed");
    }
}
