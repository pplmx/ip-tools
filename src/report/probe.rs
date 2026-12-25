//! Human rendering for repeated probe aggregates.

use std::fmt::Write as _;

use crate::model::ProbeResult;
use crate::style::Style;

/// Render repeated probe results as human text.
#[must_use]
pub fn render_probe(style: &Style, results: &[ProbeResult]) -> String {
    let mut out = String::from("Repeated probes\n");
    for r in results {
        let _ = writeln!(out, "  {}", r.destination);
        let _ = write!(
            out,
            "    attempts: {}\n    success:  {} ({})\n    failure:  {}\n",
            r.attempts,
            r.successes,
            format_rate(r.success_rate),
            if r.failures > 0 {
                style.fail(r.failures.to_string())
            } else {
                r.failures.to_string()
            }
        );
        let lat = &r.latency;
        if lat.count > 0 {
            let _ = write!(
                out,
                "    latency:\n      min:  {} ms\n      p50:  {} ms\n      p90:  {} ms\n      p95:  {} ms\n      p99:  {} ms\n      max:  {} ms\n      jitter: {} ms\n",
                fmt(lat.min),
                fmt(lat.p50),
                fmt(lat.p90),
                fmt(lat.p95),
                fmt(lat.p99),
                fmt(lat.max),
                fmt(lat.jitter),
            );
        }
        // Response-headers latency, separate from total latency.
        let ttfb = &r.ttfb;
        if ttfb.count > 0 {
            let _ = write!(
                out,
                "    ttfb:\n      min:  {} ms\n      p50:  {} ms\n      p95:  {} ms\n      max:  {} ms\n",
                fmt(ttfb.min),
                fmt(ttfb.p50),
                fmt(ttfb.p95),
                fmt(ttfb.max),
            );
        }
        if !r.failure_counts.is_empty() {
            let dist: Vec<String> = r
                .failure_counts
                .iter()
                .map(|f| style.fail(format!("{}: {}", f.kind, f.count)))
                .collect();
            let _ = writeln!(out, "    failures: {}", dist.join(", "));
        }
        if !r.status_counts.is_empty() {
            // Each observed status is colored by its class like `render_http`
            // (2xx green, 3xx yellow, 4xx/5xx red); the whole `200x5` token is
            // painted so the count shares the status's color.
            let dist: Vec<String> = r
                .status_counts
                .iter()
                .map(|s| {
                    let token = format!("{}x{}", s.status, s.count);
                    match s.status {
                        200..=299 => (*style).pass(token),
                        300..=399 => (*style).warn(token),
                        400..=599 => (*style).fail(token),
                        _ => token,
                    }
                })
                .collect();
            let _ = writeln!(out, "    status:   {}", dist.join(", "));
        }
    }
    out
}

fn format_rate(rate: f64) -> String {
    format!("{:.1}%", rate * 100.0)
}

fn fmt(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_string(), |n| n.to_string())
}
