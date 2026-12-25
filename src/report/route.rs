//! Human rendering for traceroute hops and repeated traceroute aggregates.

use std::fmt::Write as _;

use crate::style::Style;
use crate::text::escape_control_chars;
use crate::{RouteHop, RouteRepeat};

/// Render traceroute hops as human text.
#[must_use]
pub fn render_route(style: &Style, hops: &[RouteHop]) -> String {
    let mut out = String::from("Traceroute\n");
    // Column width shared across rows: the historical 40-wide host column
    // stays so short rows are byte-identical, but a longer hostname / IPv6
    // literal widens the column so the rtt column never lands ragged.
    let host_w = hops
        .iter()
        .map(|h| {
            if h.lost || h.addr.is_none() {
                0
            } else {
                route_host_cell(h).chars().count()
            }
        })
        .max()
        .unwrap_or(0)
        .max(40);
    for hop in hops {
        if hop.lost || hop.addr.is_none() {
            let _ = writeln!(out, "  {:>2}  {}", hop.ttl, style.fail("*"));
            continue;
        }
        let host = route_host_cell(hop);
        let rtt = hop.rtt_ms.map_or_else(|| "-".to_string(), |ms| format!("{ms} ms"));
        let _ = writeln!(out, "  {:>2}  {host:<host_w$} {rtt}", hop.ttl);
    }
    out
}

/// The host cell shown for an answered traceroute hop: `name (addr)` when a
/// hostname is known, the bare address otherwise.
fn route_host_cell(hop: &RouteHop) -> String {
    let addr = hop.addr.map_or_else(String::new, |a| a.to_string());
    let hostname = hop
        .hostname
        .as_deref()
        .filter(|n| !n.is_empty())
        .map(escape_control_chars);
    match hostname {
        Some(n) => format!("{n} ({addr})"),
        None => addr,
    }
}

/// The host cell shown for an answered repeated-traceroute hop (may list
/// several distinct addresses across runs).
fn route_repeat_host_cell(hop: &crate::RouteHopStats) -> String {
    let addrs = hop.addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let hostname = hop
        .hostname
        .as_deref()
        .filter(|n| !n.is_empty())
        .map(escape_control_chars);
    match hostname {
        Some(n) => format!("{n} ({addrs})"),
        None => addrs,
    }
}

/// Render a repeated-traceroute aggregation as human text.
///
/// Each hop shows how many runs it answered in, a min/p50/max latency bound,
/// and a `path changed` marker when its router changed between runs.
#[must_use]
pub fn render_route_repeat(style: &Style, repeat: &RouteRepeat) -> String {
    let mut out = format!("Traceroute ({} runs)\n", repeat.runs);
    // Shared host column width like `render_route`: 40 when all hosts fit,
    // widened to the longest host so the answered/lost columns stay aligned.
    let host_w = repeat
        .hops
        .iter()
        .filter(|h| h.answered > 0)
        .map(|h| route_repeat_host_cell(h).chars().count())
        .max()
        .unwrap_or(0)
        .max(40);
    for hop in &repeat.hops {
        if hop.answered == 0 {
            let star = style.fail("*");
            // Anchor the answer-rate column at the same `host_w` as answered
            // rows, using the same single-space separator (`*` is 1 plain
            // char; pad by its width, not the ANSI-wrapped length, so coloured
            // and plain rows align).
            let pad = " ".repeat(host_w - 1);
            let _ = writeln!(
                out,
                "  {:>2}  {star}{pad} {}/{}",
                hop.ttl,
                0,
                style.fail(format!("{} (lost)", repeat.runs))
            );
            continue;
        }
        let host = route_repeat_host_cell(hop);
        let mut line = format!(
            "  {:>2}  {host:<host_w$} {}/{} answered",
            hop.ttl, hop.answered, repeat.runs
        );
        let mut tail: Vec<String> = Vec::new();
        if let Some(ms) = hop.rtt.min {
            tail.push(format!("min {ms} ms"));
        }
        if let Some(ms) = hop.rtt.p50 {
            tail.push(format!("p50 {ms} ms"));
        }
        if let Some(ms) = hop.rtt.max {
            tail.push(format!("max {ms} ms"));
        }
        if hop.path_changed {
            tail.push(style.warn("path changed"));
        }
        if !tail.is_empty() {
            line.push_str("  ");
            line.push_str(&tail.join("  "));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}
