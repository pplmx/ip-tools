//! Human rendering for TCP connect observations.

use std::fmt::Write as _;

use crate::model::TcpObservation;
use crate::style::Style;

use super::ms_or_dash;

/// Render TCP observations as human text.
#[must_use]
pub fn render_tcp(style: &Style, observations: &[TcpObservation]) -> String {
    let mut out = String::from("TCP connect\n");
    // Widen the 24-column destination slot for long hosts/IPv6 literals.
    let dest_w = observations
        .iter()
        .map(|o| o.destination.to_string().len())
        .max()
        .unwrap_or(24)
        .max(24);
    for obs in observations {
        let status = if obs.success {
            style.pass(format!("PASS      {}", ms_or_dash(obs.latency_ms)))
        } else {
            let err = obs
                .failure
                .as_ref()
                .map_or_else(|| "failed".to_string(), |e| e.kind.to_string());
            style.fail(format!("{err:10}"))
        };
        let _ = writeln!(out, "  {:<dest_w$} {status}", obs.destination);
    }
    out
}
