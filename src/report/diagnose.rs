//! Human rendering for diagnoses and severity badges.

use std::fmt::Write as _;

use crate::model::{Diagnosis, DiagnosticCategory, Severity};
use crate::style::Style;
use crate::text::escape_control_chars;

/// Render the severity badge colored by how bad the diagnosis is: `HIGH` red,
/// `MEDIUM` yellow, `INFO` cyan; `LOW` stays plain.
#[must_use]
pub fn render_severity_badge(style: Style, severity: Severity) -> String {
    let text = severity.as_str().to_string();
    match severity {
        Severity::High => style.fail(text),
        Severity::Medium => style.warn(text),
        Severity::Info => style.info(text),
        Severity::Low => text,
    }
}

/// Render diagnoses as human text.
#[must_use]
pub fn render_diagnoses(style: &Style, diagnoses: &[Diagnosis]) -> String {
    let mut out = String::from("Diagnosis\n");
    for d in diagnoses {
        let _ = writeln!(
            out,
            "[{}] {} ({} confidence)",
            render_severity_badge(*style, d.severity),
            d.category.as_str(),
            d.confidence.as_str()
        );
        let _ = writeln!(out, "    {}", escape_control_chars(&d.summary));
        if !d.evidence.is_empty() {
            out.push_str("    Evidence:\n");
            for e in &d.evidence {
                let _ = writeln!(out, "      - {}", escape_control_chars(&e.detail));
            }
        }
        if !d.possible_causes.is_empty() {
            out.push_str("    Possible causes:\n");
            for c in &d.possible_causes {
                let _ = writeln!(out, "      - {}", escape_control_chars(c));
            }
        }
        out.push('\n');
    }
    // Final fleet-scan verdict: red for any High anomaly, yellow otherwise.
    let anomaly_count = diagnoses
        .iter()
        .filter(|d| d.category != DiagnosticCategory::Healthy)
        .count();
    if anomaly_count > 0 {
        let mut parts: Vec<String> = Vec::new();
        for severity in [Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
            let count = diagnoses
                .iter()
                .filter(|d| d.category != DiagnosticCategory::Healthy && d.severity == severity)
                .count();
            if count > 0 {
                parts.push(format!("{}: {count}", severity.as_str()));
            }
        }
        let token = format!("Anomalies: {anomaly_count} ({})", parts.join(", "));
        let line = if diagnoses.iter().any(|d| d.severity == Severity::High) {
            style.fail(token)
        } else {
            style.warn(token)
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}
