//! Diagnosis model: the output of the deterministic diagnostic engine.

use serde::Serialize;

/// How severe a diagnosis is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Informational; no anomaly.
    Info,
    /// Minor anomaly.
    Low,
    /// Moderate anomaly.
    Medium,
    /// Significant anomaly.
    High,
}

impl Severity {
    /// Stable uppercase identifier matching the JSON/CSV representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// How strongly observations support a diagnosis.
///
/// `High` requires either multiple independent signals or a direct,
/// unambiguous observation (for example an expired certificate or a fully
/// measured failure distribution). `Low` and `Medium` indicate weaker support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    /// Not enough evidence to commit to any conclusion.
    Unknown,
    /// Weak, possibly coincidental support.
    Low,
    /// Several observations agree.
    Medium,
    /// Multiple independent observations strongly agree.
    High,
}

impl Confidence {
    /// Stable uppercase identifier matching the JSON/CSV representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// A high-level category a diagnosis belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    /// All observed layers succeed.
    Healthy,
    /// DNS resolution failed or is inconsistent.
    Dns,
    /// IPv4 works while IPv6 fails (or vice versa).
    AddressFamily,
    /// Connectivity to some destination addresses fails.
    PartialConnectivity,
    /// All destination addresses fail identically.
    TotalConnectivityLoss,
    /// Intermittent / partial success over repeated attempts.
    Intermittent,
    /// TLS-layer failures.
    Tls,
    /// Serving certificate is expired or expiring soon.
    Certificate,
    /// HTTP/application-layer failures.
    Http,
    /// Failures appear only on the QUIC/UDP path.
    Quic,
    /// Possible network filtering / interference (conservative).
    PossibleNetworkFiltering,
    /// A diagnosis was attempted but no conclusion could be reached.
    Unknown,
}

impl DiagnosticCategory {
    /// Stable `snake_case` identifier matching the JSON/CSV representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Dns => "dns",
            Self::AddressFamily => "address_family",
            Self::PartialConnectivity => "partial_connectivity",
            Self::TotalConnectivityLoss => "total_connectivity_loss",
            Self::Intermittent => "intermittent",
            Self::Tls => "tls",
            Self::Certificate => "certificate",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::PossibleNetworkFiltering => "possible_network_filtering",
            Self::Unknown => "unknown",
        }
    }
}

/// A single corroborating observation referenced by a [`Diagnosis`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// Human-readable description of the observation.
    pub detail: String,
}

/// A single, deterministic diagnostic conclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnosis {
    /// Severity of the anomaly.
    pub severity: Severity,
    /// Category of the diagnosis.
    pub category: DiagnosticCategory,
    /// Stable `snake_case` identifier of the rule that produced this diagnosis.
    pub rule: &'static str,
    /// How well the evidence supports this conclusion.
    pub confidence: Confidence,
    /// One-line summary.
    pub summary: String,
    /// Observations supporting the conclusion.
    pub evidence: Vec<Evidence>,
    /// Alternative explanations that remain consistent with the evidence.
    pub possible_causes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::{Confidence, DiagnosticCategory, Severity};

    #[test]
    fn enum_string_names_match_json_representation() {
        for (value, expected) in [
            (Severity::Info, "INFO"),
            (Severity::Low, "LOW"),
            (Severity::Medium, "MEDIUM"),
            (Severity::High, "HIGH"),
        ] {
            assert_eq!(value.as_str(), expected);
            assert_eq!(serde_json::to_value(value).unwrap(), expected);
        }
        for (value, expected) in [
            (Confidence::Unknown, "UNKNOWN"),
            (Confidence::Low, "LOW"),
            (Confidence::Medium, "MEDIUM"),
            (Confidence::High, "HIGH"),
        ] {
            assert_eq!(value.as_str(), expected);
            assert_eq!(serde_json::to_value(value).unwrap(), expected);
        }
        for (value, expected) in [
            (DiagnosticCategory::Healthy, "healthy"),
            (DiagnosticCategory::AddressFamily, "address_family"),
            (DiagnosticCategory::TotalConnectivityLoss, "total_connectivity_loss"),
            (
                DiagnosticCategory::PossibleNetworkFiltering,
                "possible_network_filtering",
            ),
            (DiagnosticCategory::Unknown, "unknown"),
        ] {
            assert_eq!(value.as_str(), expected);
            assert_eq!(serde_json::to_value(value).unwrap(), expected);
        }
    }
}
