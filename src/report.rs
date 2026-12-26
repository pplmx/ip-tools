//! Human and JSON rendering of observations. Human renderers color only via
//! [`crate::style::Style`]; JSON carries the complete serde model.

mod diagnose;
mod dns;
mod http;
mod probe;
mod route;
mod tcp;
mod tls;

pub use crate::cert::cert_covers_hostname;
pub use diagnose::render_diagnoses;
pub use dns::{render_dns, render_dns_repeat};
pub use http::{curated_response_header, render_http, render_http_plain};
pub use probe::render_probe;
pub use route::{render_route, render_route_repeat};
pub use tcp::render_tcp;
pub use tls::render_tls;

#[cfg(test)]
pub(crate) use crate::text::escape_control_chars;
#[cfg(test)]
pub(crate) use crate::time::{
    civil_from_days, days_from_civil, days_until_from_rfc3339, rfc3339_is_in_past, rfc3339_relative,
};
#[cfg(test)]
pub(crate) use diagnose::render_severity_badge;
#[cfg(test)]
pub(crate) use http::render_status;
#[cfg(test)]
pub(crate) use tls::render_cert;

/// Whether the presented SNI/host differs from the destination IP.
pub(super) fn presented_name_differs(presented: &str, destination: std::net::SocketAddr) -> bool {
    let trimmed = crate::target::strip_host_brackets(presented);
    trimmed
        .parse::<std::net::IpAddr>()
        .map_or(!trimmed.is_empty(), |ip| ip != destination.ip())
}

/// Render a latency as `N ms`, or `-` when unmeasured.
pub(super) fn ms_or_dash(ms: Option<u64>) -> String {
    ms.map_or_else(|| "-".to_string(), |n| format!("{n} ms"))
}

/// Serialize a serde value as pretty JSON.
///
/// # Errors
///
/// Returns the serializer error.
pub fn to_json<T: serde::Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let json = serde_json::to_string_pretty(value)?;
    Ok(crate::text::escape_json_invisibles(&json))
}

#[cfg(test)]
mod tests;
