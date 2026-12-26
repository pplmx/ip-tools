//! Human rendering for HTTP/1.1, HTTP/2 and HTTP/3 observations.

use std::fmt::Write as _;

use crate::cert::cert_covers_hostname;
use crate::model::HttpObservation;
use crate::style::Style;
use crate::text::escape_control_chars;

use super::tls::render_cert;
use super::{ms_or_dash, presented_name_differs};

/// Render an HTTP status code, colored by class: 2xx green, 3xx yellow,
/// 4xx/5xx red, everything else plain (`0`/unknown stays plain).
#[must_use]
pub fn render_status(style: Style, status: u16) -> String {
    let text = status.to_string();
    match status {
        200..=299 => style.pass(text),
        300..=399 => style.warn(text),
        400..=599 => style.fail(text),
        _ => text,
    }
}

/// Render HTTPS/HTTP observations as human text (headed `HTTPS`).
#[must_use]
pub fn render_http(style: &Style, observations: &[HttpObservation]) -> String {
    render_http_impl(*style, false, observations)
}

/// Render cleartext HTTP observations as human text (headed `HTTP`).
#[must_use]
pub fn render_http_plain(style: &Style, observations: &[HttpObservation]) -> String {
    render_http_impl(*style, true, observations)
}

/// Shared renderer body; `plain` selects only the heading.
#[allow(clippy::too_many_lines)] // one sequential evidence block per observation
fn render_http_impl(style: Style, plain: bool, observations: &[HttpObservation]) -> String {
    let mut out = String::from(if plain { "HTTP\n" } else { "HTTPS\n" });
    for obs in observations {
        let _ = writeln!(out, "  {}", obs.destination);
        // Show the hostname presented as SNI/Host when it is not the literal
        // destination address (see `--sni`).
        if presented_name_differs(&obs.host, obs.destination) {
            let _ = writeln!(out, "    host: {}", escape_control_chars(&obs.host));
        }
        let _ = writeln!(
            out,
            "    request: {} {}",
            escape_control_chars(&obs.method),
            escape_control_chars(&obs.path)
        );
        if let Some(failure) = &obs.failure {
            // Name the protocol so the HTTP/1.1, HTTP/2 and HTTP/3 rows of a
            // failing host are distinguishable (a success row already shows
            // its protocol).
            let _ = writeln!(
                out,
                "    {}",
                style.fail(format!(
                    "{} {} ({})",
                    escape_control_chars(obs.protocol.as_deref().unwrap_or("HTTP/1.1")),
                    failure.kind,
                    escape_control_chars(&failure.message)
                ))
            );
        }
        // Failed observations deliberately retain the evidence collected
        // before the failure (response status, headers, completed TLS/cert,
        // body snippet, TTFB); render it just like a success row instead of
        // discarding it. Skip the status line only when there is neither a
        // status nor a success observation to show.
        if obs.failure.is_none() || obs.status.is_some() {
            let _ = writeln!(
                out,
                "    {} {}",
                escape_control_chars(obs.protocol.as_deref().unwrap_or("HTTP/1.1")),
                obs.status
                    .map_or_else(|| "no status".to_string(), |s| render_status(style, s))
            );
        }
        if let Some(location) = &obs.location {
            let _ = writeln!(out, "    redirect: {}", escape_control_chars(location));
        }
        if let Some(tls) = &obs.tls {
            if let Some(version) = &tls.version {
                let _ = writeln!(out, "    TLS: {}", escape_control_chars(version));
            }
            if let Some(cipher) = &tls.cipher {
                let _ = writeln!(out, "    cipher: {}", escape_control_chars(cipher));
            }
            if let Some(alpn) = &tls.alpn {
                let _ = writeln!(out, "    ALPN: {}", escape_control_chars(alpn));
            }
            // Certificate and SAN coverage stay visible under `--insecure`.
            if let Some(cert) = &tls.certificate {
                let _ = writeln!(out, "    cert : {}", render_cert(style, cert));
                let covers = if cert_covers_hostname(&tls.sni, &cert.sans) {
                    style.pass("yes")
                } else {
                    style.fail("no")
                };
                let _ = writeln!(out, "    covers {}: {covers}", escape_control_chars(&tls.sni));
            }
        }
        // Curated diagnostic headers; full headers remain in JSON.
        for (name, value) in &obs.headers {
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "server"
                    | "via"
                    | "x-powered-by"
                    | "x-served-by"
                    | "x-cache"
                    | "x-cache-hits"
                    | "cf-ray"
                    | "cf-cache-status"
                    | "age"
                    | "cache-control"
                    | "expires"
                    | "etag"
                    | "last-modified"
                    | "content-type"
                    | "alt-svc"
                    | "set-cookie"
            ) {
                let _ = writeln!(
                    out,
                    "    {}: {}",
                    escape_control_chars(name),
                    escape_control_chars(value)
                );
            }
        }
        if let Some(bytes) = obs.body_bytes {
            // A capped body is not the response's true length.
            if obs.body_capped {
                let _ = writeln!(out, "    {}: {bytes} bytes", style.warn("body (capped)"));
            } else {
                let _ = writeln!(out, "    body: {bytes} bytes");
            }
        } else if obs.status.is_some() {
            // Received headers without a complete body: failure or timeout.
            let label = if obs.failure.is_some() {
                "body: incomplete"
            } else {
                "body: incomplete (timed out)"
            };
            let _ = writeln!(out, "    {}", style.warn(label));
        }
        if let Some(snippet) = &obs.body_snippet {
            out.push_str("    body content: ");
            out.push_str(&escape_control_chars(snippet));
            out.push('\n');
        }
        if obs.failure.is_none() || obs.latency_ms.is_some() {
            let _ = writeln!(out, "    latency: {}", ms_or_dash(obs.latency_ms));
        }
        if let Some(ttfb) = obs.ttfb_ms {
            let _ = writeln!(out, "    ttfb:    {ttfb} ms");
        }
    }
    out
}
