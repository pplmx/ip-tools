//! Human rendering for TLS observations and certificate summaries.

use std::fmt::Write as _;

use crate::cert::CERT_EXPIRY_WINDOW_DAYS;
use crate::model::{CertificateSummary, TlsObservation};
use crate::style::Style;
use crate::text::escape_control_chars;
use crate::time::{days_until_from_rfc3339, rfc3339_is_in_past};

use super::{ms_or_dash, presented_name_differs};

/// Render TLS observations as human text.
#[must_use]
pub fn render_tls(style: &Style, observations: &[TlsObservation]) -> String {
    let mut out = String::from("TLS handshake\n");
    for obs in observations {
        let _ = writeln!(out, "  {}", obs.destination);
        // Show the name actually presented as SNI when it is not the literal
        // destination address (e.g. `--sni` overrode an IP-literal target:
        // `tls 1.2.3.4 --sni example.com` still connects to 1.2.3.4 but
        // handshakes as example.com).
        if presented_name_differs(&obs.sni, obs.destination) {
            let _ = writeln!(out, "    SNI: {}", escape_control_chars(&obs.sni));
        }
        if !obs.success {
            let err = obs.failure.as_ref().map_or_else(
                || "failed".to_string(),
                |e| format!("{} ({})", e.kind, escape_control_chars(&e.message)),
            );
            let _ = writeln!(out, "    {}", style.fail(err));
            // Render the captured leaf certificate even after validation failure.
            if let Some(cert) = &obs.certificate {
                let _ = writeln!(out, "    cert : {}", render_cert(*style, cert));
                let covers = if cert.covers_hostname(&obs.sni) {
                    style.pass("yes")
                } else {
                    style.fail("no")
                };
                let _ = writeln!(out, "    covers {}: {covers}", escape_control_chars(&obs.sni));
            }
            continue;
        }
        let _ = writeln!(
            out,
            "    TLS: {}",
            escape_control_chars(obs.version.as_deref().unwrap_or("unknown"))
        );
        if let Some(cipher) = &obs.cipher {
            let _ = writeln!(out, "    cipher: {}", escape_control_chars(cipher));
        }
        if let Some(alpn) = &obs.alpn {
            let _ = writeln!(out, "    ALPN: {}", escape_control_chars(alpn));
        }
        if let Some(cert) = &obs.certificate {
            let _ = writeln!(out, "    cert : {}", render_cert(*style, cert));
            let covers = if cert.covers_hostname(&obs.sni) {
                style.pass("yes")
            } else {
                style.fail("no")
            };
            let _ = writeln!(out, "    covers {}: {covers}", escape_control_chars(&obs.sni));
        }
        let _ = writeln!(out, "    latency: {}", ms_or_dash(obs.latency_ms));
    }
    out
}

/// Render a certificate summary, flagging expired/expiring within
/// [`CERT_EXPIRY_WINDOW_DAYS`].
pub fn render_cert(style: Style, cert: &CertificateSummary) -> String {
    let subject = escape_control_chars(&cert.subject);
    let issuer = escape_control_chars(&cert.issuer);
    let valid = match (&cert.not_after_utc, &cert.not_before_utc) {
        (Some(a), Some(b)) => {
            let a = escape_control_chars(a);
            let b = escape_control_chars(b);
            format!("valid {}..{}", b.trim_end_matches('Z'), a.trim_end_matches('Z'))
        }
        _ => String::new(),
    };
    let valid = if valid.is_empty() {
        String::new()
    } else {
        format!(" ({valid})")
    };
    let lifetime = cert
        .not_after_utc
        .as_deref()
        .and_then(days_until_from_rfc3339)
        .map_or_else(String::new, move |days| {
            // Day-granularity expiry: a day-0 timestamp already in the past is expired.
            let passed = days < 0 || (days == 0 && cert.not_after_utc.as_deref().is_some_and(rfc3339_is_in_past));
            if passed {
                style.fail(" (expired)")
            } else if days == 0 {
                style.warn(" (expires today)")
            } else if days <= CERT_EXPIRY_WINDOW_DAYS {
                style.warn(format!(" (expires in {days} day{})", if days == 1 { "" } else { "s" }))
            } else {
                String::new()
            }
        });
    let not_yet_valid = cert.not_before_utc.as_deref().map_or_else(String::new, |not_before| {
        days_until_from_rfc3339(not_before)
            .filter(|&days| days > 0 || (days == 0 && !rfc3339_is_in_past(not_before)))
            .map_or_else(String::new, |_| style.fail(" (not yet valid)"))
    });
    let serial = cert.serial_number.as_deref().map_or_else(String::new, |serial| {
        format!("; serial {}", escape_control_chars(serial))
    });
    let key = match (&cert.public_key_algorithm, cert.public_key_bits) {
        (Some(algorithm), Some(bits)) => format!("; key {} {bits}-bit", escape_control_chars(algorithm)),
        (Some(algorithm), None) => format!("; key {}", escape_control_chars(algorithm)),
        (None, _) => String::new(),
    };
    let signature = cert
        .signature_algorithm
        .as_deref()
        .map_or_else(String::new, |algorithm| {
            format!("; sig {}", escape_control_chars(algorithm))
        });
    let sans = if cert.sans.is_empty() {
        String::new()
    } else {
        let sans: Vec<String> = cert.sans.iter().map(|s| escape_control_chars(s)).collect();
        format!("; sans: {}", sans.join(", "))
    };
    format!("{subject} issued by {issuer}{valid}{lifetime}{not_yet_valid}{serial}{key}{signature}{sans}")
}
