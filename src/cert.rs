//! Certificate-domain predicates shared by diagnostics, TLS probes and reports.

/// Number of days before expiry that diagnostics and the human TLS report
/// flag as approaching expiry.
pub const CERT_EXPIRY_WINDOW_DAYS: i64 = 30;

/// Whether any subject alternative name covers the presented hostname/`SNI`.
///
/// Uses `RFC 6125`-style matching: an `IP`-literal `SNI` must match an
/// `IPAddress` SAN exactly, and a DNS `SNI` matches a `DNSName` SAN
/// case-insensitively, where a leading `*.` wildcard matches only a single
/// left-most label.
#[must_use]
pub fn cert_covers_hostname(sni: &str, sans: &[String]) -> bool {
    // An IPv6-literal SNI keeps its brackets (`Target::parse("[2001:db8::1]", _)`
    // stores the host as `[2001:db8::1]`), which fails to parse as an address.
    // Strip them so the presented name matches the bare IP SAN. A trailing root
    // dot is equivalent for a DNS name (`example.com.`), so normalize it on
    // both sides of the match.
    let sni = sni.trim_start_matches('[').trim_end_matches(']');
    let sni = sni.strip_suffix('.').unwrap_or(sni);
    if let Ok(ip) = sni.parse::<std::net::IpAddr>() {
        return sans.iter().any(|san| {
            let san = san.strip_suffix('.').unwrap_or(san);
            san.parse::<std::net::IpAddr>().ok() == Some(ip)
        });
    }
    let sni_lower = sni.to_ascii_lowercase();
    sans.iter().any(|san| {
        let san = san.strip_suffix('.').unwrap_or(san);
        let san_lower = san.to_ascii_lowercase();
        // A `*.` SAN covers exactly one left-most label below the suffix.
        san_lower.strip_prefix("*.").map_or_else(
            || san_lower == sni_lower,
            |wildcard| {
                sni_lower
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == wildcard)
            },
        )
    })
}
