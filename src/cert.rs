//! Certificate-domain predicates shared by diagnostics, TLS probes and reports.

/// Days before expiry to warn about approaching expiry.
pub const CERT_EXPIRY_WINDOW_DAYS: i64 = 30;

/// Whether any typed SAN covers the presented hostname/SNI (RFC 6125-style).
#[must_use]
pub fn cert_covers_hostname(sni: &str, sans: &[String], ip_sans: &[String]) -> bool {
    // An IPv6-literal SNI keeps its brackets (`Target::parse("[2001:db8::1]", _)`
    // stores the host as `[2001:db8::1]`), which fails to parse as an address.
    // Strip them so the presented name matches the bare IP SAN. A trailing root
    // dot is equivalent for a DNS name (`example.com.`), so normalize it on
    // both sides of the match.
    let sni = crate::target::strip_host_brackets(sni);
    let sni = sni.strip_suffix('.').unwrap_or(sni);
    if let Ok(ip) = sni.parse::<std::net::IpAddr>() {
        return ip_sans.iter().any(|san| {
            let san = san.strip_suffix('.').unwrap_or(san);
            san.parse::<std::net::IpAddr>().ok() == Some(ip)
        });
    }
    cert_covers_dns_hostname(sni, sans)
}

fn cert_covers_dns_hostname(sni: &str, sans: &[String]) -> bool {
    let sni_lower = sni.to_ascii_lowercase();
    sans.iter().any(|san| {
        let san = san.strip_suffix('.').unwrap_or(san);
        let san_lower = san.to_ascii_lowercase();
        // A `*.` SAN covers exactly one left-most label below the suffix.
        // Match webpki's stricter rules: only a leading `*` label is a
        // wildcard, and the suffix must contain at least two labels.
        san_lower.strip_prefix("*.").map_or_else(
            || san_lower == sni_lower,
            |wildcard| {
                let valid_suffix = wildcard.contains('.')
                    && !wildcard.contains('*')
                    && wildcard.split('.').all(|label| !label.is_empty());
                valid_suffix
                    && sni_lower
                        .split_once('.')
                        .is_some_and(|(label, rest)| !label.is_empty() && rest == wildcard)
            },
        )
    })
}
#[cfg(test)]
mod tests {
    use super::cert_covers_hostname;

    fn covers(sni: &str, sans: &[&str]) -> bool {
        let sans = sans.iter().map(ToString::to_string).collect::<Vec<_>>();
        let ip_sans = sans
            .iter()
            .filter(|san| san.parse::<std::net::IpAddr>().is_ok())
            .cloned()
            .collect::<Vec<_>>();
        cert_covers_hostname(sni, &sans, &ip_sans)
    }

    #[test]
    fn matches_rfc6125_semantics() {
        assert!(covers("example.com", &["example.com", "www.example.com"]));
        assert!(covers("EXAMPLE.COM", &["example.com"]));
        assert!(covers("api.example.com", &["*.example.com"]));
        assert!(!covers("a.b.example.com", &["*.example.com"]));
        assert!(!covers("example.com", &["*.example.com"]));
        assert!(!covers(".example.com", &["*.example.com"]));
        assert!(covers("127.0.0.1", &["127.0.0.1"]));
        assert!(!covers("192.0.2.1", &["127.0.0.1"]));
        assert!(!covers("other.example", &["example.com"]));
        assert!(covers("example.com.", &["example.com"]));
        assert!(covers("EXAMPLE.COM", &["example.com."]));
        assert!(covers("127.0.0.1.", &["127.0.0.1"]));
        assert!(!covers("foo.com", &["*.com"]));
        assert!(!covers("foo.example", &["*.example"]));
        assert!(!covers("foo.example.com", &["*.example..com"]));
        assert!(covers("example.co.uk", &["*.co.uk"]));
    }

    #[test]
    fn matches_bracketed_ipv6_literal_sni() {
        assert!(covers("[2001:db8::1]", &["2001:db8::1"]));
        assert!(!covers("[2001:db8::1]", &["2001:db8::2"]));
        assert!(covers("[127.0.0.1]", &["127.0.0.1"]));
        assert!(covers("2001:db8::1", &["2001:db8::1"]));
    }

    #[test]
    fn dns_san_does_not_cover_an_ip_sni() {
        let sans = vec!["127.0.0.1".to_string()];
        assert!(!cert_covers_hostname("127.0.0.1", &sans, &[]));
        assert!(cert_covers_hostname("127.0.0.1", &sans, &sans));
    }
}
