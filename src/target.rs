//! Target (`host[:port]`) parsing.

use crate::error::{DiagError, Result};

/// Parsed target `host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Hostname or IP literal, possibly bracketed.
    pub host: String,
    /// Destination port.
    pub port: u16,
}

/// Strip one bracket pair from an IPv6 literal.
#[must_use]
pub fn strip_host_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

impl Target {
    /// Parse `host[:port]` with `default_port` fallback.
    ///
    /// # Errors
    ///
    /// Returns a parse error for invalid hosts, ports, or unsafe characters.
    pub fn parse(input: &str, default_port: u16) -> Result<Self> {
        if input
            .chars()
            .any(|c| c.is_control() || crate::text::is_unsafe_format_char(c))
        {
            return Err(invalid(
                input.trim(),
                "contains control characters or invisible format characters",
            ));
        }

        let input = input.trim();
        if input.chars().any(char::is_whitespace) {
            return Err(invalid(input, "host must not contain whitespace"));
        }

        for scheme in ["http://", "https://"] {
            if input
                .get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
            {
                let rest = &input[scheme.len()..];
                let reason =
                    format!("looks like a URL (did you mean '{rest}'? this tool takes 'host[:port]', not a scheme)");
                return Err(invalid(input, &reason));
            }
        }
        if let Some(delimiter) = input.chars().find(|c| matches!(c, '/' | '?' | '#' | '\\' | '%')) {
            let reason = match delimiter {
                '/' | '?' => "looks like a URL with a path or query (pass the path via --path, not the target)",
                '#' => "contains '#' (a URL fragment is not part of a target)",
                '\\' => "contains a backslash (not a valid target host)",
                '%' => "contains '%' (percent-encoding and IPv6 zone identifiers are not accepted in a target host)",
                _ => unreachable!("delimiter matched above"),
            };
            return Err(invalid(input, reason));
        }
        if let Some(rest) = input.strip_prefix('[') {
            return match rest.split_once(']') {
                Some(("", _port_part)) => Err(invalid(input, "empty address in brackets")),
                Some((addr, _)) if addr.parse::<std::net::Ipv6Addr>().is_err() => Err(invalid(
                    input,
                    "address in brackets must be an IPv6 literal (brackets do not wrap hostnames)",
                )),
                Some((addr, "")) => Ok(Self {
                    host: format!("[{addr}]"),
                    port: default_port,
                }),
                Some((addr, port_part)) => {
                    let port = parse_port(port_part.strip_prefix(':').unwrap_or(""), input)?;
                    Ok(Self {
                        host: format!("[{addr}]"),
                        port,
                    })
                }
                None => Err(invalid(input, "unterminated '[' ")),
            };
        }

        if input.chars().any(|c| matches!(c, '[' | ']')) {
            return Err(invalid(input, "contains a bracket outside a bracketed IPv6 literal"));
        }
        if let Some((userinfo, _)) = input.rsplit_once('@') {
            let reason = if userinfo.is_empty() {
                "contains '@' (userinfo is not part of a target host)".to_string()
            } else {
                format!("looks like a user@host string (this tool takes 'host[:port]', drop the '{userinfo}@' prefix)")
            };
            return Err(invalid(input, &reason));
        }

        if input.matches(':').count() == 1 {
            if let Some((host, port)) = input.rsplit_once(':')
                && !host.is_empty()
            {
                let port = parse_port(port, input)?;
                return Ok(Self {
                    host: host.to_string(),
                    port,
                });
            }
            return Err(invalid(input, "expected '<host>:<port>'"));
        }

        if input.contains(':') && input.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(
                input,
                "expected '<host>:<port>' or a bare IPv6 literal (use [addr]:port for IPv6 with a port)",
            ));
        }
        if input.trim().is_empty() {
            return Err(invalid(input, "empty target"));
        }
        Ok(Self {
            host: input.to_string(),
            port: default_port,
        })
    }
}

fn parse_port(s: &str, input: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(input, "port must be a decimal number in 1..=65535"));
    }
    let port = s
        .parse::<u16>()
        .map_err(|_| invalid(input, "port must be a decimal number in 1..=65535"))?;
    if port == 0 {
        return Err(invalid(
            input,
            "port must be in 1..=65535 (port 0 is not a destination)",
        ));
    }
    Ok(port)
}

fn invalid(input: &str, reason: &str) -> DiagError {
    DiagError::InvalidTarget {
        input: input.to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_hostname() {
        assert_eq!(
            Target::parse("github.com", 443).unwrap(),
            Target {
                host: "github.com".into(),
                port: 443
            }
        );
    }

    #[test]
    fn host_with_port() {
        assert_eq!(
            Target::parse("example.com:8080", 443).unwrap(),
            Target {
                host: "example.com".into(),
                port: 8080
            }
        );
    }

    #[test]
    fn ipv4_with_port() {
        assert_eq!(
            Target::parse("1.2.3.4:443", 443).unwrap(),
            Target {
                host: "1.2.3.4".into(),
                port: 443
            }
        );
    }

    #[test]
    fn bare_ipv6_literal() {
        assert_eq!(
            Target::parse("2001:db8::1", 443).unwrap(),
            Target {
                host: "2001:db8::1".into(),
                port: 443
            }
        );
    }

    #[test]
    fn bracketed_ipv6_with_port() {
        assert_eq!(
            Target::parse("[2001:db8::1]:8443", 443).unwrap(),
            Target {
                host: "[2001:db8::1]".into(),
                port: 8443
            }
        );
    }

    #[test]
    fn rejects_bad_port() {
        assert!(Target::parse("example.com:notaport", 443).is_err());
        assert!(Target::parse("example.com:99999", 443).is_err());
        assert!(Target::parse("example.com:0", 443).is_err());
        assert!(Target::parse("example.com:+443", 443).is_err());
        assert!(Target::parse("[::1]:+443", 443).is_err());
        assert!(Target::parse("[::1]:0", 443).is_err());
        assert!(Target::parse("[example.com]", 443).is_err());
        assert!(Target::parse("[example.com]:443", 443).is_err());
        assert!(Target::parse("", 443).is_err());
    }

    #[test]
    fn rejects_unterminated_or_empty_brackets() {
        assert!(Target::parse("[", 443).is_err());
        assert!(Target::parse("[::1", 443).is_err());
        for input in ["[]", "[]:443", "[]:8080"] {
            let err = Target::parse(input, 443).unwrap_err().to_string();
            assert!(
                err.contains("[]"),
                "empty-bracket error should name the input {input}: {err}"
            );
        }
    }

    #[test]
    fn rejects_control_characters_in_targets() {
        for bad in [
            "example.com\n:443",
            "exa\x1bmple.com",
            "example.com\t",
            "exa\u{202e}mple.com",
        ] {
            assert!(
                Target::parse(bad, 443).is_err(),
                "control/format input must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_from_the_stored_host() {
        assert_eq!(
            Target::parse(" github.com ", 443).unwrap(),
            Target {
                host: "github.com".into(),
                port: 443
            }
        );
        assert_eq!(
            Target::parse("  example.com:8080  ", 443).unwrap(),
            Target {
                host: "example.com".into(),
                port: 8080
            }
        );
        assert!(Target::parse("   ", 443).is_err());
        assert!(Target::parse("a b.example.com", 443).is_err());
    }

    #[test]
    fn pasted_url_gets_a_scheme_hint() {
        for input in ["https://example.com", "HTTP://example.com:8080", "HTTPS://[::1]:443"] {
            let err = Target::parse(input, 443).unwrap_err().to_string();
            assert!(
                err.contains("looks like a URL"),
                "scheme hint missing for {input}: {err}"
            );
        }
    }

    #[test]
    fn rejects_malformed_multi_colon_input() {
        for input in ["example.com:443:extra", "https://", "host:1:"] {
            assert!(
                Target::parse(input, 443).is_err(),
                "malformed input must be rejected: {input}"
            );
        }
        assert_eq!(
            Target::parse("2001:db8::1", 443).unwrap(),
            Target {
                host: "2001:db8::1".into(),
                port: 443
            }
        );
    }

    #[test]
    fn strip_host_brackets_removes_only_one_matching_pair() {
        assert_eq!(strip_host_brackets("[::1]"), "::1");
        assert_eq!(strip_host_brackets("::1"), "::1");
        assert_eq!(strip_host_brackets("[::1"), "[::1");
        assert_eq!(strip_host_brackets("::1]"), "::1]");
        assert_eq!(strip_host_brackets("[[::1]]"), "[::1]");
    }

    #[test]
    fn userinfo_prefix_gets_an_at_hint() {
        let err = Target::parse("user@example.com:443", 443).unwrap_err().to_string();
        assert!(
            err.contains("user@host") && err.contains("user@"),
            "userinfo hint missing: {err}"
        );
        assert!(Target::parse("@example.com", 443).is_err());
        assert!(Target::parse("@", 443).is_err());
    }

    #[test]
    fn rejects_stray_brackets_outside_ipv6_literals() {
        for bad in ["foo[bar]", "foo[bar]:443", "foo]bar", "[::1]extra"] {
            assert!(
                Target::parse(bad, 443).is_err(),
                "stray bracket input must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_url_delimiters_in_targets() {
        for (input, expected) in [
            ("example.com/path", "--path"),
            ("example.com?x=1", "--path"),
            ("example.com#frag", "fragment"),
            ("example.com%20host", "percent-encoding"),
            ("example.com\\path", "backslash"),
        ] {
            let err = Target::parse(input, 443).unwrap_err().to_string();
            assert!(
                err.contains(expected),
                "{input:?} must be rejected with a hint containing {expected:?}: {err}"
            );
        }
    }

    #[test]
    fn parse_survives_arbitrary_fuzz_inputs() {
        const ALPHABET: &[char] = &[
            '[', ']', ':', '@', '.', '0', '9', 'a', 'z', '/', ' ', '\t', '\n', '+', '%', '-', '\u{202e}', 'é', '?', '#',
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..5000 {
            let mut next = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state >> 32
            };
            let len = (next() % 24) as usize;
            let input: String = (0..len).map(|_| ALPHABET[(next() as usize) % ALPHABET.len()]).collect();
            if let Ok(target) = Target::parse(&input, 443) {
                assert!(!target.host.is_empty(), "accepted empty host for {input:?}");
                assert_ne!(target.port, 0, "accepted port 0 for {input:?}");
                assert!(
                    !target
                        .host
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || crate::text::is_unsafe_format_char(c)),
                    "accepted invalid host for {input:?}: {:?}",
                    target.host
                );
            }
        }
    }
}
