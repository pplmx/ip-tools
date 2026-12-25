//! Target parsing: split CLI inputs like `github.com`, `github.com:443`,
//! `1.2.3.4:443` or `[2001:db8::1]:443` into a hostname and a port.

use crate::error::{DiagError, Result};

/// A resolved target: a hostname (or literal IP) plus a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Hostname, or an IP literal in its input spelling; an IPv6 literal keeps
    /// brackets when supplied as `[addr]` and stays bare when supplied bare.
    /// Use [`strip_host_brackets`] before address/SNI processing.
    pub host: String,
    /// Port to probe.
    pub port: u16,
}

/// Strip one matching pair of square brackets from a host literal.
///
/// Unbracketed inputs and unbalanced brackets are returned unchanged, unlike
/// repeated `trim_start_matches('[')`/`trim_end_matches(']')` calls which
/// silently rewrite malformed values such as `[[::1]]`.
#[must_use]
pub fn strip_host_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

impl Target {
    /// Parse `input` into a host + port, using `default_port` when no explicit
    /// port is present.
    ///
    /// # Errors
    ///
    /// Returns [`DiagError::InvalidTarget`] when the port is non-numeric or
    /// the input is malformed.
    pub fn parse(input: &str, default_port: u16) -> Result<Self> {
        // Control characters are never valid in a host or port and would
        // otherwise flow unescaped into DNS errors and human/CSV reports.
        // Check the raw input before trimming so a trailing tab/newline is not
        // silently normalized away.
        if input.chars().any(char::is_control) {
            return Err(invalid(input.trim(), "contains control characters"));
        }

        // Normalize surrounding whitespace up front: the stored `host` is what
        // later hits DNS/resolution, so `" example.com "` (a paste/quote slip
        // from a library caller — the CLI trims before this) must not keep its
        // padding only to fail with a baffling "hostname  example.com  did not
        // resolve". Trimming here is idempotent for the already-trimmed CLI.
        let input = input.trim();

        // A pasted URL (`https://example.com`) is the most common caller
        // mistake: it has exactly one colon, so the generic branch would
        // reject it with "expected '<host>:<port>'" and leave the operator
        // wondering why. Name the scheme directly instead.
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
        // Bracket form: "[addr]:port" or "[addr]". An empty `addr` is
        // malformed whether or not a port follows (`[]` and `[]:443` both name
        // no address — otherwise the failure only surfaces later, deep in the
        // TLS layer, as `cannot use "[]" as a server name`).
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

        // A `user@` prefix is the other common paste (from an scp/curl-style
        // URL). It would otherwise be accepted as part of the hostname and
        // fail later with a baffling "hostname user@example.com did not
        // resolve". Point at the '@' up front instead.
        if let Some((userinfo, _)) = input.rsplit_once('@')
            && !userinfo.is_empty()
        {
            let reason =
                format!("looks like a user@host string (this tool takes 'host[:port]', drop the '{userinfo}@' prefix)");
            return Err(invalid(input, &reason));
        }

        // Exactly one colon => host:port, unless it looks like a bare IPv6
        // literal (which has multiple colons).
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

        // Hostname or bare IP literal (no port). More than one colon is only
        // valid for a bare IPv6 literal; anything else is a malformed
        // host:port (e.g. a pasted `host:443:extra`) and must fail here rather
        // than becoming an unresolvable hostname with a default port.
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
    // `u16::from_str` accepts a leading `+`; an authority port must be plain
    // decimal digits (`port = *DIGIT`, RFC 3986 §3.2.3), and 0 is not a valid
    // destination port. Enforce both so bracketed IPv6 and host:port forms
    // accept exactly the same syntax.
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
        // A stray '[' with no closing bracket is malformed.
        assert!(Target::parse("[", 443).is_err());
        assert!(Target::parse("[::1", 443).is_err());
        // "[]" and "[]:443" claim to be a literal but name no address: accept
        // them and the failure would only surface later, deep in the TLS layer
        // (`cannot use "[]" as a server name`), so reject them up front with an
        // InvalidTarget naming the input.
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
        for bad in ["example.com\n:443", "exa\x1bmple.com", "example.com\t"] {
            assert!(
                Target::parse(bad, 443).is_err(),
                "control input must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_from_the_stored_host() {
        // A library caller passing `" github.com "` (padding from a paste or a
        // shell split) would otherwise keep the spaces in `host` and fail later
        // with a baffling "hostname  github.com  did not resolve"; the parser
        // boundary normalizes them instead.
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
        // Whitespace-only is still the empty input.
        assert!(Target::parse("   ", 443).is_err());
        // Whitelist-internal whitespace (invalid hostname) is NOT silently
        // collapsed.
        assert_eq!(Target::parse("a b.example.com", 443).unwrap().host, "a b.example.com");
    }

    #[test]
    fn pasted_url_gets_a_scheme_hint() {
        // A pasted `https://example.com` is the classic caller mistake: name
        // the scheme and suggest the bare host instead of a generic
        // "expected '<host>:<port>'".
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
        // A bare IPv6 literal keeps working.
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
        // `user@example.com:443` would otherwise resolve as a hostname
        // containing '@' and fail later with a baffling DNS error; point at
        // the '@' up front.
        let err = Target::parse("user@example.com:443", 443).unwrap_err().to_string();
        assert!(
            err.contains("user@host") && err.contains("user@"),
            "userinfo hint missing: {err}"
        );
    }
}
