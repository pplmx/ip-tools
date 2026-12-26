//! DNS observation types.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::latency::LatencySummary;
use super::probe::FailureCount;

/// Which resolver produced a DNS observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverKind {
    /// The operating system's configured resolver.
    System,
    /// An explicitly configured DNS server.
    Custom(SocketAddr),
    /// A DNS-over-HTTPS (RFC 8484) endpoint, e.g. `https://1.1.1.1/dns-query`.
    Doh(String),
    /// A DNS-over-TLS (RFC 7858) endpoint, e.g. `1.1.1.1` (port 853).
    Dot(String),
}

impl ResolverKind {
    /// Stable human/JSON/CSV spelling for this resolver.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::System => "system".to_string(),
            Self::Custom(addr) => addr.to_string(),
            Self::Doh(endpoint) => endpoint.clone(),
            Self::Dot(endpoint) => format!("{endpoint} (DoT)"),
        }
    }
}

impl serde::Serialize for ResolverKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.label())
    }
}

/// A DNS record type/query family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    /// IPv4 address record.
    A,
    /// IPv6 address record.
    Aaaa,
    /// Canonical name (alias) record.
    Cname,
    /// Mail exchange record.
    Mx,
    /// Text record (SPF, DKIM, etc.).
    Txt,
    /// Authoritative name-server record.
    Ns,
    /// Start-of-authority record.
    Soa,
    /// Certification Authority Authorization record.
    Caa,
    /// Service (SRV) record.
    Srv,
    /// HTTPS service binding (HTTPS), RFC 9460.
    Https,
    /// Service binding (SVCB), RFC 9460.
    Svcb,
    /// Reverse-lookup (PTR) pointer record.
    Ptr,
}

impl std::str::FromStr for DnsRecordType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "A" => Ok(Self::A),
            "AAAA" => Ok(Self::Aaaa),
            "CNAME" => Ok(Self::Cname),
            "MX" => Ok(Self::Mx),
            "TXT" => Ok(Self::Txt),
            "NS" => Ok(Self::Ns),
            "SOA" => Ok(Self::Soa),
            "CAA" => Ok(Self::Caa),
            "SRV" => Ok(Self::Srv),
            "HTTPS" => Ok(Self::Https),
            "SVCB" => Ok(Self::Svcb),
            "PTR" => Ok(Self::Ptr),
            _ => Err(format!(
                "unsupported record type {s:?} (try A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, HTTPS, SVCB or PTR)"
            )),
        }
    }
}

impl std::fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Soa => "SOA",
            Self::Caa => "CAA",
            Self::Srv => "SRV",
            Self::Https => "HTTPS",
            Self::Svcb => "SVCB",
            Self::Ptr => "PTR",
        })
    }
}

/// A typed DNS record value returned for a queried record type.
///
/// Serializes to its human-readable form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRecord {
    /// IPv4 address (A).
    A(Ipv4Addr),
    /// IPv6 address (AAAA).
    Aaaa(Ipv6Addr),
    /// Canonical-name target (CNAME).
    Cname(String),
    /// Mail exchange: priority plus the exchange hostname (MX).
    Mx {
        /// Preference value; lower values are preferred.
        preference: u16,
        /// Exchange hostname.
        exchange: String,
    },
    /// Text blob (TXT); a single TXT record's character-strings are joined.
    Txt(String),
    /// Authoritative name server (NS).
    Ns(String),
    /// Start-of-authority fields, space-joined (SOA).
    Soa(String),
    /// Certification Authority Authorization: flags, tag and value (CAA).
    Caa {
        /// CAA flags byte.
        flags: u8,
        /// CAA property tag (e.g. `issue`).
        tag: String,
        /// CAA property value.
        value: String,
    },
    /// Service endpoint: priority, weight, port and target hostname (SRV).
    Srv {
        /// Priority value; lower values are preferred.
        priority: u16,
        /// Relative weight among equal-priority targets.
        weight: u16,
        /// Target port.
        port: u16,
        /// Target hostname.
        target: String,
    },
    /// Service binding (HTTPS/SVCB): priority, target and formatted params.
    Svc {
        /// `SvcPriority` value; 0 indicates `AliasMode`.
        priority: u16,
        /// `TargetName` (root is rendered as `.`).
        target: String,
        /// Whitespace-separated `SvcParams`, empty when absent.
        params: String,
    },
    /// Reverse-lookup pointer (PTR): the hostname mapped to the queried
    /// address (used for reverse DNS).
    Ptr(String),
}

impl DnsRecord {
    /// The resolved address for A/AAAA records.
    #[must_use]
    pub const fn address(&self) -> Option<IpAddr> {
        match self {
            Self::A(ip) => Some(IpAddr::V4(*ip)),
            Self::Aaaa(ip) => Some(IpAddr::V6(*ip)),
            _ => None,
        }
    }
}

/// Escape control and bidi-format characters so terminal/CSV output is safe.
fn esc_present(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() {
            let _ = write!(out, "\\{:03o}", ch as u32);
        } else if crate::text::is_unsafe_format_char(ch) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
    out
}

impl std::fmt::Display for DnsRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::A(ip) => write!(f, "{ip}"),
            Self::Aaaa(ip) => write!(f, "{ip}"),
            Self::Cname(name) | Self::Ns(name) | Self::Ptr(name) => write!(f, "{}", esc_present(name)),
            Self::Mx { preference, exchange } => write!(f, "{preference} {}", esc_present(exchange)),
            Self::Txt(text) => write!(f, "{text:?}"),
            Self::Soa(s) => write!(f, "{}", esc_present(s)),
            Self::Caa { flags, tag, value } => {
                write!(f, "{flags} {} {}", esc_present(tag), esc_present(value))
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => write!(f, "{priority} {weight} {port} {}", esc_present(target)),
            Self::Svc {
                priority,
                target,
                params,
            } => {
                if params.is_empty() {
                    write!(f, "{priority} {}", esc_present(target))
                } else {
                    write!(f, "{priority} {} {}", esc_present(target), esc_present(params))
                }
            }
        }
    }
}

impl serde::Serialize for DnsRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Self::Txt(text) = self {
            serializer.serialize_str(&esc_present(text))
        } else {
            serializer.collect_str(self)
        }
    }
}

/// A single DNS query result for one record type via one resolver.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DnsObservation {
    /// Hostname that was queried.
    pub hostname: String,
    /// Resolver that answered (or failed).
    pub resolver: ResolverKind,
    /// Record type queried.
    pub record_type: DnsRecordType,
    /// Records returned (empty on failure).
    pub records: Vec<DnsRecord>,
    /// TTL in seconds of the first answering record.
    pub ttl: Option<u32>,
    /// Query latency in milliseconds, when the query succeeded.
    pub latency_ms: Option<u64>,
    /// Failure detail, when the query failed.
    pub error: Option<super::ProbeError>,
}

/// Aggregated result of repeatedly resolving one hostname (`dns --count N`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DnsRepeatResult {
    /// Resolver that answered (or failed).
    pub resolver: ResolverKind,
    /// Record type queried.
    pub record_type: DnsRecordType,
    /// Total query attempts.
    pub attempts: usize,
    /// Queries that answered.
    pub successes: usize,
    /// Queries that failed.
    pub failures: usize,
    /// Success rate in `0.0..=1.0`.
    pub success_rate: f64,
    /// Latency statistics over the successful queries.
    pub latency: LatencySummary,
    /// Failure distribution (count per failure kind).
    pub failure_counts: Vec<FailureCount>,
    /// Minimum TTL in seconds observed across successful answers.
    pub ttl: Option<u32>,
}

#[cfg(test)]
mod tests;
