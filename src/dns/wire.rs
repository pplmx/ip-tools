use super::client::{proto_record_type, wire_record_from_rdata};
use crate::model::{DnsObservation, DnsRecord, DnsRecordType, FailureKind, ProbeError, ProbeStage, ResolverKind};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub(super) const DOH_MAX_BODY: usize = 64 * 1024;

/// Query a DNS-over-HTTPS endpoint and build a [`DnsObservation`].
#[allow(clippy::too_many_lines)]
#[must_use]
pub async fn doh_query(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
) -> DnsObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let step = |kind: FailureKind, message: String| ProbeError {
        kind,
        message,
        stage: Some(ProbeStage::Dns),
    };
    let base = DnsObservation {
        hostname: host.to_string(),
        resolver: ResolverKind::Doh(endpoint.to_string()),
        record_type,
        records: Vec::new(),
        ttl: None,
        latency_ms: None,
        error: None,
    };
    let fail = |kind, message| DnsObservation {
        error: Some(step(kind, message)),
        ..base.clone()
    };

    let (ehost, eport, path) = match parse_doh_url(endpoint) {
        Ok(p) => p,
        Err(msg) => return fail(FailureKind::Other, msg),
    };
    let query = match build_query(host, record_type) {
        Ok(q) => q,
        Err(msg) => return fail(FailureKind::Protocol, msg),
    };
    let ips = match resolve_endpoint_host(&ehost, crate::time::remaining_timeout(deadline, timeout)).await {
        Ok(ips) => ips,
        Err(err) => {
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
    };

    let roots = (!insecure).then(crate::tls::roots_ref);
    let mode = roots.map_or(crate::tls::TlsMode::Insecure, crate::tls::TlsMode::Roots);
    let mut last_failure = None;
    let mut connected = None;
    for ip in ips {
        let remaining = crate::time::remaining_timeout(deadline, timeout);
        match crate::tls::connect_to(
            SocketAddr::new(ip, eport),
            &ehost,
            crate::tls::ALPN_HTTP1,
            remaining,
            mode,
            crate::tls::TlsProtocol::Auto,
        )
        .await
        {
            Ok(conn) => {
                connected = Some(conn);
                break;
            }
            Err(err) => last_failure = Some(err.failure),
        }
    }
    let Some(conn) = connected else {
        clear_endpoint_cache(&ehost);
        return DnsObservation {
            error: Some(last_failure.unwrap_or_else(|| ProbeError {
                kind: FailureKind::Timeout,
                message: format!("DoH endpoint {endpoint} could not be connected within {timeout:?}"),
                stage: None,
            })),
            ..base
        };
    };

    let handshake = hyper::client::conn::http1::handshake(TokioIo::new(conn.stream));
    let (mut sender, connection) =
        match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), handshake).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                return fail(
                    FailureKind::Dns,
                    format!("http/1.1 handshake with DoH endpoint failed: {e}"),
                );
            }
            Err(_) => {
                return fail(
                    FailureKind::Timeout,
                    format!("DoH handshake to {endpoint} timed out after {timeout:?}"),
                );
            }
        };
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let uri = format!("{path}?dns={}", base64url(&query));
    let request = match hyper::Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", crate::http::shared::wire_authority(&ehost, eport, true))
        .header("accept", "application/dns-message")
        .header("user-agent", "ip-tools")
        .body(Empty::<hyper::body::Bytes>::new())
    {
        Ok(r) => r,
        Err(e) => return fail(FailureKind::Protocol, format!("could not build DoH request: {e}")),
    };

    let response = match tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        sender.send_request(request),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return fail(FailureKind::Dns, format!("DoH request failed: {e}")),
        Err(_) => {
            return fail(
                FailureKind::Timeout,
                format!("DoH request to {endpoint} timed out after {timeout:?}"),
            );
        }
    };

    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        return fail(
            FailureKind::Dns,
            format!("DoH endpoint {endpoint} responded HTTP {status}"),
        );
    }
    let body = response.into_body();
    let limited = Limited::new(body, DOH_MAX_BODY);
    let bytes = match tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), limited.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(e)) => {
            let why = if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                format!(
                    "the DoH response exceeded the {} KiB wire-response cap ({DOH_MAX_BODY} bytes)",
                    DOH_MAX_BODY / 1024
                )
            } else {
                format!("DoH body read failed: {e}")
            };
            return fail(FailureKind::Dns, why);
        }
        Err(_) => {
            return fail(
                FailureKind::Timeout,
                format!("DoH body from {endpoint} timed out after {timeout:?}"),
            );
        }
    };
    let parsed = match parse_dns_response(&bytes, record_type) {
        Ok(p) => p,
        Err(msg) => {
            return fail(
                FailureKind::Dns,
                format!("DoH endpoint {endpoint} returned an invalid response: {msg}"),
            );
        }
    };
    if let Err(msg) = response_matches_query(&parsed, host, record_type) {
        return fail(
            FailureKind::Dns,
            format!("DoH endpoint {endpoint} returned an invalid response: {msg}"),
        );
    }
    if parsed.rcode == 0 && parsed.records.is_empty() {
        if parsed.saw_cname {
            return fail(
                FailureKind::Dns,
                format!(
                    "{host} resolved only to a CNAME (the DoH endpoint did not follow the alias); no {record_type} record in its answer"
                ),
            );
        }
        return DnsObservation {
            latency_ms: Some(start.elapsed().as_millis() as u64),
            ..base
        };
    }
    if parsed.rcode != 0 {
        return DnsObservation {
            records: Vec::new(),
            latency_ms: None,
            error: Some(step(
                FailureKind::Dns,
                format!("DoH endpoint {endpoint} answered {}", rcode_name(parsed.rcode)),
            )),
            ..base
        };
    }

    DnsObservation {
        records: parsed.records,
        latency_ms: Some(start.elapsed().as_millis() as u64),
        ttl: parsed.ttl,
        ..base
    }
}

/// Query a DNS-over-TLS endpoint and build a [`DnsObservation`].
#[allow(clippy::too_many_lines)]
#[must_use]
pub async fn dot_query(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
) -> DnsObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let step = |kind: FailureKind, message: String| ProbeError {
        kind,
        message,
        stage: Some(ProbeStage::Dns),
    };
    let base = DnsObservation {
        hostname: host.to_string(),
        resolver: ResolverKind::Dot(endpoint.to_string()),
        record_type,
        records: Vec::new(),
        ttl: None,
        latency_ms: None,
        error: None,
    };
    let fail = |kind, message| DnsObservation {
        error: Some(step(kind, message)),
        ..base.clone()
    };

    let (ehost, eport) = match parse_dot_endpoint(endpoint) {
        Ok(p) => p,
        Err(msg) => return fail(FailureKind::Other, msg),
    };
    let query = match build_query(host, record_type) {
        Ok(q) => q,
        Err(msg) => return fail(FailureKind::Protocol, msg),
    };
    let ips = match resolve_endpoint_host(&ehost, crate::time::remaining_timeout(deadline, timeout)).await {
        Ok(ips) => ips,
        Err(err) => {
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
    };

    let roots = (!insecure).then(crate::tls::roots_ref);
    let mode = roots.map_or(crate::tls::TlsMode::Insecure, crate::tls::TlsMode::Roots);
    let mut last_failure = None;
    let mut connected = None;
    for ip in ips {
        let remaining = crate::time::remaining_timeout(deadline, timeout);
        match crate::tls::connect_to(
            SocketAddr::new(ip, eport),
            &ehost,
            crate::tls::ALPN_DOT,
            remaining,
            mode,
            crate::tls::TlsProtocol::Auto,
        )
        .await
        {
            Ok(conn) => {
                connected = Some(conn);
                break;
            }
            Err(err) => last_failure = Some(err.failure),
        }
    }
    let Some(conn) = connected else {
        clear_endpoint_cache(&ehost);
        return DnsObservation {
            error: Some(last_failure.unwrap_or_else(|| ProbeError {
                kind: FailureKind::Timeout,
                message: format!("DoT endpoint {endpoint} could not be connected within {timeout:?}"),
                stage: None,
            })),
            ..base
        };
    };
    let mut stream = conn.stream;

    let Ok(frame_len) = u16::try_from(query.len()) else {
        return fail(
            FailureKind::Protocol,
            format!(
                "DoT query is too large ({} bytes) for a 2-byte length prefix",
                query.len()
            ),
        );
    };
    let mut wire = Vec::with_capacity(2 + query.len());
    wire.extend_from_slice(&frame_len.to_be_bytes());
    wire.extend_from_slice(&query);
    let write = tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        tokio::io::AsyncWriteExt::write_all(&mut stream, &wire),
    )
    .await;
    match write {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return fail(FailureKind::Dns, format!("DoT write to {endpoint} failed: {e}")),
        Err(_elapsed) => {
            return fail(
                FailureKind::Timeout,
                format!("DoT write to {endpoint} timed out after {timeout:?}"),
            );
        }
    }

    let mut header = [0u8; 2];
    let read = tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut header),
    )
    .await;
    match read {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return fail(FailureKind::Dns, format!("DoT read from {endpoint} failed: {e}")),
        Err(_elapsed) => {
            return fail(
                FailureKind::Timeout,
                format!("DoT read from {endpoint} timed out after {timeout:?}"),
            );
        }
    }
    let resp_len = u16::from_be_bytes(header) as usize;
    let mut body = vec![0u8; resp_len];
    let read = tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut body),
    )
    .await;
    match read {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            return fail(
                FailureKind::Dns,
                format!("DoT response read from {endpoint} failed: {e}"),
            );
        }
        Err(_elapsed) => {
            return fail(
                FailureKind::Timeout,
                format!("DoT response from {endpoint} timed out after {timeout:?}"),
            );
        }
    }

    let parsed = match parse_dns_response(&body, record_type) {
        Ok(p) => p,
        Err(msg) => {
            return fail(
                FailureKind::Dns,
                format!("DoT endpoint {endpoint} returned an invalid response: {msg}"),
            );
        }
    };
    if let Err(msg) = response_matches_query(&parsed, host, record_type) {
        return fail(
            FailureKind::Dns,
            format!("DoT endpoint {endpoint} returned an invalid response: {msg}"),
        );
    }
    if parsed.rcode == 0 && parsed.records.is_empty() {
        if parsed.saw_cname {
            return fail(
                FailureKind::Dns,
                format!(
                    "{host} resolved only to a CNAME (the DoT endpoint did not follow the alias); no {record_type} record in its answer"
                ),
            );
        }
        return DnsObservation {
            latency_ms: Some(start.elapsed().as_millis() as u64),
            ..base
        };
    }
    if parsed.rcode != 0 {
        return DnsObservation {
            records: Vec::new(),
            latency_ms: None,
            error: Some(step(
                FailureKind::Dns,
                format!("DoT endpoint {endpoint} answered {}", rcode_name(parsed.rcode)),
            )),
            ..base
        };
    }

    DnsObservation {
        records: parsed.records,
        latency_ms: Some(start.elapsed().as_millis() as u64),
        ttl: parsed.ttl,
        ..base
    }
}

#[must_use]
pub(super) const fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NoError",
        1 => "FormErr",
        2 => "ServFail",
        3 => "NXDomain",
        4 => "NotImp",
        5 => "Refused",
        6 => "YXDomain",
        7 => "YXRRSet",
        8 => "NXRRSet",
        9 => "NotAuth",
        10 => "NotZone",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => "UnknownError",
    }
}

pub(super) fn parse_endpoint_port(text: &str, label: &str, endpoint: &str) -> Result<u16, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{label} endpoint {endpoint:?} has a non-numeric port"));
    }
    let port = text
        .parse::<u16>()
        .map_err(|_| format!("{label} endpoint {endpoint:?} has a port outside 1..=65535"))?;
    if port == 0 {
        return Err(format!("{label} endpoint {endpoint:?} has a port outside 1..=65535"));
    }
    Ok(port)
}

pub(super) fn validate_endpoint_text(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} endpoint must not be empty"));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{label} endpoint {value:?} must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

/// Validate a `--doh` endpoint URL without opening a socket.
///
/// # Errors
///
/// Returns a reason when the URL is not a valid `https://` endpoint.
pub fn validate_doh_endpoint(url: &str) -> Result<(), String> {
    parse_doh_url(url).map(|_| ())
}

/// Validate a `--dot` endpoint without opening a socket.
///
/// # Errors
///
/// Returns a reason when the endpoint is not a valid `host[:port]`.
pub fn validate_dot_endpoint(endpoint: &str) -> Result<(), String> {
    parse_dot_endpoint(endpoint).map(|_| ())
}

/// Parse a `--server` value (`IP` or `IP:port`, default port 53).
///
/// # Errors
///
/// Returns a reason when the value is not an IP address or uses port 0.
pub fn parse_server_addr(raw: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(format!("invalid DNS server {raw:?}; port must be in 1..=65535"));
        }
        return Ok(addr);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|rest| rest.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<Ipv6Addr>()
    {
        return Ok(SocketAddr::new(IpAddr::V6(ip), 53));
    }
    Err(format!("invalid DNS server {raw:?}; expected IP or IP:port"))
}

pub(super) fn parse_doh_url(url: &str) -> Result<(String, u16, String), String> {
    validate_endpoint_text(url, "DoH")?;
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("DoH endpoint {url:?} must be an https:// URL"))?;
    let rest = match rest.split_once(['?', '#']) {
        Some((before, _)) => before,
        None => rest,
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/dns-query".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("DoH endpoint {url:?} has an empty authority"));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (addr, port) = match rest.split_once(']') {
            Some((addr, "")) if addr.parse::<Ipv6Addr>().is_ok() => (addr, 443u16),
            Some((addr, port)) if addr.parse::<Ipv6Addr>().is_ok() => {
                let port = port
                    .strip_prefix(':')
                    .ok_or_else(|| format!("DoH endpoint {url:?} has a malformed bracket authority"))?;
                (addr, parse_endpoint_port(port, "DoH", url)?)
            }
            Some(("", _)) => {
                return Err(format!("DoH endpoint {url:?} has an empty host"));
            }
            Some(_) => {
                return Err(format!(
                    "DoH endpoint {url:?} has a bracketed host that is not an IPv6 literal"
                ));
            }
            None => return Err(format!("DoH endpoint {url:?} has an unterminated '['")),
        };
        (addr.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        return Err(format!(
            "DoH endpoint {url:?} has an unbracketed IPv6 authority (use [addr]:port)"
        ));
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), parse_endpoint_port(port, "DoH", url)?)
    } else {
        (authority.to_string(), 443)
    };
    validate_endpoint_host(&host, "DoH", url)?;
    crate::http::validate_request_target("GET", &path)
        .map_err(|reason| format!("DoH endpoint {url:?} has an invalid path: {reason}"))?;
    Ok((host, port, path))
}

pub(super) fn validate_endpoint_host(host: &str, label: &str, endpoint: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err(format!("{label} endpoint {endpoint:?} has an empty host"));
    }
    if rustls_pki_types::ServerName::try_from(host.to_string()).is_err() {
        return Err(format!(
            "{label} endpoint {endpoint:?} has an invalid host {host:?}: expected a DNS name or IP literal"
        ));
    }
    Ok(())
}

pub(super) const ENDPOINT_DNS_TTL: Duration = Duration::from_secs(30);

pub(super) type EndpointCache = HashMap<String, (Instant, Vec<IpAddr>)>;

pub(super) static ENDPOINT_DNS_CACHE: LazyLock<Mutex<EndpointCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

async fn resolve_endpoint_host(host: &str, timeout: Duration) -> Result<Vec<IpAddr>, ProbeError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let cache_key = host.to_ascii_lowercase();
    let cached = {
        let cache = ENDPOINT_DNS_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache
            .get(&cache_key)
            .filter(|(at, _)| at.elapsed() < ENDPOINT_DNS_TTL)
            .map(|(_, ips)| ips.clone())
    };
    if let Some(ips) = cached {
        return Ok(ips);
    }
    let mut builder = TokioResolver::builder_tokio().map_err(|e| ProbeError {
        kind: FailureKind::Dns,
        message: format!("could not build resolver for DNS endpoint host: {e}"),
        stage: None,
    })?;
    let options = builder.options_mut();
    options.timeout = timeout;
    options.attempts = 1;
    options.cache_size = 0;
    options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    let resolver = builder.build().map_err(|e| ProbeError {
        kind: FailureKind::Dns,
        message: format!("could not build resolver for DNS endpoint host: {e}"),
        stage: None,
    })?;
    let lookup = async {
        match resolver.lookup_ip(host).await {
            Ok(ips) => {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for ip in ips {
                    let bucket = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
                    if !bucket.contains(&ip) {
                        bucket.push(ip);
                    }
                }
                v4.extend(v6);
                if v4.is_empty() {
                    Err(ProbeError {
                        kind: FailureKind::Dns,
                        message: format!("DNS endpoint host {host:?} resolved to no addresses"),
                        stage: None,
                    })
                } else {
                    Ok(v4)
                }
            }
            Err(err) if err.is_nx_domain() => Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("DNS endpoint host {host:?} does not exist (NXDOMAIN)"),
                stage: None,
            }),
            Err(hickory_resolver::net::NetError::Timeout) => Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
                stage: None,
            }),
            Err(err) => Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("could not resolve DNS endpoint host {host:?} via the system resolver: {err}"),
                stage: None,
            }),
        }
    };
    let ips = tokio::time::timeout(timeout, lookup).await.unwrap_or_else(|_| {
        Err(ProbeError {
            kind: FailureKind::Timeout,
            message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
            stage: None,
        })
    })?;
    {
        let mut cache = ENDPOINT_DNS_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(cache_key, (Instant::now(), ips.clone()));
    }
    Ok(ips)
}

pub(super) fn clear_endpoint_cache(host: &str) {
    ENDPOINT_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&host.to_ascii_lowercase());
}

pub(super) fn parse_dot_endpoint(endpoint: &str) -> Result<(String, u16), String> {
    validate_endpoint_text(endpoint, "DoT")?;
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, "")) if addr.parse::<Ipv6Addr>().is_ok() => (addr.to_string(), 853),
            Some((addr, port)) if addr.parse::<Ipv6Addr>().is_ok() => {
                let port = port
                    .strip_prefix(':')
                    .ok_or_else(|| format!("DoT endpoint {endpoint:?} has a malformed bracket authority"))?;
                (addr.to_string(), parse_endpoint_port(port, "DoT", endpoint)?)
            }
            Some(("", _)) => {
                return Err(format!("DoT endpoint {endpoint:?} has an empty host"));
            }
            Some(_) => {
                return Err(format!(
                    "DoT endpoint {endpoint:?} has a bracketed host that is not an IPv6 literal"
                ));
            }
            None => return Err(format!("DoT endpoint {endpoint:?} has an unterminated '['")),
        }
    } else if let Some((host, port)) = endpoint.rsplit_once(':') {
        if host.contains(':') {
            return Err(format!(
                "DoT endpoint {endpoint:?} has an unbracketed IPv6 authority (use [addr]:port)"
            ));
        }
        let port = parse_endpoint_port(port, "DoT", endpoint)?;
        (host.to_string(), port)
    } else {
        (endpoint.to_string(), 853)
    };
    validate_endpoint_host(&host, "DoT", endpoint)?;
    Ok((host, port))
}

pub(super) fn build_query(host: &str, record_type: DnsRecordType) -> Result<Vec<u8>, String> {
    let name = Name::from_utf8(host).map_err(|e| format!("hostname {host:?} is not a valid DNS name: {e}"))?;
    if name.is_root() || name.iter().next().is_none() {
        return Err(format!(
            "hostname {host:?} is empty or the DNS root, not a queryable host"
        ));
    }
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, proto_record_type(record_type)));
    message
        .to_vec()
        .map_err(|e| format!("could not encode DNS query for {host:?}: {e}"))
}

#[derive(Debug)]
pub(super) struct ParsedDnsResponse {
    pub(super) id: u16,
    pub(super) question: Option<Query>,
    pub(super) rcode: u16,
    pub(super) ttl: Option<u32>,
    pub(super) records: Vec<DnsRecord>,
    pub(super) saw_cname: bool,
}

pub(super) fn parse_dns_response(bytes: &[u8], want: DnsRecordType) -> Result<ParsedDnsResponse, String> {
    let message = Message::from_vec(bytes).map_err(|e| format!("invalid DNS message: {e}"))?;
    if message.metadata.message_type != MessageType::Response {
        return Err("DNS message has QR=0 (not a response)".to_string());
    }
    if message.metadata.truncation {
        return Err("DNS response has TC=1 (truncated message)".to_string());
    }
    let id = message.metadata.id;
    let rcode = u16::from(message.metadata.response_code);
    let question = match message.queries.as_slice() {
        [query] => Some(query.clone()),
        [] if rcode != 0 => None,
        [] => return Err("expected exactly one question, got 0".to_string()),
        many => return Err(format!("expected exactly one question, got {}", many.len())),
    };
    let Some(query) = question.as_ref() else {
        return Ok(ParsedDnsResponse {
            id,
            question,
            rcode,
            ttl: None,
            records: Vec::new(),
            saw_cname: false,
        });
    };

    let mut allowed = vec![query.name().clone()];
    loop {
        let before = allowed.len();
        for rec in &message.answers {
            if rec.dns_class == DNSClass::IN
                && let RData::CNAME(target) = &rec.data
                && allowed.iter().any(|name| names_equal_ci(name, &rec.name))
                && !allowed.iter().any(|name| names_equal_ci(name, &target.0))
            {
                allowed.push(target.0.clone());
            }
        }
        if allowed.len() == before {
            break;
        }
    }

    let mut records = Vec::new();
    let mut ttl = None;
    let mut saw_cname = false;
    let want_proto = proto_record_type(want);
    for rec in &message.answers {
        let owner_allowed = allowed.iter().any(|name| names_equal_ci(name, &rec.name));
        if rec.record_type() == RecordType::CNAME && rec.dns_class == DNSClass::IN && owner_allowed {
            saw_cname = true;
        }
        if rec.record_type() != want_proto {
            continue;
        }
        if !owner_allowed {
            return Err(format!(
                "DNS response contains a {want} answer for unrelated name {}",
                rec.name
            ));
        }
        if rec.dns_class != DNSClass::IN {
            return Err(format!("{want} answer has class {:?} (expected IN=1)", rec.dns_class));
        }
        let Some(record) = wire_record_from_rdata(want, &rec.data) else {
            return Err(format!("invalid {want} rdata in answer for {}", rec.name));
        };
        if ttl.is_none() {
            ttl = Some(rec.ttl);
        }
        records.push(record);
    }
    Ok(ParsedDnsResponse {
        id,
        question,
        rcode,
        ttl,
        records,
        saw_cname,
    })
}

pub(super) fn names_equal_ci(a: &Name, b: &Name) -> bool {
    let mut left = a.iter();
    let mut right = b.iter();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(l), Some(r)) => {
                if l.len() != r.len() || !l.iter().zip(r.iter()).all(|(x, y)| x.eq_ignore_ascii_case(y)) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

pub(super) fn response_matches_query(
    parsed: &ParsedDnsResponse,
    host: &str,
    record_type: DnsRecordType,
) -> Result<(), String> {
    if parsed.id != 0 {
        return Err(format!(
            "response transaction id {} does not match query id 0",
            parsed.id
        ));
    }
    let Some(query) = &parsed.question else {
        return if parsed.rcode == 0 {
            Err("response has no question section".to_string())
        } else {
            Ok(())
        };
    };
    let want = proto_record_type(record_type);
    if query.query_type() != want {
        return Err(format!(
            "response question type {} does not match requested {record_type}",
            query.query_type()
        ));
    }
    if query.query_class() != DNSClass::IN {
        return Err(format!("response question class {:?} is not IN=1", query.query_class()));
    }
    let expected = Name::from_utf8(host).map_err(|e| format!("invalid query hostname {host:?}: {e}"))?;
    if !names_equal_ci(query.name(), &expected) {
        return Err(format!("response question name does not match queried host {host:?}"));
    }
    Ok(())
}

pub(super) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[usize::from(b0 >> 2)] as char);
        out.push(ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b2 & 0x3F)] as char);
        }
    }
    out
}
