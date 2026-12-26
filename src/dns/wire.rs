use super::client::{DnsClient, interleave_addresses, proto_record_type, wire_record_from_rdata};
use crate::model::{DnsObservation, DnsRecord, DnsRecordType, FailureKind, ProbeError, ProbeStage, ResolverKind};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub(super) const DOH_MAX_BODY: usize = 64 * 1024;

/// Query a DNS-over-HTTPS endpoint and build a [`DnsObservation`].
#[must_use]
pub async fn doh_query(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
) -> DnsObservation {
    doh_query_impl(endpoint, host, record_type, timeout, insecure, None).await
}

/// Query a DNS-over-HTTPS endpoint, resolving a hostname endpoint through the
/// supplied [`DnsClient`] (system plus configured resolvers).
#[must_use]
pub async fn doh_query_with_client(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
    client: &DnsClient,
) -> DnsObservation {
    doh_query_impl(endpoint, host, record_type, timeout, insecure, Some(client)).await
}

#[allow(clippy::too_many_lines)]
async fn doh_query_impl(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
    client: Option<&DnsClient>,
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
    let ips = match resolve_endpoint_host(&ehost, crate::time::remaining_timeout(deadline, timeout), client).await {
        Ok(ips) => ips,
        Err(err) => {
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
    };
    let _resolver_permit = match client {
        Some(client) => client.acquire_resolver_permit().await,
        None => None,
    };

    let roots = (!insecure).then(crate::tls::roots_ref);
    let mode = roots.map_or(crate::tls::TlsMode::Insecure, crate::tls::TlsMode::Roots);
    let conn = match connect_endpoint(
        "DoH",
        endpoint,
        &ehost,
        eport,
        ips,
        crate::tls::ALPN_HTTP1,
        mode,
        deadline,
        timeout,
    )
    .await
    {
        Ok(conn) => conn,
        Err(err) => {
            clear_endpoint_cache(&ehost);
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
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
    let _driver = crate::http::shared::DriverGuard::spawn(
        async move {
            let _ = connection.await;
        },
        crate::time::remaining_timeout(deadline, timeout).saturating_add(Duration::from_secs(1)),
    );

    let uri = format!("{path}?dns={}", base64url(&query));
    let request = match hyper::Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", crate::http::shared::wire_authority(&ehost, eport, true))
        .header("accept", "application/dns-message")
        .header("user-agent", "ip-x")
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
    finish_wire_response("DoH", endpoint, host, record_type, &bytes, start, base)
}

/// Query a DNS-over-TLS endpoint and build a [`DnsObservation`].
#[must_use]
pub async fn dot_query(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
) -> DnsObservation {
    dot_query_impl(endpoint, host, record_type, timeout, insecure, None).await
}

/// Query a DNS-over-TLS endpoint, resolving a hostname endpoint through the
/// supplied [`DnsClient`] (system plus configured resolvers).
#[must_use]
pub async fn dot_query_with_client(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
    client: &DnsClient,
) -> DnsObservation {
    dot_query_impl(endpoint, host, record_type, timeout, insecure, Some(client)).await
}

#[allow(clippy::too_many_lines)]
async fn dot_query_impl(
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    insecure: bool,
    client: Option<&DnsClient>,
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
    let ips = match resolve_endpoint_host(&ehost, crate::time::remaining_timeout(deadline, timeout), client).await {
        Ok(ips) => ips,
        Err(err) => {
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
    };
    let _resolver_permit = match client {
        Some(client) => client.acquire_resolver_permit().await,
        None => None,
    };

    let roots = (!insecure).then(crate::tls::roots_ref);
    let mode = roots.map_or(crate::tls::TlsMode::Insecure, crate::tls::TlsMode::Roots);
    let conn = match connect_endpoint(
        "DoT",
        endpoint,
        &ehost,
        eport,
        ips,
        crate::tls::ALPN_DOT,
        mode,
        deadline,
        timeout,
    )
    .await
    {
        Ok(conn) => conn,
        Err(err) => {
            clear_endpoint_cache(&ehost);
            return DnsObservation {
                error: Some(err),
                ..base
            };
        }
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

    finish_wire_response("DoT", endpoint, host, record_type, &body, start, base)
}

pub(super) fn attempt_budget(remaining: Duration, remaining_ips: usize) -> Duration {
    if remaining_ips <= 1 {
        return remaining;
    }
    let divisor = u32::try_from(remaining_ips).unwrap_or(u32::MAX);
    remaining.checked_div(divisor).unwrap_or(remaining)
}

#[allow(clippy::too_many_arguments)]
async fn connect_endpoint(
    protocol: &str,
    endpoint: &str,
    ehost: &str,
    eport: u16,
    ips: Vec<IpAddr>,
    alpn: &[&[u8]],
    mode: crate::tls::TlsMode<'_>,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<crate::tls::TlsConnection, ProbeError> {
    let total = ips.len();
    let mut last_failure = None;
    for (idx, ip) in ips.into_iter().enumerate() {
        let remaining_ips = total.saturating_sub(idx);
        let remaining = crate::time::remaining_timeout(deadline, timeout);
        let attempt_timeout = attempt_budget(remaining, remaining_ips);
        match crate::tls::connect_to(
            SocketAddr::new(ip, eport),
            ehost,
            alpn,
            attempt_timeout,
            mode,
            crate::tls::TlsProtocol::Auto,
        )
        .await
        {
            Ok(conn) => return Ok(conn),
            Err(err) => last_failure = Some(err.failure),
        }
    }
    Err(last_failure.unwrap_or_else(|| ProbeError {
        kind: FailureKind::Timeout,
        message: format!("{protocol} endpoint {endpoint} could not be connected within {timeout:?}"),
        stage: Some(ProbeStage::Dns),
    }))
}

pub(super) fn finish_wire_response(
    protocol: &str,
    endpoint: &str,
    host: &str,
    record_type: DnsRecordType,
    bytes: &[u8],
    start: Instant,
    base: DnsObservation,
) -> DnsObservation {
    let fail = |message: String| DnsObservation {
        error: Some(ProbeError {
            kind: FailureKind::Dns,
            message,
            stage: Some(ProbeStage::Dns),
        }),
        ..base.clone()
    };
    let parsed = match parse_dns_response(bytes, record_type) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return fail(format!(
                "{protocol} endpoint {endpoint} returned an invalid response: {msg}"
            ));
        }
    };
    if let Err(msg) = response_matches_query(&parsed, host, record_type) {
        return fail(format!(
            "{protocol} endpoint {endpoint} returned an invalid response: {msg}"
        ));
    }
    if parsed.rcode == 0 && parsed.records.is_empty() {
        if parsed.saw_cname {
            return fail(format!(
                "{host} resolved only to a CNAME (the {protocol} endpoint did not follow the alias); no {record_type} record in its answer"
            ));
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
            error: Some(ProbeError {
                kind: FailureKind::Dns,
                message: format!("{protocol} endpoint {endpoint} answered {}", rcode_name(parsed.rcode)),
                stage: Some(ProbeStage::Dns),
            }),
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
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || crate::text::is_unsafe_format_char(c))
    {
        return Err(format!(
            "{label} endpoint {value:?} must not contain whitespace, control characters, or invisible format characters"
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
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
        .map(|(_, rest)| rest)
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

fn endpoint_cache_key(host: &str, client: Option<&DnsClient>) -> String {
    let host = host.to_ascii_lowercase();
    match client {
        Some(client) => format!("{}|{host}", client.endpoint_cache_key()),
        None => host,
    }
}

fn cached_endpoint_addresses(key: &str) -> Option<Vec<IpAddr>> {
    let cache = ENDPOINT_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache
        .get(key)
        .filter(|(at, _)| at.elapsed() < ENDPOINT_DNS_TTL)
        .map(|(_, ips)| ips.clone())
}

fn store_endpoint_addresses(key: String, ips: &[IpAddr]) {
    let mut cache = ENDPOINT_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= 256 {
        cache.clear();
    }
    cache.insert(key, (Instant::now(), ips.to_vec()));
}

pub(super) async fn resolve_endpoint_host(
    host: &str,
    timeout: Duration,
    client: Option<&DnsClient>,
) -> Result<Vec<IpAddr>, ProbeError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let cache_key = endpoint_cache_key(host, client);
    if let Some(ips) = cached_endpoint_addresses(&cache_key) {
        return Ok(ips);
    }
    if let Some(client) = client {
        let ips = client.resolve_endpoint_addresses(host, timeout).await?;
        store_endpoint_addresses(cache_key, &ips);
        return Ok(ips);
    }
    let mut builder = TokioResolver::builder_tokio().map_err(|e| ProbeError {
        kind: FailureKind::Dns,
        message: format!("could not build resolver for DNS endpoint host: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    let options = builder.options_mut();
    options.timeout = timeout;
    options.attempts = 1;
    options.cache_size = 0;
    options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    let resolver = builder.build().map_err(|e| ProbeError {
        kind: FailureKind::Dns,
        message: format!("could not build resolver for DNS endpoint host: {e}"),
        stage: Some(ProbeStage::Dns),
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
                let ips = interleave_addresses(v4, v6);
                if ips.is_empty() {
                    Err(ProbeError {
                        kind: FailureKind::Dns,
                        message: format!("DNS endpoint host {host:?} resolved to no addresses"),
                        stage: Some(ProbeStage::Dns),
                    })
                } else {
                    Ok(ips)
                }
            }
            Err(err) if err.is_nx_domain() => Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("DNS endpoint host {host:?} does not exist (NXDOMAIN)"),
                stage: Some(ProbeStage::Dns),
            }),
            Err(hickory_resolver::net::NetError::Timeout) => Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Dns),
            }),
            Err(hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(nr))) => {
                Err(ProbeError {
                    kind: FailureKind::Dns,
                    message: format!(
                        "DNS endpoint host {host:?} resolution failed: resolver answered {:?}",
                        nr.response_code
                    ),
                    stage: Some(ProbeStage::Dns),
                })
            }
            Err(err) => Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("could not resolve DNS endpoint host {host:?} via the system resolver: {err}"),
                stage: Some(ProbeStage::Dns),
            }),
        }
    };
    let ips = tokio::time::timeout(timeout, lookup).await.unwrap_or_else(|_| {
        Err(ProbeError {
            kind: FailureKind::Timeout,
            message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
            stage: Some(ProbeStage::Dns),
        })
    })?;
    store_endpoint_addresses(cache_key, &ips);
    Ok(ips)
}

pub(super) fn clear_endpoint_cache(host: &str) {
    let lower = host.to_ascii_lowercase();
    let suffix = format!("|{lower}");
    let mut cache = ENDPOINT_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.retain(|key, _| key != &lower && !key.ends_with(&suffix));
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
    if host.is_empty() {
        return Err("hostname is empty, not a queryable host".to_string());
    }
    let name = Name::from_utf8(host).map_err(|e| format!("hostname {host:?} is not a valid DNS name: {e}"))?;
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
    if message.metadata.op_code != OpCode::Query {
        return Err(format!(
            "DNS response has unexpected opcode {:?} (expected Query)",
            message.metadata.op_code
        ));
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

    let allowed = allowed_cname_owner_keys(&message.answers, query.name());

    let mut records = Vec::new();
    let mut ttl = None;
    let mut saw_cname = false;
    let want_proto = proto_record_type(want);
    for rec in &message.answers {
        let owner_allowed = allowed.contains(&name_key(&rec.name));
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

pub(super) type NameKey = Vec<Vec<u8>>;

/// Case-insensitive canonical key for a DNS name.
pub(super) fn name_key(name: &Name) -> NameKey {
    name.iter()
        .map(|label| label.iter().map(u8::to_ascii_lowercase).collect())
        .collect()
}

pub(super) fn names_equal_ci(a: &Name, b: &Name) -> bool {
    name_key(a) == name_key(b)
}

/// Compute the set of owner names reachable from `start` through IN CNAME
/// records using a hash-indexed BFS (linear in the number of answers).
pub(super) fn allowed_cname_owner_keys(answers: &[Record], start: &Name) -> HashSet<NameKey> {
    let mut cnames: HashMap<NameKey, NameKey> = HashMap::new();
    for rec in answers {
        if rec.dns_class == DNSClass::IN
            && let RData::CNAME(target) = &rec.data
        {
            cnames.entry(name_key(&rec.name)).or_insert_with(|| name_key(&target.0));
        }
    }

    let start_key = name_key(start);
    let mut allowed = HashSet::new();
    allowed.insert(start_key.clone());
    let mut queue = VecDeque::new();
    queue.push_back(start_key);
    while let Some(owner) = queue.pop_front() {
        if let Some(target) = cnames.get(&owner)
            && allowed.insert(target.clone())
        {
            queue.push_back(target.clone());
        }
    }
    allowed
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
