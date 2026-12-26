use crate::model::{
    DnsObservation, DnsRecord, DnsRecordType, DnsRepeatResult, FailureKind, ProbeError, ProbeStage, ResolverKind,
};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ProtocolConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Configured DNS resolvers (system plus custom servers).
#[derive(Clone)]
pub struct DnsClient {
    system: Option<TokioResolver>,
    custom: HashMap<SocketAddr, CustomResolvers>,
    timeout: Duration,
    limit: Option<Arc<tokio::sync::Semaphore>>,
}

#[derive(Clone)]
pub(super) struct CustomResolvers {
    udp: TokioResolver,
    tcp: TokioResolver,
}

#[derive(Clone)]
enum ResolverHandle {
    System(Box<TokioResolver>),
    Custom(SocketAddr, Box<CustomResolvers>),
}

impl ResolverHandle {
    async fn query(&self, timeout: Duration, host: String, record_type: DnsRecordType) -> DnsObservation {
        match self {
            Self::System(resolver) => {
                query((**resolver).clone(), timeout, ResolverKind::System, host, record_type).await
            }
            Self::Custom(server, resolvers) => {
                query_custom(*server, (**resolvers).clone(), timeout, host, record_type).await
            }
        }
    }
}

impl DnsClient {
    /// Build a DNS client for the system resolver plus `custom_servers`.
    ///
    /// `timeout` is the budget for the whole lookup. When `attempts` is greater
    /// than one, that budget is divided across the configured attempts so a
    /// timeout on the first attempt can still leave time for a retry.
    #[must_use]
    pub fn new(custom_servers: &[SocketAddr], timeout: Duration, attempts: usize) -> Self {
        let attempts = attempts.max(1);
        let attempts_u32 = u32::try_from(attempts).unwrap_or(u32::MAX);
        let per_attempt_timeout = timeout
            .checked_div(attempts_u32)
            .unwrap_or(timeout)
            .max(Duration::from_millis(1));
        let apply_options = |out: &mut ResolverOpts| {
            out.timeout = per_attempt_timeout;
            out.attempts = attempts;
            out.cache_size = 0;
            // Match the raw wire paths: do not silently clamp authoritative TTLs to hickory's default 86400s.
            out.positive_max_ttl = Some(Duration::from_secs(u64::from(u32::MAX)));
            out.preserve_intermediates = true;
        };

        let system = TokioResolver::builder_tokio().ok().and_then(|mut b| {
            apply_options(b.options_mut());
            b.build().ok()
        });

        let mut custom = HashMap::with_capacity(custom_servers.len());
        for &server in custom_servers {
            let config_for = |protocol: ProtocolConfig| {
                ResolverConfig::from_parts(None, Vec::new(), vec![name_server_config(server, protocol)])
            };
            let build = |protocol: ProtocolConfig| -> Option<TokioResolver> {
                let mut resolver =
                    TokioResolver::builder_with_config(config_for(protocol), TokioRuntimeProvider::default());
                apply_options(resolver.options_mut());
                resolver.options_mut().use_hosts_file = ResolveHosts::Never;
                resolver.build().ok()
            };
            if let (Some(udp), Some(tcp)) = (build(ProtocolConfig::Udp), build(ProtocolConfig::Tcp)) {
                custom.insert(server, CustomResolvers { udp, tcp });
            }
        }

        Self {
            system,
            custom,
            timeout,
            limit: None,
        }
    }

    /// Bound the number of concurrent resolver lookups performed by this client.
    #[must_use]
    pub fn with_resolver_limit(mut self, limit: Arc<tokio::sync::Semaphore>) -> Self {
        self.limit = Some(limit);
        self
    }

    pub(super) async fn acquire_resolver_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        acquire_limit(self.limit.as_ref()).await
    }

    /// Resolve a DoH/DoT endpoint hostname through the configured resolvers.
    ///
    /// Resolver tasks run concurrently and the first resolver that returns
    /// addresses wins, so a silent system or custom resolver cannot consume
    /// the whole query budget when another configured resolver answers.
    #[allow(clippy::too_many_lines)] // one raced task per resolver with both address families
    pub(super) async fn resolve_endpoint_addresses(
        &self,
        host: &str,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, ProbeError> {
        let mut handles = Vec::new();
        if let Some(system) = &self.system {
            handles.push(ResolverHandle::System(Box::new(system.clone())));
        }
        let mut custom: Vec<(SocketAddr, CustomResolvers)> = self
            .custom
            .iter()
            .map(|(&server, resolvers)| (server, resolvers.clone()))
            .collect();
        custom.sort_by_key(|(server, _)| *server);
        handles.extend(
            custom
                .into_iter()
                .map(|(server, resolvers)| ResolverHandle::Custom(server, Box::new(resolvers))),
        );
        if handles.is_empty() {
            return Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!(
                    "could not resolve DNS endpoint host {host:?} via configured resolvers (no DNS resolver available)"
                ),
                stage: Some(ProbeStage::Dns),
            });
        }

        let budget = timeout.max(Duration::from_millis(1));
        let host_owned = host.to_string();
        let mut tasks = tokio::task::JoinSet::new();
        for (index, handle) in handles.into_iter().enumerate() {
            let host = host_owned.clone();
            let limit = self.limit.clone();
            tasks.spawn(async move {
                let _permit = acquire_limit(limit.as_ref()).await;
                let a = handle.query(budget, host.clone(), DnsRecordType::A);
                let aaaa = handle.query(budget, host, DnsRecordType::Aaaa);
                tokio::pin!(a);
                tokio::pin!(aaaa);
                let mut a_done = None;
                let mut aaaa_done = None;
                loop {
                    if a_done.is_some() && aaaa_done.is_some() {
                        return (index, a_done, aaaa_done);
                    }
                    tokio::select! {
                        obs = &mut a, if a_done.is_none() => {
                            if has_address(&obs) {
                                // Give the sibling family a brief chance so dual-stack answers stay interleaved,
                                // without waiting out a silent AAAA query for the rest of the budget.
                                let sibling = match aaaa_done.take() {
                                    Some(done) => Some(done),
                                    None => tokio::time::timeout(ENDPOINT_FAMILY_GRACE, &mut aaaa).await.ok(),
                                };
                                return (index, Some(obs), sibling);
                            }
                            a_done = Some(obs);
                        }
                        obs = &mut aaaa, if aaaa_done.is_none() => {
                            if has_address(&obs) {
                                let sibling = match a_done.take() {
                                    Some(done) => Some(done),
                                    None => tokio::time::timeout(ENDPOINT_FAMILY_GRACE, &mut a).await.ok(),
                                };
                                return (index, sibling, Some(obs));
                            }
                            aaaa_done = Some(obs);
                        }
                        else => return (index, a_done, aaaa_done),
                    }
                }
            });
        }

        let lookup = async {
            let mut errors: Vec<(usize, String)> = Vec::new();
            let mut saw_timeout = false;
            let mut saw_other_error = false;
            while let Some(joined) = tasks.join_next().await {
                let Ok((index, a, aaaa)) = joined else {
                    continue;
                };
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for obs in a.into_iter().chain(aaaa) {
                    if let Some(err) = &obs.error {
                        if err.kind == FailureKind::Timeout {
                            saw_timeout = true;
                        } else {
                            saw_other_error = true;
                        }
                        errors.push((
                            index,
                            format!("{} ({}): {}", obs.resolver.label(), obs.record_type, err.message),
                        ));
                    } else {
                        for ip in obs.records.iter().filter_map(DnsRecord::address) {
                            let bucket = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
                            if !bucket.contains(&ip) {
                                bucket.push(ip);
                            }
                        }
                    }
                }
                if !v4.is_empty() || !v6.is_empty() {
                    return Ok(interleave_addresses(v4, v6));
                }
            }
            if saw_timeout && !saw_other_error {
                return Err(ProbeError {
                    kind: FailureKind::Timeout,
                    message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
                    stage: Some(ProbeStage::Dns),
                });
            }
            errors.sort_by_key(|(index, _)| *index);
            let detail = if errors.is_empty() {
                String::new()
            } else {
                format!(
                    " ({})",
                    errors
                        .into_iter()
                        .map(|(_, error)| error)
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            };
            Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("could not resolve DNS endpoint host {host:?} via configured resolvers{detail}"),
                stage: Some(ProbeStage::Dns),
            })
        };

        tokio::time::timeout(budget, lookup).await.unwrap_or_else(|_| {
            Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Dns),
            })
        })
    }

    /// Stable cache identity for endpoint host resolution with this client.
    pub(super) fn endpoint_cache_key(&self) -> String {
        let mut custom: Vec<String> = self.custom.keys().map(ToString::to_string).collect();
        custom.sort();
        format!("system={};custom={}", self.system.is_some(), custom.join(","))
    }

    /// Resolve `host`/`record_type` against every configured resolver concurrently.
    pub async fn resolve(&self, host: &str, record_type: DnsRecordType) -> Vec<DnsObservation> {
        let mut tasks = tokio::task::JoinSet::new();
        if let Some(resolver) = &self.system {
            let resolver = resolver.clone();
            let limit = self.limit.clone();
            let host = host.to_string();
            let timeout = self.timeout;
            tasks.spawn(async move {
                let _permit = acquire_limit(limit.as_ref()).await;
                query(resolver, timeout, ResolverKind::System, host, record_type).await
            });
        }
        for (&server, resolvers) in &self.custom {
            let resolvers = resolvers.clone();
            let limit = self.limit.clone();
            let host = host.to_string();
            let timeout = self.timeout;
            tasks.spawn(async move {
                let _permit = acquire_limit(limit.as_ref()).await;
                query_custom(server, resolvers, timeout, host, record_type).await
            });
        }

        let mut results = Vec::with_capacity(tasks.len());
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok(obs) => results.push(obs),
                Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
                Err(_) => {}
            }
        }
        results.sort_by_key(|o| resolver_sort_key(&o.resolver));
        if results.is_empty() {
            results.push(no_resolver_observation(host, record_type));
        }
        results
    }

    /// Query `attempts` times sequentially and aggregate per resolver/record type.
    pub async fn resolve_repeat(
        &self,
        host: &str,
        record_type: DnsRecordType,
        attempts: usize,
    ) -> Vec<DnsRepeatResult> {
        let mut per_resolver: Vec<(ResolverKind, Vec<DnsObservation>)> = Vec::new();
        for _ in 0..attempts {
            let obs = self.resolve(host, record_type).await;
            for o in obs {
                let key = o.resolver.clone();
                match per_resolver.iter_mut().find(|(r, _)| *r == key) {
                    Some((_, bucket)) => bucket.push(o),
                    None => per_resolver.push((key, vec![o])),
                }
            }
        }

        let mut out = Vec::with_capacity(per_resolver.len());
        for (_resolver, bucket) in per_resolver {
            out.push(aggregate_repeat(&bucket, record_type, attempts));
        }
        out.sort_by_key(|r| resolver_sort_key(&r.resolver));
        out
    }
}

const ENDPOINT_FAMILY_GRACE: Duration = Duration::from_millis(10);

async fn acquire_limit(limit: Option<&Arc<tokio::sync::Semaphore>>) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match limit {
        Some(semaphore) => semaphore.clone().acquire_owned().await.ok(),
        None => None,
    }
}

fn has_address(obs: &DnsObservation) -> bool {
    obs.error.is_none() && obs.records.iter().any(|record| record.address().is_some())
}

pub(super) fn no_resolver_observation(host: &str, record_type: DnsRecordType) -> DnsObservation {
    DnsObservation {
        hostname: host.to_string(),
        resolver: ResolverKind::System,
        record_type,
        records: Vec::new(),
        ttl: None,
        latency_ms: None,
        error: Some(ProbeError {
            kind: FailureKind::Dns,
            message: "no DNS resolver available (system resolver configuration could not be read and no custom server was constructed)".to_string(),
            stage: Some(ProbeStage::Dns),
        }),
    }
}

pub(super) fn resolver_sort_key(resolver: &ResolverKind) -> (u8, String) {
    let rank = match resolver {
        ResolverKind::System => 0,
        ResolverKind::Custom(_) => 1,
        ResolverKind::Doh(_) => 2,
        ResolverKind::Dot(_) => 3,
    };
    (rank, resolver.label())
}

/// Aggregate repeated DNS observations into a [`DnsRepeatResult`].
#[must_use]
pub fn aggregate_repeat(bucket: &[DnsObservation], record_type: DnsRecordType, attempts: usize) -> DnsRepeatResult {
    let mut latency = crate::model::LatencyStats::default();
    let mut failures: HashMap<FailureKind, usize> = HashMap::new();
    let mut successes = 0usize;
    let mut failed = 0usize;
    let mut min_ttl: Option<u32> = None;
    for obs in bucket {
        if let Some(ms) = obs.latency_ms {
            successes += 1;
            latency.push(ms);
            if let Some(t) = obs.ttl {
                min_ttl = Some(min_ttl.map_or(t, |m| m.min(t)));
            }
        } else {
            failed += 1;
            let kind = obs.error.as_ref().map_or(FailureKind::Unknown, |err| err.kind);
            *failures.entry(kind).or_default() += 1;
        }
    }
    let accounted = successes + failed;
    let attempts = attempts.max(accounted);
    let unobserved = attempts - accounted;
    if unobserved > 0 {
        failed += unobserved;
        *failures.entry(FailureKind::Unknown).or_default() += unobserved;
    }
    let mut failure_counts: Vec<crate::model::FailureCount> = failures
        .into_iter()
        .map(|(kind, count)| crate::model::FailureCount { kind, count })
        .collect();
    failure_counts.sort_by_key(|f| (std::cmp::Reverse(f.count), f.kind as u8));
    DnsRepeatResult {
        resolver: bucket.first().map_or(ResolverKind::System, |o| o.resolver.clone()),
        record_type,
        attempts,
        successes,
        failures: failed,
        success_rate: if attempts == 0 {
            0.0
        } else {
            successes as f64 / attempts as f64
        },
        latency: latency.summarize(),
        failure_counts,
        ttl: min_ttl,
    }
}

pub(super) fn interleave_addresses(v4: Vec<IpAddr>, v6: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    let mut v6 = v6.into_iter();
    for ip4 in v4 {
        out.push(ip4);
        if let Some(ip6) = v6.next() {
            out.push(ip6);
        }
    }
    out.extend(v6);
    out
}

pub(super) fn name_server_config(server: SocketAddr, protocol: ProtocolConfig) -> NameServerConfig {
    let mut connection = ConnectionConfig::new(protocol);
    connection.port = server.port();
    NameServerConfig::new(server.ip(), true, vec![connection])
}

async fn lookup_cname(resolver: &TokioResolver, name: &Name) -> Result<Option<Name>, hickory_resolver::net::NetError> {
    let lookup = match resolver.lookup(name.clone(), RecordType::CNAME).await {
        Ok(lookup) => lookup,
        Err(err) if is_nodata(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(lookup.answers().iter().find_map(|rec| {
        let RData::CNAME(cname) = &rec.data else {
            return None;
        };
        super::wire::names_equal_ci(&rec.name, name).then(|| cname.0.clone())
    }))
}

async fn verify_nodata(
    resolver: &TokioResolver,
    host: &str,
    record_type: DnsRecordType,
    no_records: &hickory_resolver::net::NoRecords,
) -> Result<(), hickory_resolver::net::NetError> {
    if record_type == DnsRecordType::Cname {
        return Ok(());
    }
    let Ok(requested) = Name::from_utf8(host) else {
        return Ok(());
    };
    let expected = no_records.query.name();
    let mut current = requested.clone();
    let mut seen = vec![current.clone()];
    for _ in 0..=8 {
        if super::wire::names_equal_ci(&current, expected) {
            if no_records.soa.is_some() {
                return Ok(());
            }
            return match lookup_cname(resolver, &current).await? {
                None => Ok(()),
                Some(target) => Err(walk_cname_tail(resolver, target, seen).await),
            };
        }
        let Some(target) = lookup_cname(resolver, &current).await? else {
            if super::wire::names_equal_ci(&current, &requested) && is_search_expanded(expected, &requested) {
                return Ok(());
            }
            return Err(hickory_resolver::net::NetError::Message(
                "DNS response reported NODATA after an unverified CNAME chain",
            ));
        };
        if seen.iter().any(|name| super::wire::names_equal_ci(name, &target)) {
            return Err(hickory_resolver::net::NetError::Message("DNS CNAME loop detected"));
        }
        seen.push(target.clone());
        current = target;
    }
    Err(hickory_resolver::net::NetError::Message(
        "DNS CNAME chain exceeds maximum depth",
    ))
}

pub(super) fn is_search_expanded(expected: &Name, requested: &Name) -> bool {
    let requested = name_text(requested).to_ascii_lowercase();
    let expected = name_text(expected).to_ascii_lowercase();
    expected.len() > requested.len()
        && expected.starts_with(&requested)
        && expected.as_bytes().get(requested.len()) == Some(&b'.')
}

async fn walk_cname_tail(
    resolver: &TokioResolver,
    mut current: Name,
    mut seen: Vec<Name>,
) -> hickory_resolver::net::NetError {
    for _ in 0..8 {
        if seen.iter().any(|name| super::wire::names_equal_ci(name, &current)) {
            return hickory_resolver::net::NetError::Message("DNS CNAME loop detected");
        }
        seen.push(current.clone());
        match lookup_cname(resolver, &current).await {
            Ok(Some(next)) => current = next,
            Ok(None) => {
                return hickory_resolver::net::NetError::Message("DNS CNAME chain exceeds maximum depth");
            }
            Err(err) => return err,
        }
    }
    hickory_resolver::net::NetError::Message("DNS CNAME chain exceeds maximum depth")
}

pub(super) const fn is_nodata(err: &hickory_resolver::net::NetError) -> bool {
    matches!(
        err,
        hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
            hickory_resolver::net::NoRecords {
                response_code: ResponseCode::NoError,
                ..
            }
        ))
    )
}

async fn query(
    resolver: TokioResolver,
    timeout: Duration,
    kind: ResolverKind,
    host: String,
    record_type: DnsRecordType,
) -> DnsObservation {
    let start = Instant::now();
    let outcome = tokio::time::timeout(timeout, resolver_lookup(&resolver, &host, record_type)).await;

    let (latency_ms, records, ttl, error) = match outcome {
        Ok(Ok((records, ttl))) => (Some(start.elapsed().as_millis() as u64), records, ttl, None),
        Ok(Err(e)) if is_nodata(&e) => (Some(start.elapsed().as_millis() as u64), Vec::new(), None, None),
        Ok(Err(e)) => (
            None,
            Vec::new(),
            None,
            Some(net_error_probe_error(&host, record_type, timeout, &e)),
        ),
        Err(_elapsed) => (
            None,
            Vec::new(),
            None,
            Some(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("dns lookup of {host} ({record_type}) timed out after {timeout:?}"),
                stage: Some(ProbeStage::Dns),
            }),
        ),
    };

    DnsObservation {
        hostname: host,
        resolver: kind,
        record_type,
        latency_ms,
        ttl,
        records,
        error,
    }
}

pub(super) fn should_fallback_to_tcp(err: &hickory_resolver::net::NetError) -> bool {
    err.is_transport_error()
        || matches!(
            err,
            hickory_resolver::net::NetError::Truncated
                | hickory_resolver::net::NetError::QueryCaseMismatch
                | hickory_resolver::net::NetError::Busy
        )
}

enum CustomAttempt {
    Success(Vec<DnsRecord>, Option<u32>),
    Nodata,
    Error(hickory_resolver::net::NetError),
}

fn is_hickory_special_use(host: &str) -> bool {
    use hickory_resolver::proto::rr::domain::usage::{
        IN_ADDR_ARPA_127, INVALID, IP6_ARPA_1, LOCAL, LOCALHOST, ONION, ResolverUsage,
    };
    let Ok(name) = Name::from_utf8(host) else {
        return false;
    };
    let usage = if LOCALHOST.zone_of(&name) || IN_ADDR_ARPA_127.zone_of(&name) || IP6_ARPA_1.zone_of(&name) {
        &*LOCALHOST
    } else if INVALID.zone_of(&name) {
        &*INVALID
    } else if LOCAL.zone_of(&name) {
        &*LOCAL
    } else if ONION.zone_of(&name) {
        &*ONION
    } else {
        return false;
    };
    matches!(usage.resolver(), ResolverUsage::Loopback | ResolverUsage::NxDomain)
}

const fn response_is_truncated(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[2] & 0x02 != 0
}

fn custom_dns_timeout_error(server: SocketAddr, timeout: Duration) -> ProbeError {
    ProbeError {
        kind: FailureKind::Timeout,
        message: format!("dns lookup via custom server {server} timed out after {timeout:?}"),
        stage: Some(ProbeStage::Dns),
    }
}

async fn raw_udp_exchange(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, ProbeError> {
    use tokio::net::UdpSocket;
    let bind_addr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let udp = UdpSocket::bind(bind_addr).await.map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("udp bind for {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    udp.connect(server).await.map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("udp connect to {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), udp.send(query))
        .await
        .map_err(|_| custom_dns_timeout_error(server, timeout))?
        .map_err(|e| ProbeError {
            kind: crate::tcp::classify_io_error(&e),
            message: format!("dns udp send to {server} failed: {e}"),
            stage: Some(ProbeStage::Dns),
        })?;
    let mut buf = vec![0u8; u16::MAX as usize];
    let n = tokio::time::timeout(crate::time::remaining_timeout(deadline, timeout), udp.recv(&mut buf))
        .await
        .map_err(|_| custom_dns_timeout_error(server, timeout))?
        .map_err(|e| ProbeError {
            kind: crate::tcp::classify_io_error(&e),
            message: format!("dns udp receive from {server} failed: {e}"),
            stage: Some(ProbeStage::Dns),
        })?;
    buf.truncate(n);
    Ok(buf)
}

async fn raw_tcp_exchange(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, ProbeError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let mut stream = tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        TcpStream::connect(server),
    )
    .await
    .map_err(|_| custom_dns_timeout_error(server, timeout))?
    .map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("dns tcp connect to {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    let Ok(len) = u16::try_from(query.len()) else {
        return Err(ProbeError {
            kind: FailureKind::Protocol,
            message: format!("DNS query is too large for a TCP length prefix ({} bytes)", query.len()),
            stage: Some(ProbeStage::Dns),
        });
    };
    let mut wire = Vec::with_capacity(2 + query.len());
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(query);
    tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        stream.write_all(&wire),
    )
    .await
    .map_err(|_| custom_dns_timeout_error(server, timeout))?
    .map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("dns tcp write to {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    let mut header = [0u8; 2];
    tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        stream.read_exact(&mut header),
    )
    .await
    .map_err(|_| custom_dns_timeout_error(server, timeout))?
    .map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("dns tcp read from {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    let resp_len = usize::from(u16::from_be_bytes(header));
    let mut body = vec![0u8; resp_len];
    tokio::time::timeout(
        crate::time::remaining_timeout(deadline, timeout),
        stream.read_exact(&mut body),
    )
    .await
    .map_err(|_| custom_dns_timeout_error(server, timeout))?
    .map_err(|e| ProbeError {
        kind: crate::tcp::classify_io_error(&e),
        message: format!("dns tcp read from {server} failed: {e}"),
        stage: Some(ProbeStage::Dns),
    })?;
    Ok(body)
}

async fn query_special_use_custom(
    server: SocketAddr,
    host: String,
    record_type: DnsRecordType,
    timeout: Duration,
) -> DnsObservation {
    let start = Instant::now();
    let deadline = start.checked_add(timeout);
    let base = DnsObservation {
        hostname: host.clone(),
        resolver: ResolverKind::Custom(server),
        record_type,
        records: Vec::new(),
        ttl: None,
        latency_ms: None,
        error: None,
    };
    let fail = |kind, message| DnsObservation {
        error: Some(ProbeError {
            kind,
            message,
            stage: Some(ProbeStage::Dns),
        }),
        ..base.clone()
    };
    let finish = |bytes: &[u8]| {
        super::wire::finish_wire_response(
            "custom",
            &server.to_string(),
            &host,
            record_type,
            bytes,
            start,
            base.clone(),
        )
    };
    let query = match super::wire::build_query(&host, record_type) {
        Ok(query) => query,
        Err(message) => return fail(FailureKind::Protocol, message),
    };

    let udp = raw_udp_exchange(server, &query, timeout, deadline);
    let tcp = async {
        tokio::time::sleep(timeout / 2).await;
        raw_tcp_exchange(server, &query, timeout, deadline).await
    };
    tokio::pin!(udp);
    tokio::pin!(tcp);
    let mut udp_done = false;
    let mut tcp_done = false;
    let mut last_err = None;
    loop {
        if udp_done && tcp_done {
            break;
        }
        tokio::select! {
            res = &mut udp, if !udp_done => {
                udp_done = true;
                match res {
                    Ok(bytes) if !response_is_truncated(&bytes) => return finish(&bytes),
                    Ok(_) => {}
                    Err(err) => last_err = Some(err),
                }
            }
            res = &mut tcp, if !tcp_done => {
                tcp_done = true;
                match res {
                    Ok(bytes) => return finish(&bytes),
                    Err(err) => last_err = Some(err),
                }
            }
        }
    }
    let err = last_err.unwrap_or_else(|| custom_dns_timeout_error(server, timeout));
    fail(err.kind, err.message)
}

async fn query_custom(
    server: SocketAddr,
    resolvers: CustomResolvers,
    timeout: Duration,
    host: String,
    record_type: DnsRecordType,
) -> DnsObservation {
    if is_hickory_special_use(&host) {
        return query_special_use_custom(server, host, record_type, timeout).await;
    }
    let start = Instant::now();
    let make = |latency_ms, records, ttl, error| DnsObservation {
        hostname: host.clone(),
        resolver: ResolverKind::Custom(server),
        record_type,
        records,
        ttl,
        latency_ms,
        error,
    };
    let udp = resolver_lookup(&resolvers.udp, &host, record_type);
    let tcp = async {
        tokio::time::sleep(timeout / 2).await;
        resolver_lookup(&resolvers.tcp, &host, record_type).await
    };
    tokio::pin!(udp);
    tokio::pin!(tcp);
    let outcome = tokio::time::timeout(timeout, async {
        let mut udp_done = false;
        let mut tcp_done = false;
        let mut udp_err = None;
        let mut tcp_err = None;
        loop {
            if udp_done && tcp_done {
                return CustomAttempt::Error(udp_err.or(tcp_err).unwrap_or(hickory_resolver::net::NetError::Timeout));
            }
            tokio::select! {
                res = &mut udp, if !udp_done => {
                    udp_done = true;
                    match res {
                        Ok((records, ttl)) => return CustomAttempt::Success(records, ttl),
                        Err(err) if is_nodata(&err) => return CustomAttempt::Nodata,
                        Err(err) if !should_fallback_to_tcp(&err) => return CustomAttempt::Error(err),
                        Err(err) => udp_err = Some(err),
                    }
                }
                res = &mut tcp, if !tcp_done => {
                    tcp_done = true;
                    match res {
                        Ok((records, ttl)) => return CustomAttempt::Success(records, ttl),
                        Err(err) if is_nodata(&err) => return CustomAttempt::Nodata,
                        Err(err) => tcp_err = Some(err),
                    }
                }
            }
        }
    })
    .await;
    match outcome {
        Ok(CustomAttempt::Success(records, ttl)) => make(Some(start.elapsed().as_millis() as u64), records, ttl, None),
        Ok(CustomAttempt::Nodata) => make(Some(start.elapsed().as_millis() as u64), Vec::new(), None, None),
        Ok(CustomAttempt::Error(err)) => make(
            None,
            Vec::new(),
            None,
            Some(net_error_probe_error(&host, record_type, timeout, &err)),
        ),
        Err(_) => make(
            None,
            Vec::new(),
            None,
            Some(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("dns lookup of {host} ({record_type}) timed out after {timeout:?}"),
                stage: Some(ProbeStage::Dns),
            }),
        ),
    }
}

pub(super) fn net_error_probe_error(
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    err: &hickory_resolver::net::NetError,
) -> ProbeError {
    let kind = match err {
        hickory_resolver::net::NetError::Timeout => FailureKind::Timeout,
        hickory_resolver::net::NetError::Io(io_error) => crate::tcp::classify_io_error(io_error.as_ref()),
        _ => FailureKind::Dns,
    };
    ProbeError {
        kind,
        message: lookup_error_message(host, record_type, timeout, err),
        stage: Some(ProbeStage::Dns),
    }
}

pub(super) fn lookup_error_message(
    host: &str,
    record_type: DnsRecordType,
    timeout: Duration,
    err: &hickory_resolver::net::NetError,
) -> String {
    if matches!(err, hickory_resolver::net::NetError::Timeout) {
        format!("dns lookup of {host} ({record_type}) timed out after {timeout:?}")
    } else if err.is_nx_domain() {
        format!("{host} does not exist (NXDOMAIN)")
    } else if let hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(nr)) = err {
        format!("{host} resolution failed: resolver answered {:?}", nr.response_code)
    } else {
        err.to_string()
    }
}

pub(super) const fn proto_record_type(record_type: DnsRecordType) -> RecordType {
    match record_type {
        DnsRecordType::A => RecordType::A,
        DnsRecordType::Aaaa => RecordType::AAAA,
        DnsRecordType::Cname => RecordType::CNAME,
        DnsRecordType::Mx => RecordType::MX,
        DnsRecordType::Txt => RecordType::TXT,
        DnsRecordType::Ns => RecordType::NS,
        DnsRecordType::Soa => RecordType::SOA,
        DnsRecordType::Caa => RecordType::CAA,
        DnsRecordType::Srv => RecordType::SRV,
        DnsRecordType::Https => RecordType::HTTPS,
        DnsRecordType::Svcb => RecordType::SVCB,
        DnsRecordType::Ptr => RecordType::PTR,
    }
}

pub(super) fn name_text(name: &Name) -> String {
    if name.is_root() {
        return ".".to_string();
    }
    let text = name.to_string();
    text.strip_suffix('.').unwrap_or(&text).to_string()
}

async fn resolver_lookup(
    resolver: &TokioResolver,
    host: &str,
    record_type: DnsRecordType,
) -> Result<(Vec<DnsRecord>, Option<u32>), hickory_resolver::net::NetError> {
    let lookup = match resolver.lookup(host, proto_record_type(record_type)).await {
        Ok(lookup) => lookup,
        Err(err) => {
            if is_nodata(&err)
                && let hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(no_records)) =
                    &err
            {
                verify_nodata(resolver, host, record_type, no_records).await?;
            }
            return Err(err);
        }
    };
    let allowed = super::wire::allowed_cname_owner_keys(lookup.answers(), lookup.query().name());
    let mut records = Vec::new();
    let mut ttl = None;
    for rec in lookup.answers() {
        if let Some(record) = record_from_rdata(record_type, &rec.data) {
            if !allowed.contains(&super::wire::name_key(&rec.name)) {
                return Err(hickory_resolver::net::NetError::Message(
                    "DNS response contains an answer for an unrelated name",
                ));
            }
            if ttl.is_none() {
                ttl = Some(rec.ttl);
            }
            records.push(record);
        }
    }
    Ok((records, ttl))
}

pub(super) fn record_from_rdata(record_type: DnsRecordType, rdata: &RData) -> Option<DnsRecord> {
    match (record_type, rdata) {
        (DnsRecordType::A, RData::A(ip)) => Some(DnsRecord::A(**ip)),
        (DnsRecordType::Aaaa, RData::AAAA(ip)) => Some(DnsRecord::Aaaa(**ip)),
        (DnsRecordType::Cname, RData::CNAME(name)) => Some(DnsRecord::Cname(name_text(name))),
        (DnsRecordType::Mx, RData::MX(mx)) => Some(DnsRecord::Mx {
            preference: mx.preference,
            exchange: name_text(&mx.exchange),
        }),
        (DnsRecordType::Txt, RData::TXT(txt)) => {
            let mut bytes = Vec::new();
            for part in &txt.txt_data {
                bytes.extend_from_slice(part);
            }
            Some(DnsRecord::Txt(String::from_utf8_lossy(&bytes).into_owned()))
        }
        (DnsRecordType::Ns, RData::NS(name)) => Some(DnsRecord::Ns(name_text(name))),
        (DnsRecordType::Soa, RData::SOA(soa)) => Some(DnsRecord::Soa(format!(
            "{} {} serial {} refresh {} retry {} expire {} minimum {}",
            name_text(&soa.mname),
            name_text(&soa.rname),
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum
        ))),
        (DnsRecordType::Caa, RData::CAA(caa)) => {
            let flags = (u8::from(caa.issuer_critical) << 7) | caa.reserved_flags;
            Some(DnsRecord::Caa {
                flags,
                tag: caa.tag.clone(),
                value: String::from_utf8_lossy(&caa.value).into_owned(),
            })
        }
        (DnsRecordType::Ptr, RData::PTR(name)) => Some(DnsRecord::Ptr(name_text(name))),
        (DnsRecordType::Srv, RData::SRV(srv)) => Some(DnsRecord::Srv {
            priority: srv.priority,
            weight: srv.weight,
            port: srv.port,
            target: name_text(&srv.target),
        }),
        (DnsRecordType::Https, RData::HTTPS(https)) => Some(service_binding_record(&https.0)),
        (DnsRecordType::Svcb, RData::SVCB(svcb)) => Some(service_binding_record(svcb)),
        _ => None,
    }
}

fn service_binding_record(svcb: &hickory_resolver::proto::rr::rdata::SVCB) -> DnsRecord {
    use hickory_resolver::proto::rr::rdata::svcb::SvcParamValue;

    let params = svcb
        .svc_params
        .iter()
        .map(|(key, value)| match value {
            SvcParamValue::NoDefaultAlpn => key.to_string(),
            SvcParamValue::Alpn(alpn) => format!("{key}={}", alpn.0.join(",")),
            _ => format!("{key}={value}"),
        })
        .collect::<Vec<_>>()
        .join(" ");
    DnsRecord::Svc {
        priority: svcb.svc_priority,
        target: name_text(&svcb.target_name),
        params,
    }
}
