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
use std::time::{Duration, Instant};

/// Configured DNS resolvers (system plus custom servers).
#[derive(Clone)]
pub struct DnsClient {
    system: Option<TokioResolver>,
    custom: HashMap<SocketAddr, CustomResolvers>,
    timeout: Duration,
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
        }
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
                stage: None,
            });
        }

        let budget = timeout.max(Duration::from_millis(1));
        let per_family = (budget / 2).max(Duration::from_millis(1));
        let host_owned = host.to_string();
        let mut tasks = tokio::task::JoinSet::new();
        for handle in handles {
            let host = host_owned.clone();
            tasks.spawn(async move {
                let a = handle.query(per_family, host.clone(), DnsRecordType::A);
                let aaaa = handle.query(per_family, host, DnsRecordType::Aaaa);
                tokio::pin!(a);
                tokio::pin!(aaaa);
                let mut a_done = None;
                let mut aaaa_done = None;
                loop {
                    if a_done.is_some() && aaaa_done.is_some() {
                        return (a_done, aaaa_done);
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
                                return (Some(obs), sibling);
                            }
                            a_done = Some(obs);
                        }
                        obs = &mut aaaa, if aaaa_done.is_none() => {
                            if has_address(&obs) {
                                let sibling = match a_done.take() {
                                    Some(done) => Some(done),
                                    None => tokio::time::timeout(ENDPOINT_FAMILY_GRACE, &mut a).await.ok(),
                                };
                                return (sibling, Some(obs));
                            }
                            aaaa_done = Some(obs);
                        }
                        else => return (a_done, aaaa_done),
                    }
                }
            });
        }

        let lookup = async {
            let mut errors = Vec::new();
            let mut saw_timeout = false;
            let mut saw_other_error = false;
            while let Some(joined) = tasks.join_next().await {
                let Ok((a, aaaa)) = joined else {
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
                        errors.push(format!(
                            "{} ({}): {}",
                            obs.resolver.label(),
                            obs.record_type,
                            err.message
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
                    stage: None,
                });
            }
            let detail = if errors.is_empty() {
                String::new()
            } else {
                format!(" ({})", errors.join("; "))
            };
            Err(ProbeError {
                kind: FailureKind::Dns,
                message: format!("could not resolve DNS endpoint host {host:?} via configured resolvers{detail}"),
                stage: None,
            })
        };

        tokio::time::timeout(budget, lookup).await.unwrap_or_else(|_| {
            Err(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("resolving DNS endpoint host {host:?} timed out after {timeout:?}"),
                stage: None,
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
            tasks.spawn(query(
                resolver.clone(),
                self.timeout,
                ResolverKind::System,
                host.to_string(),
                record_type,
            ));
        }
        for (&server, resolvers) in &self.custom {
            tasks.spawn(query_custom(
                server,
                resolvers.clone(),
                self.timeout,
                host.to_string(),
                record_type,
            ));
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
        error: Some(ProbeError { kind: FailureKind::Dns, message: "no DNS resolver available (system resolver configuration could not be read and no custom server was constructed)"
            .to_string(), stage: None }),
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
    let lookup = match resolver.lookup(name_text(name), RecordType::CNAME).await {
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
    if super::wire::names_equal_ci(&requested, expected) {
        if no_records.soa.is_some() {
            return Ok(());
        }
        if lookup_cname(resolver, &requested).await?.is_some() {
            return Err(hickory_resolver::net::NetError::Message("DNS CNAME loop detected"));
        }
        return Ok(());
    }

    let mut current = requested;
    let mut seen = vec![current.clone()];
    for _ in 0..8 {
        if super::wire::names_equal_ci(&current, expected) {
            if lookup_cname(resolver, &current).await?.is_some() {
                return Err(hickory_resolver::net::NetError::Message("DNS CNAME loop detected"));
            }
            return Ok(());
        }
        let Some(target) = lookup_cname(resolver, &current).await? else {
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
                stage: None,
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

async fn query_custom(
    server: SocketAddr,
    resolvers: CustomResolvers,
    timeout: Duration,
    host: String,
    record_type: DnsRecordType,
) -> DnsObservation {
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
    let udp_budget = timeout / 2;
    match tokio::time::timeout(udp_budget, resolver_lookup(&resolvers.udp, &host, record_type)).await {
        Ok(Ok((records, ttl))) => {
            return make(Some(start.elapsed().as_millis() as u64), records, ttl, None);
        }
        Ok(Err(err)) if is_nodata(&err) => {
            return make(Some(start.elapsed().as_millis() as u64), Vec::new(), None, None);
        }
        Ok(Err(err)) if !should_fallback_to_tcp(&err) => {
            return make(
                None,
                Vec::new(),
                None,
                Some(net_error_probe_error(&host, record_type, timeout, &err)),
            );
        }
        Ok(Err(_)) | Err(_) => {}
    }
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return make(
            None,
            Vec::new(),
            None,
            Some(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("dns lookup of {host} ({record_type}) timed out after {timeout:?}"),
                stage: None,
            }),
        );
    }
    match tokio::time::timeout(remaining, resolver_lookup(&resolvers.tcp, &host, record_type)).await {
        Ok(Ok((records, ttl))) => make(Some(start.elapsed().as_millis() as u64), records, ttl, None),
        Ok(Err(err)) if is_nodata(&err) => make(Some(start.elapsed().as_millis() as u64), Vec::new(), None, None),
        Ok(Err(err)) => make(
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
                stage: None,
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

pub(super) fn wire_name_text(name: &Name) -> String {
    name_text(name)
}

async fn resolver_lookup(
    resolver: &TokioResolver,
    host: &str,
    record_type: DnsRecordType,
) -> Result<(Vec<DnsRecord>, Option<u32>), hickory_resolver::net::NetError> {
    let lookup = match resolver.lookup(host, proto_record_type(record_type)).await {
        Ok(lookup) => lookup,
        Err(err) => {
            if let hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(no_records)) =
                &err
            {
                verify_nodata(resolver, host, record_type, no_records).await?;
            }
            return Err(err);
        }
    };
    let mut allowed = vec![lookup.query().name().clone()];
    loop {
        let before = allowed.len();
        for rec in lookup.answers() {
            if let RData::CNAME(target) = &rec.data
                && allowed.iter().any(|name| super::wire::names_equal_ci(name, &rec.name))
                && !allowed.iter().any(|name| super::wire::names_equal_ci(name, &target.0))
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
    for rec in lookup.answers() {
        if let Some(record) = record_from_rdata(record_type, &rec.data) {
            if !allowed.iter().any(|name| super::wire::names_equal_ci(name, &rec.name)) {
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
    record_from_rdata_with(record_type, rdata, name_text)
}

pub(super) fn wire_record_from_rdata(record_type: DnsRecordType, rdata: &RData) -> Option<DnsRecord> {
    record_from_rdata_with(record_type, rdata, wire_name_text)
}

pub(super) fn record_from_rdata_with(
    record_type: DnsRecordType,
    rdata: &RData,
    name_of: fn(&Name) -> String,
) -> Option<DnsRecord> {
    match (record_type, rdata) {
        (DnsRecordType::A, RData::A(ip)) => Some(DnsRecord::A(**ip)),
        (DnsRecordType::Aaaa, RData::AAAA(ip)) => Some(DnsRecord::Aaaa(**ip)),
        (DnsRecordType::Cname, RData::CNAME(name)) => Some(DnsRecord::Cname(name_of(name))),
        (DnsRecordType::Mx, RData::MX(mx)) => Some(DnsRecord::Mx {
            preference: mx.preference,
            exchange: name_of(&mx.exchange),
        }),
        (DnsRecordType::Txt, RData::TXT(txt)) => {
            let mut bytes = Vec::new();
            for part in &txt.txt_data {
                bytes.extend_from_slice(part);
            }
            Some(DnsRecord::Txt(String::from_utf8_lossy(&bytes).into_owned()))
        }
        (DnsRecordType::Ns, RData::NS(name)) => Some(DnsRecord::Ns(name_of(name))),
        (DnsRecordType::Soa, RData::SOA(soa)) => Some(DnsRecord::Soa(format!(
            "{} {} serial {} refresh {} retry {} expire {} minimum {}",
            name_of(&soa.mname),
            name_of(&soa.rname),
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
        (DnsRecordType::Ptr, RData::PTR(name)) => Some(DnsRecord::Ptr(name_of(name))),
        (DnsRecordType::Srv, RData::SRV(srv)) => Some(DnsRecord::Srv {
            priority: srv.priority,
            weight: srv.weight,
            port: srv.port,
            target: name_of(&srv.target),
        }),
        _ => None,
    }
}
