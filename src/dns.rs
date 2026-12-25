use crate::model::{
    DnsObservation, DnsRecord, DnsRecordType, DnsRepeatResult, FailureKind, ProbeError, ProbeStage, ResolverKind,
};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ProtocolConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Configured DNS resolvers (system plus custom servers).
#[derive(Clone)]
pub struct DnsClient {
    system: Option<TokioResolver>,
    custom: HashMap<SocketAddr, CustomResolvers>,
    timeout: Duration,
}

#[derive(Clone)]
struct CustomResolvers {
    udp: TokioResolver,
    tcp: TokioResolver,
}

impl DnsClient {
    /// Build a DNS client for the system resolver plus `custom_servers`.
    #[must_use]
    pub fn new(custom_servers: &[SocketAddr], timeout: Duration, attempts: usize) -> Self {
        let apply_options = |out: &mut ResolverOpts| {
            out.timeout = timeout;
            out.attempts = attempts.max(1);
            out.cache_size = 0;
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
            if let Ok(obs) = res {
                results.push(obs);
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

fn no_resolver_observation(host: &str, record_type: DnsRecordType) -> DnsObservation {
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

fn resolver_sort_key(resolver: &ResolverKind) -> (u8, String) {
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

fn name_server_config(server: SocketAddr, protocol: ProtocolConfig) -> NameServerConfig {
    let mut connection = ConnectionConfig::new(protocol);
    connection.port = server.port();
    NameServerConfig::new(server.ip(), true, vec![connection])
}

const fn is_nodata(err: &hickory_resolver::net::NetError) -> bool {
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

fn should_fallback_to_tcp(err: &hickory_resolver::net::NetError) -> bool {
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

fn net_error_probe_error(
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

fn lookup_error_message(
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

const fn proto_record_type(record_type: DnsRecordType) -> RecordType {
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

fn name_text(name: &Name) -> String {
    let text = name.to_string();
    text.strip_suffix('.').unwrap_or(&text).to_string()
}

fn wire_name_text(name: &Name) -> String {
    let mut out = String::new();
    for (idx, label) in name.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
    }
    if out.is_empty() { ".".to_string() } else { out }
}

async fn resolver_lookup(
    resolver: &TokioResolver,
    host: &str,
    record_type: DnsRecordType,
) -> Result<(Vec<DnsRecord>, Option<u32>), hickory_resolver::net::NetError> {
    let lookup = resolver.lookup(host, proto_record_type(record_type)).await?;
    let mut records = Vec::new();
    let mut ttl = None;
    for rec in lookup.answers() {
        if let Some(record) = record_from_rdata(record_type, &rec.data) {
            if ttl.is_none() {
                ttl = Some(rec.ttl);
            }
            records.push(record);
        }
    }
    Ok((records, ttl))
}

fn record_from_rdata(record_type: DnsRecordType, rdata: &RData) -> Option<DnsRecord> {
    record_from_rdata_with(record_type, rdata, name_text)
}

fn wire_record_from_rdata(record_type: DnsRecordType, rdata: &RData) -> Option<DnsRecord> {
    record_from_rdata_with(record_type, rdata, wire_name_text)
}

fn record_from_rdata_with(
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

const DOH_MAX_BODY: usize = 64 * 1024;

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
            let why = if e.to_string().contains("length limit exceeded") {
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
const fn rcode_name(rcode: u16) -> &'static str {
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

fn parse_endpoint_port(text: &str, label: &str, endpoint: &str) -> Result<u16, String> {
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

fn validate_endpoint_text(value: &str, label: &str) -> Result<(), String> {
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

fn parse_doh_url(url: &str) -> Result<(String, u16, String), String> {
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

fn validate_endpoint_host(host: &str, label: &str, endpoint: &str) -> Result<(), String> {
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

const ENDPOINT_DNS_TTL: Duration = Duration::from_secs(30);

type EndpointCache = HashMap<String, (Instant, Vec<IpAddr>)>;

static ENDPOINT_DNS_CACHE: LazyLock<Mutex<EndpointCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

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

fn clear_endpoint_cache(host: &str) {
    ENDPOINT_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&host.to_ascii_lowercase());
}

fn parse_dot_endpoint(endpoint: &str) -> Result<(String, u16), String> {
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

fn build_query(host: &str, record_type: DnsRecordType) -> Result<Vec<u8>, String> {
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
struct ParsedDnsResponse {
    id: u16,
    question: Option<Query>,
    rcode: u16,
    ttl: Option<u32>,
    records: Vec<DnsRecord>,
    saw_cname: bool,
}

fn parse_dns_response(bytes: &[u8], want: DnsRecordType) -> Result<ParsedDnsResponse, String> {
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

fn names_equal_ci(a: &Name, b: &Name) -> bool {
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

fn response_matches_query(parsed: &ParsedDnsResponse, host: &str, record_type: DnsRecordType) -> Result<(), String> {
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

fn base64url(bytes: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Arc;

    #[test]
    fn build_query_accepts_a_single_trailing_root_dot() {
        let bare = build_query("example.com", DnsRecordType::A).unwrap();
        let trailing = build_query("example.com.", DnsRecordType::A).unwrap();
        assert_eq!(bare, trailing, "a trailing root dot must not change the question");
        assert!(build_query("example.com..", DnsRecordType::A).is_err());
        assert!(build_query(".", DnsRecordType::A).is_err());
        let mut expected = vec![7];
        expected.extend_from_slice(b"example");
        expected.push(3);
        expected.extend_from_slice(b"com");
        expected.push(0);
        assert!(trailing[12..].starts_with(&expected));
    }

    fn addr_rec(ip: &str) -> DnsRecord {
        match ip.parse::<IpAddr>().unwrap() {
            IpAddr::V4(v) => DnsRecord::A(v),
            IpAddr::V6(v) => DnsRecord::Aaaa(v),
        }
    }

    struct FakeDns {
        addr: SocketAddr,
    }

    impl FakeDns {
        fn start(ipv4: &[&str], ipv6: &[&str]) -> Self {
            let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
            let ipv6: Vec<IpAddr> = ipv6.iter().map(|a| a.parse().unwrap()).collect();
            Self::spawn(move |query| fake_dns_response(query, &ipv4, &ipv6))
        }

        fn start_nxdomain() -> Self {
            Self::spawn(fake_nxdomain_response)
        }

        fn spawn(build: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> Self {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("bind fake dns server"));
            let addr = sock.local_addr().expect("fake dns local addr");
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    if let Some(resp) = build(&buf[..n]) {
                        let _ = sock.send_to(&resp, peer);
                    }
                }
            });
            Self { addr }
        }

        fn addr(&self) -> SocketAddr {
            self.addr
        }
    }

    fn fake_dns_response(query: &[u8], ipv4: &[IpAddr], ipv6: &[IpAddr]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let id = [query[0], query[1]];
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount == 0 {
            return None;
        }
        let mut pos = 12;
        loop {
            let len = *query.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 {
                return None; // no compression in the query
            }
            pos += len;
        }
        let question = &query[12..pos + 4];
        let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);

        let answers: Vec<IpAddr> = match qtype {
            1 => ipv4.to_vec(),  // A
            28 => ipv6.to_vec(), // AAAA
            _ => Vec::new(),
        };

        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&id);
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA, NOERROR
        out.extend_from_slice(&qdcount.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        out.extend_from_slice(question);
        for ip in &answers {
            out.extend_from_slice(&[0xC0, 0x0C]); // name pointer -> question name
            let type_code: u16 = if ip.is_ipv4() { 1 } else { 28 };
            let rdlen: u16 = if ip.is_ipv4() { 4 } else { 16 };
            out.extend_from_slice(&type_code.to_be_bytes());
            out.extend_from_slice(&[0, 1]); // class IN
            out.extend_from_slice(&60u32.to_be_bytes()); // TTL
            out.extend_from_slice(&rdlen.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
            }
        }
        Some(out)
    }

    fn fake_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
        let mut resp = fake_dns_response(query, &[], &[])?;
        resp[3] = 0x83; // flags: QR|RD|RA, rcode NXDomain
        Some(resp)
    }

    fn custom(servers: &[SocketAddr], timeout: Duration) -> DnsClient {
        DnsClient::new(servers, timeout, 1)
    }

    #[tokio::test]
    async fn resolves_a_records_from_custom_server() {
        let fake = FakeDns::start(&["192.0.2.1", "192.0.2.2"], &[]);
        let client = custom(&[fake.addr()], Duration::from_secs(2));
        let obs = client.resolve("host.example", DnsRecordType::A).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver observation");
        assert!(o.error.is_none(), "unexpected error: {:?}", o.error);
        let expected: Vec<DnsRecord> = vec![addr_rec("192.0.2.1"), addr_rec("192.0.2.2")];
        assert_eq!(o.records, expected);
        assert!(o.latency_ms.is_some());
        assert_eq!(o.record_type, DnsRecordType::A);
    }

    #[tokio::test]
    async fn custom_server_nxdomain_is_a_failure_not_nodata() {
        let fake = FakeDns::start_nxdomain();
        let client = custom(&[fake.addr()], Duration::from_secs(2));
        let obs = client.resolve("missing.example", DnsRecordType::A).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver observation");
        assert!(o.latency_ms.is_none(), "NXDOMAIN must not count as success: {o:?}");
        assert!(o.records.is_empty(), "NXDOMAIN has no records: {o:?}");
        let err = o.error.as_ref().expect("NXDOMAIN must carry an error");
        assert_eq!(err.kind, FailureKind::Dns);
        assert!(err.message.contains("NXDOMAIN"), "error must name NXDOMAIN: {err:?}");
    }

    #[tokio::test]
    async fn custom_server_falls_back_to_tcp_when_udp_is_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp-only dns server");
        let addr = listener.local_addr().expect("tcp dns local addr");
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if stream.read_exact(&mut query).await.is_err() {
                return;
            }
            let Some(response) = fake_dns_response(&query, &["192.0.2.9".parse().unwrap()], &[]) else {
                return;
            };
            let _ = stream.write_all(&(response.len() as u16).to_be_bytes()).await;
            let _ = stream.write_all(&response).await;
        });
        let client = custom(&[addr], Duration::from_secs(2));
        let obs = client.resolve("host.example", DnsRecordType::A).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(addr))
            .expect("custom resolver observation");
        assert!(o.error.is_none(), "TCP fallback should resolve: {:?}", o.error);
        assert_eq!(o.records, vec![addr_rec("192.0.2.9")]);
        server.abort();
    }

    #[tokio::test]
    async fn resolves_aaaa_records_from_custom_server() {
        let fake = FakeDns::start(&[], &["2001:db8::1"]);
        let client = custom(&[fake.addr()], Duration::from_secs(2));
        let obs = client.resolve("host.example", DnsRecordType::Aaaa).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver observation");
        assert!(o.error.is_none(), "unexpected error: {:?}", o.error);
        assert_eq!(o.records, vec![addr_rec("2001:db8::1")]);
        assert_eq!(o.record_type, DnsRecordType::Aaaa);
    }

    #[tokio::test]
    async fn resolve_repeat_aggregates_per_resolver_successes_and_latency() {
        let fake = FakeDns::start(&["192.0.2.1"], &[]);
        let client = custom(&[fake.addr()], Duration::from_secs(2));
        let results = client.resolve_repeat("host.example", DnsRecordType::A, 5).await;
        let r = results
            .iter()
            .find(|r| r.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver repeat row");
        assert_eq!(r.record_type, DnsRecordType::A);
        assert_eq!(r.attempts, 5);
        assert_eq!(r.successes, 5, "all five queries should succeed: {r:?}");
        assert_eq!(r.failures, 0, "no failures expected: {r:?}");
        assert!(r.failure_counts.is_empty(), "no failure kinds: {r:?}");
        assert_eq!(r.latency.count, 5, "five latency samples: {r:?}");
        assert!(r.latency.min.is_some() && r.latency.max.is_some());

        assert!(
            results.iter().any(|r| r.resolver == ResolverKind::Custom(fake.addr())),
            "custom row must be present: {results:?}"
        );
    }

    #[test]
    fn nodata_requires_the_noerror_response_code() {
        let query = Query::query(Name::from_utf8("host.example").unwrap(), RecordType::A);
        let make = |code| {
            hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
                hickory_resolver::net::NoRecords::new(query.clone(), code),
            ))
        };
        assert!(is_nodata(&make(ResponseCode::NoError)));
        assert!(!is_nodata(&make(ResponseCode::NXDomain)));
        assert!(!is_nodata(&make(ResponseCode::ServFail)));
        assert!(!is_nodata(&hickory_resolver::net::NetError::Timeout));
    }

    #[test]
    fn aggregate_repeat_counts_nodata_as_success() {
        let addr: SocketAddr = "192.0.2.53:53".parse().expect("static addr");
        let bucket = vec![
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::Aaaa,
                records: Vec::new(),
                ttl: None,
                latency_ms: Some(4),
                error: None,
            },
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::Aaaa,
                records: Vec::new(),
                ttl: None,
                latency_ms: Some(5),
                error: None,
            },
        ];
        let r = aggregate_repeat(&bucket, DnsRecordType::Aaaa, 2);
        assert_eq!(r.successes, 2);
        assert_eq!(r.failures, 0);
        assert_eq!(r.success_rate, 1.0);
        assert_eq!(r.latency.count, 2);
        assert_eq!(r.failure_counts, Vec::<crate::model::FailureCount>::new());
        assert_eq!(r.ttl, None);
    }

    #[test]
    fn aggregate_repeat_buckets_failures_and_keeps_resolver_identity() {
        use crate::model::ProbeError;
        let addr: SocketAddr = "192.0.2.53:53".parse().expect("static addr");
        let bucket = vec![
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::A,
                records: vec![addr_rec("192.0.2.1")],
                ttl: Some(60),
                latency_ms: Some(3),
                error: None,
            },
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::A,
                records: vec![addr_rec("192.0.2.2")],
                ttl: Some(30),
                latency_ms: Some(3),
                error: None,
            },
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::A,
                records: Vec::new(),
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: crate::model::FailureKind::Dns,
                    message: "SERVFAIL".into(),
                    stage: None,
                }),
            },
            DnsObservation {
                hostname: "host.example".into(),
                resolver: ResolverKind::Custom(addr),
                record_type: DnsRecordType::A,
                records: Vec::new(),
                ttl: None,
                latency_ms: None,
                error: Some(ProbeError {
                    kind: crate::model::FailureKind::Timeout,
                    message: "timed out".into(),
                    stage: None,
                }),
            },
        ];
        let r = aggregate_repeat(&bucket, DnsRecordType::A, 4);
        assert_eq!(r.resolver, ResolverKind::Custom(addr));
        assert_eq!(r.attempts, 4);
        assert_eq!(r.successes, 2);
        assert_eq!(r.failures, 2);
        assert_eq!(r.successes + r.failures, r.attempts);
        assert!((r.success_rate - 0.5).abs() < f64::EPSILON);
        assert_eq!(r.latency.count, 2);
        assert_eq!(r.latency.min, Some(3));
        assert_eq!(r.ttl, Some(30));
        let kinds: Vec<crate::model::FailureKind> = r.failure_counts.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&crate::model::FailureKind::Dns));
        assert!(kinds.contains(&crate::model::FailureKind::Timeout));
        assert!(r.failure_counts.iter().all(|f| f.count == 1));
        assert_eq!(r.failure_counts.iter().map(|f| f.count).sum::<usize>(), r.failures);

        let short = aggregate_repeat(&bucket[..2], DnsRecordType::A, 3);
        assert_eq!(short.attempts, 3);
        assert_eq!(short.successes, 2);
        assert_eq!(short.failures, 1);
        assert_eq!(short.failure_counts.len(), 1);
        assert_eq!(short.failure_counts[0].kind, crate::model::FailureKind::Unknown);
        assert_eq!(short.failure_counts[0].count, 1);
        assert_eq!(
            short.failure_counts.iter().map(|f| f.count).sum::<usize>(),
            short.failures
        );

        let overfull = aggregate_repeat(&bucket, DnsRecordType::A, 1);
        assert_eq!(overfull.attempts, 4);
        assert_eq!(overfull.successes + overfull.failures, overfull.attempts);
        assert!(overfull.success_rate <= 1.0);
    }

    #[test]
    fn wire_response_validation_checks_id_question_type_and_class() {
        let mut bytes = response_with(&[(1, vec![192, 0, 2, 1])]);
        bytes[0] = 0;
        bytes[1] = 0; // match build_query's fixed id 0
        let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
        assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_ok());
        assert!(
            response_matches_query(&parsed, "HOST.EXAMPLE", DnsRecordType::A).is_ok(),
            "DNS question matching is case-insensitive"
        );
        assert!(response_matches_query(&parsed, "other.example", DnsRecordType::A).is_err());
        assert!(response_matches_query(&parsed, "host.example", DnsRecordType::Aaaa).is_err());

        let mut wrong_id = bytes.clone();
        wrong_id[0] = 0x12;
        wrong_id[1] = 0x34;
        let parsed = parse_dns_response(&wrong_id, DnsRecordType::A).unwrap();
        assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_err());

        let mut wrong_qclass = bytes.clone();
        wrong_qclass[29] = 3; // question class CH instead of IN
        let parsed = parse_dns_response(&wrong_qclass, DnsRecordType::A).unwrap();
        assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_err());

        let mut wrong_answer_class = bytes;
        wrong_answer_class[35] = 3; // first answer class CH
        assert!(
            parse_dns_response(&wrong_answer_class, DnsRecordType::A).is_err(),
            "wanted-type answer records must be IN class"
        );
    }

    #[test]
    fn base64url_encodes_without_padding() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url(&[0xFB, 0xEF, 0xFF]), "--__");
    }

    #[test]
    fn doh_url_is_parsed_into_host_port_path() {
        assert_eq!(
            parse_doh_url("https://1.1.1.1/dns-query").unwrap(),
            ("1.1.1.1".to_string(), 443, "/dns-query".to_string())
        );
        assert_eq!(
            parse_doh_url("https://cloudflare-dns.com").unwrap(),
            ("cloudflare-dns.com".to_string(), 443, "/dns-query".to_string())
        );
        assert_eq!(
            parse_doh_url("https://dns.google:443/resolve").unwrap(),
            ("dns.google".to_string(), 443, "/resolve".to_string())
        );
        assert_eq!(
            parse_doh_url("https://[::1]:8853/dns-query").unwrap(),
            ("::1".to_string(), 8853, "/dns-query".to_string())
        );
        assert!(parse_doh_url("http://1.1.1.1/dns-query").is_err());
        assert!(parse_doh_url("https://").is_err());
        assert!(parse_doh_url("").is_err());
    }

    #[test]
    fn endpoint_parsers_reject_malformed_hosts() {
        for bad in [
            "https://user@doh.example/dns-query",
            "https://doh.example\\evil/dns-query",
            "https://doh..example/dns-query",
        ] {
            assert!(parse_doh_url(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
        }
        for bad in [
            "user@dns.example",
            "dns.example/path",
            "dns.example/path:853",
            "dns..example",
        ] {
            assert!(
                parse_dot_endpoint(bad).is_err(),
                "DoT endpoint {bad:?} must be rejected"
            );
        }
        assert!(parse_dot_endpoint("dns.example:853").is_ok());
        assert!(parse_doh_url("https://dns.example/dns-query").is_ok());
    }

    #[test]
    fn doh_url_strips_query_and_fragment_from_the_path() {
        assert_eq!(
            parse_doh_url("https://1.1.1.1/resolve?key=abc").unwrap(),
            ("1.1.1.1".to_string(), 443, "/resolve".to_string())
        );
        assert_eq!(
            parse_doh_url("https://1.1.1.1/resolve#frag").unwrap(),
            ("1.1.1.1".to_string(), 443, "/resolve".to_string())
        );
        assert_eq!(
            parse_doh_url("https://1.1.1.1/resolve?key=abc#frag").unwrap(),
            ("1.1.1.1".to_string(), 443, "/resolve".to_string())
        );
        assert_eq!(
            parse_doh_url("https://dns.example?key=abc").unwrap(),
            ("dns.example".to_string(), 443, "/dns-query".to_string())
        );
        assert_eq!(
            parse_doh_url("https://dns.example#frag").unwrap(),
            ("dns.example".to_string(), 443, "/dns-query".to_string())
        );
        assert_eq!(
            parse_doh_url("https://dns.example:8443?key=abc").unwrap(),
            ("dns.example".to_string(), 8443, "/dns-query".to_string())
        );
    }

    #[test]
    fn doh_url_rejects_malformed_authorities() {
        assert!(parse_doh_url("https://[::1/dns-query").is_err());
        assert!(parse_doh_url("https://1.1.1.1").is_ok());
        assert!(parse_doh_url("https://[::1]:dns/dns-query").is_err());
        assert!(parse_doh_url("https://example.com:port/dns-query").is_err());
        assert!(parse_doh_url("https://example.com:+443/dns-query").is_err());
        assert!(parse_doh_url("https://example.com:0/dns-query").is_err());
        assert!(parse_doh_url("https://[::1]:+443/dns-query").is_err());
        assert!(parse_doh_url("https://[dns.example]/dns-query").is_err());
        assert!(parse_doh_url("https://[]/dns-query").is_err());
        assert!(parse_doh_url("https://:443/dns-query").is_err());
        assert!(
            parse_doh_url("https://::1/dns-query").is_err(),
            "unbracketed IPv6 authority must be rejected up front"
        );
        assert!(parse_doh_url("https://a:b:c/dns-query").is_err());
    }

    #[test]
    fn no_resolver_fallback_is_a_real_dns_failure_observation() {
        let obs = no_resolver_observation("host.example", DnsRecordType::A);
        assert_eq!(obs.resolver, ResolverKind::System);
        assert_eq!(obs.records.len(), 0);
        let err = obs.error.expect("fallback must carry an error");
        assert_eq!(err.kind, FailureKind::Dns);
        assert!(err.message.contains("no DNS resolver available"));
    }

    #[test]
    fn query_builds_a_standard_message() {
        let q = build_query("host.example", DnsRecordType::A).unwrap();
        assert_eq!(&q[0..4], &[0, 0, 0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]); // AN/NS/AR
        assert_eq!(
            &q[12..],
            &[
                4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1
            ]
        );
        let q6 = build_query("host.example", DnsRecordType::Aaaa).unwrap();
        assert_eq!(&q6[q6.len() - 4..], &[0, 28, 0, 1]);
        let qptr = build_query("77.2.0.192.in-addr.arpa", DnsRecordType::Ptr).unwrap();
        assert_eq!(&qptr[qptr.len() - 4..], &[0, 12, 0, 1]);
        assert!(build_query("foo..example", DnsRecordType::A).is_err()); // empty label
        assert!(build_query(&"a".repeat(64), DnsRecordType::A).is_err()); // label > 63 bytes
        assert!(build_query("", DnsRecordType::A).is_err());
    }

    #[test]
    fn parses_answers_with_compression_pointers() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]); // header
        bytes.extend_from_slice(&[
            4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]); // name
        bytes.extend_from_slice(&[0, 1, 0, 1]); // qtype A, qclass IN
        bytes.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // ptr -> A
        bytes.extend_from_slice(&[192, 0, 2, 77]);
        bytes.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]); // ptr -> AAAA
        bytes.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77]);

        let a = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
        assert_eq!(a.rcode, 0, "NOERROR expected");
        assert_eq!(a.records, vec![addr_rec("192.0.2.77")]);
        let aaaa = parse_dns_response(&bytes, DnsRecordType::Aaaa).unwrap();
        assert_eq!(aaaa.rcode, 0);
        assert_eq!(aaaa.records, vec![addr_rec("2001:db8::77")]);

        let mut nxdomain = bytes.clone();
        nxdomain[3] = 0x80 | 0x03; // flags 0x8183, rcode NXDomain
        nxdomain[7] = 0; // ANCOUNT 0: NXDOMAIN carries no answers
        let nx = parse_dns_response(&nxdomain, DnsRecordType::A).unwrap();
        assert_eq!(nx.rcode, 3);
        assert_eq!(nx.records, Vec::<DnsRecord>::new());

        assert!(parse_dns_response(&bytes[..6], DnsRecordType::A).is_err());
        let mut bad = bytes.clone();
        bad[7] = 200; // ANCOUNT claims 200 answers: truncated -> rejected
        assert!(parse_dns_response(&bad, DnsRecordType::A).is_err());
        let looped = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0E, 0xC0, 0x0C];
        assert!(parse_dns_response(&looped, DnsRecordType::A).is_err());
    }

    #[test]
    fn parse_dns_response_rejects_query_echo_and_truncated_answers() {
        let mut echo = response_with(&[(1, vec![192, 0, 2, 1])]);
        echo[2] &= !0x80;
        let err = parse_dns_response(&echo, DnsRecordType::A).unwrap_err();
        assert!(err.contains("QR=0"), "unexpected error: {err}");

        let mut truncated = response_with(&[(1, vec![192, 0, 2, 1])]);
        truncated[2] |= 0x02; // TC=1
        let err = parse_dns_response(&truncated, DnsRecordType::A).unwrap_err();
        assert!(err.contains("TC=1"), "unexpected error: {err}");
    }

    #[test]
    fn name_matching_is_case_insensitive_and_display_drops_root_dot() {
        let a = Name::from_utf8("Host.Example").unwrap();
        let b = Name::from_utf8("host.example.").unwrap();
        assert!(names_equal_ci(&a, &b));
        assert!(!names_equal_ci(&a, &Name::from_utf8("other.example").unwrap()));
        assert_eq!(
            name_text(&Name::from_utf8("www.example.com.").unwrap()),
            "www.example.com"
        );
    }

    #[test]
    fn rcode_names_cover_common_codes() {
        assert_eq!(rcode_name(0), "NoError");
        assert_eq!(rcode_name(2), "ServFail");
        assert_eq!(rcode_name(3), "NXDomain");
        assert_eq!(rcode_name(5), "Refused");
        assert_eq!(rcode_name(16), "BADVERS");
        assert_eq!(rcode_name(23), "BADCOOKIE");
        assert_eq!(rcode_name(77), "UnknownError");
    }

    #[test]
    fn hickory_transport_errors_keep_their_failure_kind() {
        let io_error = hickory_resolver::net::NetError::Io(std::sync::Arc::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )));
        let mapped = net_error_probe_error("host.example", DnsRecordType::A, Duration::from_secs(1), &io_error);
        assert_eq!(mapped.kind, crate::model::FailureKind::ConnectionRefused);

        let timeout = net_error_probe_error(
            "host.example",
            DnsRecordType::A,
            Duration::from_secs(1),
            &hickory_resolver::net::NetError::Timeout,
        );
        assert_eq!(timeout.kind, crate::model::FailureKind::Timeout);

        let dns = net_error_probe_error(
            "host.example",
            DnsRecordType::A,
            Duration::from_secs(1),
            &hickory_resolver::net::NetError::Message("bad response"),
        );
        assert_eq!(dns.kind, crate::model::FailureKind::Dns);
    }

    #[test]
    fn doh_url_rejects_invalid_request_paths() {
        assert!(parse_doh_url("https://dns.example/a<b").is_err());
        assert!(validate_doh_endpoint("https://dns.example/a<b").is_err());
        assert!(parse_doh_url("https://dns.example/healthz").is_ok());
    }

    fn message_response(question_name: &str, answers: Vec<hickory_resolver::proto::rr::Record>) -> Vec<u8> {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.metadata.recursion_available = true;
        message.add_query(Query::query(
            Name::from_utf8(question_name).expect("valid question name"),
            RecordType::A,
        ));
        message.add_answers(answers);
        message.to_vec().expect("encode test response")
    }

    #[test]
    fn parse_rejects_wanted_answers_for_unrelated_owner_names() {
        use hickory_resolver::proto::rr::Record;
        use hickory_resolver::proto::rr::rdata::A;
        let unrelated = Record::from_rdata(
            Name::from_utf8("evil.example").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        );
        let bytes = message_response("host.example", vec![unrelated]);
        let err = parse_dns_response(&bytes, DnsRecordType::A).unwrap_err();
        assert!(err.contains("unrelated name"), "unexpected error: {err}");
    }

    #[test]
    fn parse_accepts_answers_owned_by_a_cname_chain_target() {
        use hickory_resolver::proto::rr::Record;
        use hickory_resolver::proto::rr::rdata::{A, CNAME};
        let cname = Record::from_rdata(
            Name::from_utf8("host.example").unwrap(),
            3600,
            RData::CNAME(CNAME(Name::from_utf8("target.example").unwrap())),
        );
        let address = Record::from_rdata(
            Name::from_utf8("target.example").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
        );
        let bytes = message_response("host.example", vec![cname, address]);
        let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 9))]);
        assert_eq!(parsed.ttl, Some(60));
        assert!(parsed.saw_cname);
    }

    #[test]
    fn parse_accepts_qdcount_zero_error_responses() {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.response_code = hickory_resolver::proto::op::ResponseCode::ServFail;
        let bytes = message.to_vec().expect("encode SERVFAIL");
        let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
        assert_eq!(parsed.rcode, 2);
        assert!(parsed.question.is_none());
        assert_eq!(parsed.records, Vec::<DnsRecord>::new());
        assert!(
            response_matches_query(&parsed, "host.example", DnsRecordType::A).is_ok(),
            "a QDCOUNT=0 error response is valid and surfaces its rcode"
        );
    }

    #[test]
    fn txt_split_utf8_characters_are_reassembled_before_decoding() {
        use hickory_resolver::proto::rr::rdata::TXT;
        let txt = RData::TXT(
            TXT::try_new([vec![b'c', b'a', b'f', 0xC3], vec![0xA9]].into_iter()).expect("valid split UTF-8 TXT"),
        );
        assert_eq!(
            record_from_rdata(DnsRecordType::Txt, &txt),
            Some(DnsRecord::Txt("café".into()))
        );
    }

    #[test]
    fn record_names_drop_the_trailing_root_dot_in_both_paths() {
        use hickory_resolver::proto::rr::rdata::CNAME;
        let target = Name::from_utf8("target.example.").unwrap();
        let cname = RData::CNAME(CNAME(target));
        assert_eq!(
            record_from_rdata(DnsRecordType::Cname, &cname),
            Some(DnsRecord::Cname("target.example".into()))
        );
        let parsed = parse_dns_response(&response_with(&[(5, vec![0xC0, 0x0C])]), DnsRecordType::Cname).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
    }

    fn response_with(answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        response_with_ttls(&answers.iter().map(|(t, d)| (*t, d.clone(), 60u32)).collect::<Vec<_>>())
    }

    fn response_with_ttls(answers: &[(u16, Vec<u8>, u32)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let ancount = answers.len() as u16;
        bytes.extend_from_slice(&[
            0x12,
            0x34,
            0x81,
            0x80,
            0,
            1,
            (ancount >> 8) as u8,
            (ancount as u8),
            0,
            0,
            0,
            0,
        ]);
        bytes.extend_from_slice(&[
            4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);
        bytes.extend_from_slice(&[0, 1, 0, 1]); // qtype A, qclass IN
        for (rtype, rdata, ttl) in answers {
            bytes.extend_from_slice(&[0xC0, 0x0C]); // owner name ptr -> question
            bytes.extend_from_slice(&rtype.to_be_bytes());
            bytes.extend_from_slice(&[0, 1]); // class IN
            bytes.extend_from_slice(&ttl.to_be_bytes());
            bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            bytes.extend_from_slice(rdata);
        }
        bytes
    }

    #[test]
    fn parse_dns_response_marks_a_cname_only_answer_as_not_nodata() {
        let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"

        let parsed = parse_dns_response(&response_with(&[(5, name_ptr.clone())]), DnsRecordType::A).unwrap();
        assert_eq!(parsed.records, Vec::<DnsRecord>::new(), "no A behind the CNAME");
        assert!(parsed.saw_cname, "a CNAME-only A answer is not plain NODATA");

        let parsed = parse_dns_response(&response_with(&[(16, vec![0])]), DnsRecordType::A).unwrap();
        assert_eq!(parsed.records, Vec::<DnsRecord>::new());
        assert!(!parsed.saw_cname, "a non-CNAME answer is plain NODATA");

        let parsed = parse_dns_response(&response_with(&[(5, name_ptr)]), DnsRecordType::Cname).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
        assert!(parsed.saw_cname);
    }

    #[test]
    fn parse_dns_response_decodes_wider_record_types() {
        let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"

        let parsed = parse_dns_response(&response_with(&[(5, name_ptr.clone())]), DnsRecordType::Cname).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
        let parsed = parse_dns_response(&response_with(&[(2, name_ptr.clone())]), DnsRecordType::Ns).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Ns("host.example".into())]);

        let parsed = parse_dns_response(&response_with(&[(12, name_ptr)]), DnsRecordType::Ptr).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Ptr("host.example".into())]);

        let mx = vec![0, 10, 0xC0, 0x0C];
        let parsed = parse_dns_response(&response_with(&[(15, mx)]), DnsRecordType::Mx).unwrap();
        assert_eq!(
            parsed.records,
            vec![DnsRecord::Mx {
                preference: 10,
                exchange: "host.example".into()
            }]
        );

        let txt = vec![6, b'v', b'=', b's', b'p', b'f', b'1'];
        let parsed = parse_dns_response(&response_with(&[(16, txt)]), DnsRecordType::Txt).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::Txt("v=spf1".into())]);

        let mut soa = vec![0xC0, 0x0C, 0xC0, 0x0C];
        soa.extend_from_slice(&2u32.to_be_bytes());
        soa.extend_from_slice(&3u32.to_be_bytes());
        soa.extend_from_slice(&4u32.to_be_bytes());
        soa.extend_from_slice(&5u32.to_be_bytes());
        soa.extend_from_slice(&6u32.to_be_bytes());
        let parsed = parse_dns_response(&response_with(&[(6, soa)]), DnsRecordType::Soa).unwrap();
        assert_eq!(
            parsed.records,
            vec![DnsRecord::Soa(
                "host.example host.example serial 2 refresh 3 retry 4 expire 5 minimum 6".into()
            )]
        );
    }

    #[test]
    fn parse_dns_response_captures_ttl() {
        let parsed = parse_dns_response(&response_with(&[(1, vec![192, 0, 2, 1])]), DnsRecordType::A).unwrap();
        assert_eq!(parsed.ttl, Some(60));
        assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1))]);
    }

    #[test]
    fn parse_dns_response_ttl_comes_from_the_wanted_record_type() {
        let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"
        let bytes = response_with_ttls(&[(5, name_ptr, 3600), (1, vec![192, 0, 2, 1], 300)]);
        let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
        assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1))]);
        assert_eq!(
            parsed.ttl,
            Some(300),
            "the TTL must be the A record's, not the leading CNAME's"
        );
    }

    #[test]
    fn parse_dns_response_decodes_caa_and_srv() {
        let mut caa = vec![0u8, 5];
        caa.extend_from_slice(b"issue");
        caa.extend_from_slice(b"letsencrypt.org");
        let parsed = parse_dns_response(&response_with(&[(257, caa)]), DnsRecordType::Caa).unwrap();
        assert_eq!(
            parsed.records,
            vec![DnsRecord::Caa {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into()
            }]
        );

        let srv = vec![0, 1, 0, 2, 0x1F, 0x90, 0xC0, 0x0C];
        let parsed = parse_dns_response(&response_with(&[(33, srv)]), DnsRecordType::Srv).unwrap();
        assert_eq!(
            parsed.records,
            vec![DnsRecord::Srv {
                priority: 1,
                weight: 2,
                port: 8080,
                target: "host.example".into()
            }]
        );
    }

    #[test]
    fn record_from_rdata_maps_txt_and_addresses_and_filters_mismatches() {
        use hickory_resolver::proto::rr::rdata::{A, TXT};
        let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(
            record_from_rdata(DnsRecordType::A, &a),
            Some(DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1)))
        );
        let txt = RData::TXT(TXT::try_new([b"v=spf1".to_vec()].into_iter()).expect("valid TXT"));
        assert_eq!(
            record_from_rdata(DnsRecordType::Txt, &txt),
            Some(DnsRecord::Txt("v=spf1".into()))
        );
        assert_eq!(record_from_rdata(DnsRecordType::Mx, &txt), None);
    }

    #[test]
    fn parse_dns_response_survives_arbitrary_fuzz_inputs() {
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        for _ in 0..3000 {
            let mut next = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state >> 32
            };
            let len = (next() % 300) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse_dns_response(&bytes, DnsRecordType::A);
            let _ = parse_dns_response(&bytes, DnsRecordType::Txt);
        }
    }

    #[test]
    fn dot_endpoint_is_parsed_into_host_port() {
        assert_eq!(parse_dot_endpoint("1.1.1.1").unwrap(), ("1.1.1.1".to_string(), 853));
        assert_eq!(
            parse_dot_endpoint("8.8.8.8:8853").unwrap(),
            ("8.8.8.8".to_string(), 8853)
        );
        assert_eq!(
            parse_dot_endpoint("dns.google").unwrap(),
            ("dns.google".to_string(), 853)
        );
        assert_eq!(parse_dot_endpoint("[::1]:8853").unwrap(), ("::1".to_string(), 8853));
        assert!(parse_dot_endpoint("").is_err());
        assert!(parse_dot_endpoint("::1").is_err(), "bare IPv6 needs brackets");
        assert!(parse_dot_endpoint("[::1").is_err(), "unterminated bracket");
        assert!(parse_dot_endpoint("host:notaport").is_err());
        assert!(parse_dot_endpoint("host:+853").is_err());
        assert!(parse_dot_endpoint("host:0").is_err());
        assert!(parse_dot_endpoint("[::1]:+853").is_err());
        assert!(parse_dot_endpoint("[dns.example]:853").is_err());
        assert!(parse_dot_endpoint("[]").is_err());
    }

    #[tokio::test]
    async fn unreachable_custom_server_reports_classified_failure() {
        let port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe port");
            s.local_addr().expect("probe local addr").port()
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let client = custom(&[addr], Duration::from_millis(300));
        let obs = client.resolve("host.example", DnsRecordType::A).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(addr))
            .expect("custom resolver observation");
        assert_eq!(o.records, Vec::<DnsRecord>::new());
        let err = o.error.as_ref().expect("expected a failure observation");
        assert!(
            matches!(
                err.kind,
                FailureKind::Timeout | FailureKind::ConnectionRefused | FailureKind::Dns
            ),
            "got unexpected failure kind: {err:?}"
        );
        assert!(o.latency_ms.is_none());
    }
}
