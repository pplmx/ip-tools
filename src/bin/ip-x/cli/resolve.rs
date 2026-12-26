use clap::ArgMatches;
use ip_x::dns::DnsClient;
use ip_x::model::{DnsObservation, DnsRecord, DnsRecordType, ResolverKind};
use ip_x::target::{Target, strip_host_brackets};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const MAX_TARGET_INPUT_BYTES: usize = 1024 * 1024;
const MAX_TARGET_COUNT: usize = 10_000;
const MAX_HEADER_INPUT_BYTES: usize = 256 * 1024;
const MAX_HEADER_COUNT: usize = 1024;

pub(super) struct ResolvedTarget {
    pub(super) addresses: Vec<IpAddr>,
    pub(super) warnings: Vec<String>,
}

pub(super) fn dedup_preserving_order(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    values.into_iter().filter(|value| seen.insert(value.clone())).collect()
}

/// Collect repeatable `--doh` and `--dot` values without duplicates, keeping
/// first-seen order for deterministic resolver ordering and error messages.
pub(super) fn parse_resolver_endpoints(sub_m: &ArgMatches) -> (Vec<String>, Vec<String>) {
    let collect =
        |id: &str| dedup_preserving_order(sub_m.get_many::<String>(id).map_or_default(std::iter::Iterator::cloned));
    (collect("doh"), collect("dot"))
}

pub(super) fn record_resolution(
    obs: &DnsObservation,
    addrs: &mut Vec<IpAddr>,
    explicit: &mut std::collections::BTreeMap<(String, String), (bool, Option<String>)>,
) {
    let explicit_resolver = !matches!(&obs.resolver, ResolverKind::System);
    let key = (obs.resolver.label(), obs.record_type.to_string());
    if let Some(error) = &obs.error {
        if explicit_resolver {
            let entry = explicit.entry(key).or_insert((false, None));
            if entry.1.is_none() {
                entry.1 = Some(error.message.clone());
            }
        }
    } else {
        if explicit_resolver && !obs.records.is_empty() {
            explicit.entry(key).or_insert((false, None)).0 = true;
        }
        addrs.extend(obs.records.iter().filter_map(DnsRecord::address));
    }
}

pub(super) async fn resolve_dns_sources(
    client: &std::sync::Arc<DnsClient>,
    host: &str,
    record_types: &[DnsRecordType],
    doh_endpoints: &[String],
    dot_eps: &[String],
    timeout: Duration,
    insecure: bool,
) -> Vec<DnsObservation> {
    let slots = record_types.len() * (1 + doh_endpoints.len() + dot_eps.len());
    if slots == 0 {
        return Vec::new();
    }
    let host_owned = host.to_owned();
    let mut tasks = tokio::task::JoinSet::new();
    let mut slot = 0usize;
    for &record_type in record_types {
        let current = slot;
        slot += 1;
        let system_client = std::sync::Arc::clone(client);
        let task_host = host_owned.clone();
        tasks.spawn(async move { (current, system_client.resolve(&task_host, record_type).await) });

        for endpoint in doh_endpoints {
            let current = slot;
            slot += 1;
            let endpoint = endpoint.clone();
            let task_host = host_owned.clone();
            let client = std::sync::Arc::clone(client);
            tasks.spawn(async move {
                (
                    current,
                    vec![
                        ip_x::dns::doh_query_with_client(
                            &endpoint,
                            &task_host,
                            record_type,
                            timeout,
                            insecure,
                            client.as_ref(),
                        )
                        .await,
                    ],
                )
            });
        }
        for endpoint in dot_eps {
            let current = slot;
            slot += 1;
            let endpoint = endpoint.clone();
            let task_host = host_owned.clone();
            let client = std::sync::Arc::clone(client);
            tasks.spawn(async move {
                (
                    current,
                    vec![
                        ip_x::dns::dot_query_with_client(
                            &endpoint,
                            &task_host,
                            record_type,
                            timeout,
                            insecure,
                            client.as_ref(),
                        )
                        .await,
                    ],
                )
            });
        }
    }
    let mut ordered: Vec<Vec<DnsObservation>> = vec![Vec::new(); slots];
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((current, observations)) => ordered[current] = observations,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => eprintln!("Error: DNS resolution task was cancelled: {error}"),
        }
    }
    ordered.into_iter().flatten().collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_target_with_client(
    host: &str,
    client: &std::sync::Arc<DnsClient>,
    doh_endpoints: &[String],
    dot_eps: &[String],
    record_types: &[DnsRecordType],
    insecure: bool,
    timeout: Duration,
) -> Result<ResolvedTarget, String> {
    let host = strip_host_brackets(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ResolvedTarget {
            addresses: vec![ip],
            warnings: Vec::new(),
        });
    }
    let observations = resolve_dns_sources(
        client,
        host,
        &[DnsRecordType::A, DnsRecordType::Aaaa],
        doh_endpoints,
        dot_eps,
        timeout,
        insecure,
    )
    .await;
    let mut addrs = Vec::new();
    let mut system_errors = Vec::new();
    let mut explicit: std::collections::BTreeMap<(String, String), (bool, Option<String>)> =
        std::collections::BTreeMap::new();
    for obs in &observations {
        let in_scope = !matches!(obs.record_type, DnsRecordType::A | DnsRecordType::Aaaa)
            || record_types.contains(&obs.record_type);
        if matches!(&obs.resolver, ResolverKind::System)
            && in_scope
            && let Some(error) = &obs.error
        {
            system_errors.push(format!(
                "{} ({}): {}",
                obs.resolver.label(),
                obs.record_type,
                error.message
            ));
        }
        record_resolution(obs, &mut addrs, &mut explicit);
    }
    let warnings: Vec<String> = explicit
        .into_iter()
        .filter_map(|((label, record_type), (had_success, error))| {
            let in_scope = record_type
                .parse::<DnsRecordType>()
                .is_ok_and(|rt| !matches!(rt, DnsRecordType::A | DnsRecordType::Aaaa) || record_types.contains(&rt));
            (!had_success && in_scope)
                .then_some(error)
                .flatten()
                .map(|error| format!("resolver {label} failed for {host} ({record_type}): {error}"))
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(*a));
    if addrs.is_empty() {
        let mut details = warnings;
        details.extend(system_errors);
        let detail = if details.is_empty() {
            String::new()
        } else {
            format!(" ({})", details.join("; "))
        };
        return Err(format!(
            "hostname {host} did not resolve to any address via the configured resolvers{detail}"
        ));
    }
    Ok(ResolvedTarget {
        addresses: addrs,
        warnings,
    })
}

pub(super) async fn resolve_target_addresses(
    host: &str,
    servers: &[SocketAddr],
    doh_endpoints: &[String],
    dot_eps: &[String],
    insecure: bool,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let client = std::sync::Arc::new(DnsClient::new(servers, timeout, 1));
    resolve_target_with_client(
        host,
        &client,
        doh_endpoints,
        dot_eps,
        &[DnsRecordType::A, DnsRecordType::Aaaa],
        insecure,
        timeout,
    )
    .await
    .map(|resolution| resolution.addresses)
}

pub(super) fn preflight_output_body(path: &str) -> std::io::Result<()> {
    ip_x::http::preflight_body_output(std::path::Path::new(path))
}

pub(super) fn parse_custom_servers(sub_m: &ArgMatches) -> Result<Vec<SocketAddr>, String> {
    let mut servers = Vec::new();
    if let Some(values) = sub_m.get_many::<String>("server") {
        for raw in values {
            servers.push(ip_x::dns::parse_server_addr(raw)?);
        }
    }
    Ok(servers)
}

pub(super) fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(super) fn parse_header_line(line: &str) -> Result<(String, String), String> {
    let Some((raw_name, raw_value)) = line.split_once(':') else {
        return Err(format!(
            "invalid header {line:?}; expected NAME:VALUE, e.g. --header 'authorization: Bearer abc'"
        ));
    };
    let has_control = |text: &str| text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f);
    if has_control(raw_name) {
        return Err(format!(
            "invalid header {line:?}: the name contains a control character"
        ));
    }
    if has_control(raw_value) {
        return Err(format!(
            "invalid header {line:?}: the value contains a control character"
        ));
    }
    let name = raw_name.trim();
    let value = raw_value.trim();
    if !valid_header_name(name) {
        return Err(format!(
            "invalid header {line:?}: the name must be a valid HTTP token (e.g. 'authorization', not 'foo bar')"
        ));
    }
    if !value.is_ascii() {
        return Err(format!(
            "invalid header {line:?}: the value must be ASCII (HTTP/2 field values are visible ASCII or HTAB)"
        ));
    }
    Ok((name.to_string(), value.to_string()))
}

pub(super) fn push_header_lines(headers: &mut Vec<(String, String)>, text: &str, source: &str) -> Result<(), String> {
    for raw_line in text.lines() {
        if !raw_line.trim().is_empty() {
            if headers.len() >= MAX_HEADER_COUNT {
                return Err(format!(
                    "too many request headers (maximum {MAX_HEADER_COUNT}, from {source})"
                ));
            }
            headers.push(parse_header_line(raw_line).map_err(|e| format!("{e} (from {source})"))?);
        }
    }
    Ok(())
}

fn read_bounded_utf8(mut reader: impl std::io::Read, limit: usize, what: &str) -> Result<String, String> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {what}: {e}"))?;
    if buf.len() > limit {
        return Err(format!("{what} exceeds the maximum of {limit} bytes"));
    }
    String::from_utf8(buf).map_err(|_| format!("{what} is not valid UTF-8"))
}

async fn read_bounded_utf8_stdin(limit: usize, what: &'static str) -> Result<String, String> {
    tokio::task::spawn_blocking(move || read_bounded_utf8(std::io::stdin().lock(), limit, what))
        .await
        .map_err(|e| format!("could not read {what}: input task failed: {e}"))?
}

async fn read_bounded_utf8_file(path: String, limit: usize, what: String) -> Result<String, String> {
    let what_for_task = what.clone();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| format!("could not read {what_for_task}: {e}"))?;
        read_bounded_utf8(file, limit, &what_for_task)
    })
    .await
    .map_err(|e| format!("could not read {what}: input task failed: {e}"))?
}

pub(super) async fn parse_custom_headers(sub_m: &ArgMatches) -> Result<Vec<(String, String)>, String> {
    let mut headers = Vec::new();
    let mut total_bytes = 0usize;
    let mut account = |added: usize| -> Result<(), String> {
        let Some(next) = total_bytes.checked_add(added) else {
            return Err(format!(
                "request headers exceed the maximum of {MAX_HEADER_INPUT_BYTES} bytes"
            ));
        };
        if next > MAX_HEADER_INPUT_BYTES {
            return Err(format!(
                "request headers exceed the maximum of {MAX_HEADER_INPUT_BYTES} bytes"
            ));
        }
        total_bytes = next;
        Ok(())
    };
    if let Some(values) = sub_m.get_many::<String>("header") {
        for raw in values {
            if raw == "-" {
                let text = read_bounded_utf8_stdin(MAX_HEADER_INPUT_BYTES, "headers from stdin").await?;
                account(text.len())?;
                push_header_lines(&mut headers, &text, "stdin")?;
            } else if let Some(path) = raw.strip_prefix('@') {
                if path.is_empty() {
                    return Err("--header @<file> requires a file path after '@'".to_string());
                }
                let text = read_bounded_utf8_file(
                    path.to_string(),
                    MAX_HEADER_INPUT_BYTES,
                    format!("header file {path:?}"),
                )
                .await?;
                account(text.len())?;
                push_header_lines(&mut headers, &text, &format!("file {path:?}"))?;
            } else {
                account(raw.len())?;
                if headers.len() >= MAX_HEADER_COUNT {
                    return Err(format!("too many request headers (maximum {MAX_HEADER_COUNT})"));
                }
                headers.push(parse_header_line(raw)?);
            }
        }
    }
    validate_host_header(&headers)?;
    Ok(headers)
}

pub(super) fn validate_host_header(headers: &[(String, String)]) -> Result<(), String> {
    let mut seen = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        if seen {
            return Err("multiple 'host' headers are not allowed (a request has one Host authority)".to_string());
        }
        seen = true;
        ip_x::http::validate_request_authority(value, 0)
            .map_err(|reason| format!("invalid 'host' header {value:?}: {reason}"))?;
    }
    Ok(())
}

pub(super) fn ipv6_port_hint(input: &str) -> Option<String> {
    if input.parse::<std::net::Ipv6Addr>().is_ok() {
        return None;
    }
    let (addr, port) = input.rsplit_once(':')?;
    if addr.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if addr.parse::<std::net::Ipv6Addr>().is_err() || port.parse::<u16>().is_err() {
        return None;
    }
    Some(format!(
        "hint: IPv6 literals with a port need brackets — did you mean [{addr}]:{port}?"
    ))
}

pub(super) fn check_stdin_conflict(sub_m: &ArgMatches) -> Result<(), String> {
    let stdin_uses = |id: &str| -> usize {
        sub_m
            .try_get_many::<String>(id)
            .ok()
            .flatten()
            .map_or(0, |vals| vals.filter(|s| s.as_str() == "-").count())
    };
    let count = stdin_uses("target") + stdin_uses("header") + stdin_uses("body");
    if count > 1 {
        return Err(
            "only one input may come from stdin ('-'): the target list, --header, and --body all read the same stdin"
                .into(),
        );
    }
    Ok(())
}

fn parse_target_line(raw: &str, default_port: u16) -> Result<Option<Target>, String> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    if raw.chars().any(char::is_control) {
        return Target::parse(raw, default_port).map(Some).map_err(|e| e.to_string());
    }
    if let Some(hint) = ipv6_port_hint(line) {
        eprintln!("{hint}");
    }
    Target::parse(line, default_port).map(Some).map_err(|e| e.to_string())
}

fn parse_target_argument(raw: &str, default_port: u16) -> Result<Target, String> {
    let line = raw.trim();
    if line.is_empty() {
        return Err("target must not be empty".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Target::parse(raw, default_port).map_err(|e| e.to_string());
    }
    if let Some(hint) = ipv6_port_hint(line) {
        eprintln!("{hint}");
    }
    Target::parse(line, default_port).map_err(|e| e.to_string())
}

pub(super) async fn parse_targets_with_port(sub_m: &ArgMatches, default_port: u16) -> Result<Vec<Target>, String> {
    check_stdin_conflict(sub_m)?;
    let mut targets = Vec::new();
    let mut total_bytes = 0usize;
    let account = |total: &mut usize, added: usize| -> Result<(), String> {
        let Some(next) = total.checked_add(added) else {
            return Err(format!(
                "target input exceeds the maximum of {MAX_TARGET_INPUT_BYTES} bytes"
            ));
        };
        if next > MAX_TARGET_INPUT_BYTES {
            return Err(format!(
                "target input exceeds the maximum of {MAX_TARGET_INPUT_BYTES} bytes"
            ));
        }
        *total = next;
        Ok(())
    };
    let mut push_target = |target: Option<Target>| -> Result<(), String> {
        if let Some(target) = target {
            if targets.len() >= MAX_TARGET_COUNT {
                return Err(format!("too many targets (maximum {MAX_TARGET_COUNT})"));
            }
            targets.push(target);
        }
        Ok(())
    };
    if let Some(values) = sub_m.get_many::<String>("target") {
        for raw in values {
            if raw == "-" {
                let text = read_bounded_utf8_stdin(MAX_TARGET_INPUT_BYTES, "targets from stdin").await?;
                account(&mut total_bytes, text.len())?;
                for line in text.lines() {
                    push_target(parse_target_line(line, default_port)?)?;
                }
            } else if let Some(path) = raw.strip_prefix('@') {
                if path.is_empty() {
                    return Err("target @<file> requires a file path after '@'".to_string());
                }
                let text = read_bounded_utf8_file(
                    path.to_string(),
                    MAX_TARGET_INPUT_BYTES,
                    format!("target file {path:?}"),
                )
                .await?;
                account(&mut total_bytes, text.len())?;
                for line in text.lines() {
                    push_target(parse_target_line(line, default_port)?)?;
                }
            } else {
                account(&mut total_bytes, raw.len())?;
                push_target(Some(parse_target_argument(raw, default_port)?))?;
            }
        }
    }
    Ok(targets)
}

pub(super) async fn parse_body(sub_m: &ArgMatches) -> Result<Option<Vec<u8>>, String> {
    fn read_bounded(mut reader: impl std::io::Read, what: &str) -> Result<Vec<u8>, String> {
        use std::io::Read as _;
        let limit = ip_x::http::MAX_REQUEST_BODY_BYTES;
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("could not read request body from {what}: {e}"))?;
        if buf.len() > limit {
            return Err(format!("request body from {what} exceeds the maximum of {limit} bytes"));
        }
        Ok(buf)
    }
    let Some(raw) = sub_m.get_one::<String>("body") else {
        return Ok(None);
    };
    if raw == "-" {
        let bytes = tokio::task::spawn_blocking(|| read_bounded(std::io::stdin(), "stdin"))
            .await
            .map_err(|e| format!("could not read request body from stdin: input task failed: {e}"))??;
        return Ok(Some(bytes));
    }
    if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err("--body @<file> requires a file path after '@'".to_string());
        }
        let path = path.to_string();
        let what = format!("file {path:?}");
        let bytes = tokio::task::spawn_blocking({
            let path = path.clone();
            move || {
                let file = std::fs::File::open(&path)
                    .map_err(|e| format!("could not read request body file {path:?}: {e}"))?;
                read_bounded(file, &format!("file {path:?}"))
            }
        })
        .await
        .map_err(|e| format!("could not read request body from {what}: input task failed: {e}"))??;
        return Ok(Some(bytes));
    }
    if raw.len() > ip_x::http::MAX_REQUEST_BODY_BYTES {
        return Err(format!(
            "request body exceeds the maximum of {} bytes",
            ip_x::http::MAX_REQUEST_BODY_BYTES
        ));
    }
    Ok(Some(raw.as_bytes().to_vec()))
}
