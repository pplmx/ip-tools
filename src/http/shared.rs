use crate::model::{FailureKind, ProbeError, TlsObservation};
use crate::tls;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default response-body read cap.
pub const MAX_BODY_BYTES: u64 = 1024 * 1024;

/// Maximum accepted `--max-body-bytes`.
pub const MAX_BODY_BYTES_LIMIT: u64 = 64 * 1024 * 1024;

/// Maximum accepted CLI request body size.
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Validate a response-body read cap.
///
/// # Errors
///
/// Returns a usage error above [`MAX_BODY_BYTES_LIMIT`].
pub fn validate_max_body_bytes(value: u64) -> Result<(), String> {
    if value > MAX_BODY_BYTES_LIMIT {
        return Err(format!(
            "--max-body-bytes {value} exceeds the maximum of {MAX_BODY_BYTES_LIMIT} bytes"
        ));
    }
    Ok(())
}

/// Validate an HTTP method token and origin-form request target.
///
/// # Errors
///
/// Returns a description of the invalid method or target.
pub fn validate_request_target(method: &str, path: &str) -> Result<(), String> {
    let valid_method = !method.is_empty()
        && method.bytes().all(|b| {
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
        });
    if !valid_method {
        return Err(format!("{method:?} is not a valid HTTP method token"));
    }
    if path.is_empty() || !path.starts_with('/') {
        return Err(format!(
            "{path:?} is not an origin-form request target (it must start with '/')"
        ));
    }
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{path:?} contains whitespace or control characters that cannot appear in a request target"
        ));
    }
    if path.contains('#') {
        return Err(format!(
            "{path:?} contains a fragment, which is not sent in an HTTP request"
        ));
    }
    if path.parse::<hyper::Uri>().is_err() {
        return Err(format!("{path:?} is not a valid HTTP origin-form request target"));
    }
    Ok(())
}

pub fn validate_probe_inputs(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    max_body_bytes: u64,
) -> Result<(), String> {
    validate_request_target(method, path)?;
    validate_max_body_bytes(max_body_bytes)?;
    for (name, value) in headers {
        hyper::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| format!("invalid request header name {name:?}: {e}"))?;
        hyper::header::HeaderValue::from_str(value)
            .map_err(|e| format!("invalid request header value for {name:?}: {e}"))?;
        if name.eq_ignore_ascii_case("host") {
            validate_request_authority(value, 0)
                .map_err(|reason| format!("invalid request header host {value:?}: {reason}"))?;
        }
    }
    if let Some(bytes) = body
        && bytes.len() > MAX_REQUEST_BODY_BYTES
    {
        return Err(format!(
            "request body is {} bytes, exceeding the maximum of {MAX_REQUEST_BODY_BYTES} bytes",
            bytes.len()
        ));
    }
    Ok(())
}

/// Validate an HTTP authority host, optionally with an explicit port.
///
/// # Errors
///
/// Returns a description of the invalid authority.
pub fn validate_request_authority(host: &str, port: u16) -> Result<(), String> {
    if host.is_empty() {
        return Err("HTTP authority host must not be empty".to_string());
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#'))
    {
        return Err(format!(
            "{host:?} is not a valid HTTP authority host (whitespace, controls and userinfo/path delimiters are not allowed)"
        ));
    }
    let valid_port = |text: &str| -> Result<(), String> {
        let invalid = || format!("authority port {text:?} must be a decimal number in 1..=65535");
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let port = text.parse::<u16>().map_err(|_| invalid())?;
        if port == 0 {
            return Err(invalid());
        }
        Ok(())
    };
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(format!("{host:?} has an unterminated '['"));
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("{host:?} has a bracketed host that is not an IPv6 literal"));
        }
        if !after.is_empty() {
            let port_text = after
                .strip_prefix(':')
                .ok_or_else(|| format!("{host:?} has a malformed bracket authority"))?;
            valid_port(port_text)?;
        }
    } else if let Some((hostname, port_text)) = host.rsplit_once(':') {
        if hostname.is_empty() || hostname.contains(':') {
            return Err(format!(
                "{host:?} is not a valid HTTP authority (use [addr]:port for IPv6 with a port)"
            ));
        }
        valid_port(port_text)?;
    }
    let authority = uri_authority_at(host, port);
    let uri = format!("https://{authority}/");
    let parsed = uri
        .parse::<hyper::Uri>()
        .map_err(|e| format!("{authority:?} is not a valid URI authority: {e}"))?;
    if parsed.authority().is_none() {
        return Err(format!("{authority:?} has no URI authority"));
    }
    Ok(())
}

/// Response-body snippet cap.
pub const BODY_SNIPPET_BYTES: usize = 1024;

/// Response-header record cap.
pub const MAX_RESPONSE_HEADERS: usize = 24;

/// Reject connection-specific headers and non-`trailers` `TE` for HTTP/2 and HTTP/3.
///
/// # Errors
///
/// Returns an error naming the offending header.
pub fn validate_h2_h3_request_headers<T: AsRef<str>, U: AsRef<str>>(headers: &[(T, U)]) -> Result<(), String> {
    const FORBIDDEN: [&str; 5] = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ];
    for (raw_name, raw_value) in headers {
        let (name, value) = (raw_name.as_ref(), raw_value.as_ref());
        if FORBIDDEN.iter().any(|forbidden| name.eq_ignore_ascii_case(forbidden)) {
            return Err(format!(
                "connection-specific request header {name:?} is not allowed in HTTP/2 or HTTP/3"
            ));
        }
        if name.eq_ignore_ascii_case("te") && !value.trim().eq_ignore_ascii_case("trailers") {
            return Err(format!(
                "HTTP/2 and HTTP/3 only allow TE: trailers, got {name:?}: {value:?}"
            ));
        }
    }
    Ok(())
}

pub fn response_has_no_body(method: &str, status: u16) -> bool {
    method == "HEAD" || matches!(status, 204 | 205 | 304)
}

pub fn parse_content_length(headers: &hyper::HeaderMap) -> Result<Option<u64>, String> {
    let mut parsed: Option<u64> = None;
    for raw in headers.get_all(hyper::header::CONTENT_LENGTH) {
        let value = raw
            .to_str()
            .map_err(|_| "content-length is not visible ASCII".to_string())?;
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid content-length value {value:?}"));
        }
        let length = value
            .parse::<u64>()
            .map_err(|_| format!("content-length value {value:?} overflows u64"))?;
        if let Some(previous) = parsed {
            if previous != length {
                return Err(format!("conflicting content-length values {previous} and {length}"));
            }
        } else {
            parsed = Some(length);
        }
    }
    Ok(parsed)
}

pub fn header_text(value: &hyper::header::HeaderValue) -> Option<&str> {
    std::str::from_utf8(value.as_bytes()).ok()
}

pub fn collect_response_headers(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str();
            let value = header_text(value)?;
            if name.eq_ignore_ascii_case("location") {
                return None;
            }
            Some((name.to_owned(), value.to_owned()))
        })
        .take(MAX_RESPONSE_HEADERS)
        .collect()
}

pub fn build_tls_observation(conn: &tls::TlsConnection, destination: SocketAddr, host: &str) -> TlsObservation {
    TlsObservation {
        destination,
        sni: wire_host(host).to_string(),
        success: true,
        version: conn.version.clone(),
        cipher: conn.cipher.clone(),
        alpn: conn.alpn.clone(),
        certificate: conn.certificate.clone(),
        latency_ms: Some(conn.latency_ms),
        failure: None,
    }
}

pub fn http_error(step: &str, e: impl std::fmt::Display) -> ProbeError {
    ProbeError {
        kind: FailureKind::Http,
        message: format!("{step} failed: {e}"),
        stage: Some(crate::model::ProbeStage::Http),
    }
}

#[must_use]
pub fn wire_host(host: &str) -> &str {
    crate::target::strip_host_brackets(host)
}

#[must_use]
pub fn uri_authority(host: &str) -> std::borrow::Cow<'_, str> {
    if authority_has_explicit_port(host) {
        return std::borrow::Cow::Owned(host.trim().to_string());
    }
    let bare = wire_host(host);
    let is_ipv6 = bare.parse::<std::net::Ipv6Addr>().is_ok()
        || bare
            .split_once('%')
            .is_some_and(|(addr, zone)| !zone.is_empty() && addr.parse::<std::net::Ipv6Addr>().is_ok());
    if is_ipv6 {
        std::borrow::Cow::Owned(format!("[{bare}]"))
    } else {
        std::borrow::Cow::Borrowed(bare)
    }
}

/// Default HTTPS port.
pub const HTTPS_DEFAULT_PORT: u16 = 443;
/// Default HTTP port.
pub const HTTP_DEFAULT_PORT: u16 = 80;

#[must_use]
pub fn authority_has_explicit_port(input: &str) -> bool {
    let valid_port =
        |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok();
    let t = input.trim();
    if t.starts_with('[') {
        return t
            .split_once(']')
            .is_some_and(|(_, after)| after.strip_prefix(':').is_some_and(&valid_port));
    }
    t.rsplit_once(':')
        .is_some_and(|(host, port)| !host.contains(':') && valid_port(port))
}

#[must_use]
pub fn wire_authority(host: &str, port: u16, tls: bool) -> String {
    if authority_has_explicit_port(host) {
        return host.trim().to_string();
    }
    let bare = wire_host(host);
    let default = if tls { HTTPS_DEFAULT_PORT } else { HTTP_DEFAULT_PORT };
    if port != 0 && port != default {
        if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        }
    } else if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    }
}

#[must_use]
pub fn uri_authority_at(host: &str, port: u16) -> std::borrow::Cow<'_, str> {
    if authority_has_explicit_port(host) {
        return std::borrow::Cow::Owned(host.trim().to_string());
    }
    let mut base = uri_authority(host).into_owned();
    if port != 0 && port != HTTPS_DEFAULT_PORT {
        base.push(':');
        base.push_str(&port.to_string());
    }
    std::borrow::Cow::Owned(base)
}

fn push_body_snippet(snippet: &mut Vec<u8>, data: &[u8]) {
    if snippet.len() >= BODY_SNIPPET_BYTES {
        return;
    }
    let take = (BODY_SNIPPET_BYTES - snippet.len()).min(data.len());
    snippet.extend_from_slice(&data[..take]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BodyCapStatus {
    pub cap_reached: bool,
    pub overflowed: bool,
}

fn push_bounded_body(
    snippet: &mut Vec<u8>,
    full_body: Option<&mut Vec<u8>>,
    bytes_read: &mut u64,
    max_body_bytes: u64,
    data: &[u8],
) -> BodyCapStatus {
    let remaining = max_body_bytes.saturating_sub(*bytes_read);
    let overflowed = (data.len() as u64) > remaining;
    let take = (data.len() as u64).min(remaining) as usize;
    let bounded = &data[..take];
    push_body_snippet(snippet, bounded);
    *bytes_read += take as u64;
    if let Some(full_body) = full_body {
        full_body.extend_from_slice(bounded);
    }
    BodyCapStatus {
        cap_reached: *bytes_read >= max_body_bytes,
        overflowed,
    }
}

#[derive(Debug)]
pub struct BodyCollector {
    max_body_bytes: u64,
    bytes_read: u64,
    snippet: Vec<u8>,
    full_body: Option<Vec<u8>>,
    ended: bool,
    body_capped: bool,
    cap_reached: bool,
}

impl BodyCollector {
    pub(crate) fn new(max_body_bytes: u64, keep_full: bool, skip_body: bool) -> Self {
        Self {
            max_body_bytes,
            bytes_read: 0,
            snippet: Vec::with_capacity(BODY_SNIPPET_BYTES),
            full_body: keep_full.then(Vec::new),
            ended: skip_body,
            body_capped: false,
            cap_reached: false,
        }
    }

    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub const fn ended(&self) -> bool {
        self.ended
    }

    pub const fn body_capped(&self) -> bool {
        self.body_capped
    }

    pub(crate) fn snippet_string(&self) -> Option<String> {
        body_snippet_string(
            &self.snippet,
            self.body_capped || (self.bytes_read as usize) > self.snippet.len(),
        )
    }

    pub const fn mark_stream_ended(&mut self) {
        self.ended = true;
    }

    pub(crate) fn into_full_body(self) -> Vec<u8> {
        self.full_body.unwrap_or_default()
    }

    pub(crate) fn accept(&mut self, data: &[u8]) -> bool {
        if self.cap_reached {
            if data.is_empty() {
                return false;
            }
            self.body_capped = true;
            self.ended = true;
            return true;
        }
        let status = push_bounded_body(
            &mut self.snippet,
            self.full_body.as_mut(),
            &mut self.bytes_read,
            self.max_body_bytes,
            data,
        );
        if status.overflowed {
            self.ended = true;
            self.body_capped = true;
            return true;
        }
        self.cap_reached = status.cap_reached;
        false
    }
}

#[must_use]
fn body_snippet_string(snippet: &[u8], truncated: bool) -> Option<String> {
    if snippet.is_empty() {
        return None;
    }
    let mut text = String::from_utf8_lossy(snippet).into_owned();
    if truncated {
        text.push('…');
    }
    Some(text)
}

fn write_body_to_file(path: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "output body path has no file name"))?;
    let temp = parent.join(format!(
        ".{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(body)?;
        file.flush()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

pub async fn write_body_file_async(path: &std::path::Path, body: Vec<u8>) -> std::io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_body_to_file(&path, &body))
        .await
        .map_err(|e| std::io::Error::other(format!("body write task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::{
        BodyCollector, authority_has_explicit_port, collect_response_headers, parse_content_length, push_bounded_body,
        response_has_no_body, uri_authority, uri_authority_at, validate_h2_h3_request_headers,
        validate_request_authority, validate_request_target, wire_authority, wire_host,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_TEST_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn response_body_absence_is_shared_across_protocols() {
        assert!(response_has_no_body("HEAD", 200));
        assert!(!response_has_no_body("head", 200));
        assert!(response_has_no_body("GET", 204));
        assert!(response_has_no_body("GET", 205));
        assert!(response_has_no_body("GET", 304));
        assert!(!response_has_no_body("GET", 200));
    }

    #[test]
    fn wire_host_strips_brackets_only() {
        assert_eq!(wire_host("[::1]"), "::1");
        assert_eq!(wire_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(wire_host("::1"), "::1");
        assert_eq!(wire_host("[::1"), "[::1");
        assert_eq!(wire_host("[[::1]]"), "[::1]");
        assert_eq!(wire_host("vhost.example"), "vhost.example");
        assert_eq!(wire_host("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn uri_authority_rebrackets_a_bare_ipv6_literal() {
        assert_eq!(uri_authority("[::1]"), "[::1]");
        assert_eq!(uri_authority("::1"), "[::1]");
        assert_eq!(uri_authority("[fe80::1%eth0]"), "[fe80::1%eth0]");
        assert_eq!(uri_authority("fe80::1%eth0"), "[fe80::1%eth0]");
        assert_eq!(uri_authority_at("fe80::1%eth0", 8443), "[fe80::1%eth0]:8443");
        assert_eq!(uri_authority("vhost.example"), "vhost.example");
        assert_eq!(uri_authority("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn wire_authority_appends_only_a_non_default_port() {
        assert_eq!(wire_authority("example.com", 443, true), "example.com");
        assert_eq!(wire_authority("example.com", 80, false), "example.com");
        assert_eq!(wire_authority("example.com", 8080, true), "example.com:8080");
        assert_eq!(wire_authority("example.com", 8080, false), "example.com:8080");
        assert_eq!(wire_authority("example.com", 443, false), "example.com:443");
        assert_eq!(wire_authority("example.com", 80, true), "example.com:80");
        assert_eq!(wire_authority("1.2.3.4", 443, true), "1.2.3.4");
        assert_eq!(wire_authority("1.2.3.4", 8443, true), "1.2.3.4:8443");
        assert_eq!(wire_authority("[2001:db8::1]", 8443, true), "[2001:db8::1]:8443");
        assert_eq!(wire_authority("[::1]", 443, true), "[::1]");
        assert_eq!(wire_authority("[::1]", 8443, true), "[::1]:8443");
        assert_eq!(wire_authority("2001:db8::1", 443, true), "[2001:db8::1]");
        assert_eq!(wire_authority("vhost.example:8443", 8443, true), "vhost.example:8443");
        assert_eq!(wire_authority("vhost.example:8443", 80, false), "vhost.example:8443");
        assert_eq!(wire_authority("[::1]:8443", 443, true), "[::1]:8443");
        assert!(!authority_has_explicit_port("2001:db8::1"));
        assert!(authority_has_explicit_port("vhost.example:8443"));
        assert!(authority_has_explicit_port("[::1]:8443"));
        assert!(!authority_has_explicit_port("[::1]"));
        assert!(!authority_has_explicit_port("vhost.example:+8443"));
        assert!(!authority_has_explicit_port("[::1]:+8443"));
        assert_eq!(wire_authority("example.com", 0, true), "example.com");
    }

    #[test]
    fn uri_authority_at_appends_only_a_non_443_port() {
        assert_eq!(uri_authority_at("example.com", 443), "example.com");
        assert_eq!(uri_authority_at("example.com", 8080), "example.com:8080");
        assert_eq!(uri_authority_at("::1", 443), "[::1]");
        assert_eq!(uri_authority_at("::1", 8443), "[::1]:8443");
        assert_eq!(uri_authority_at("[::1]", 8443), "[::1]:8443");
        assert_eq!(uri_authority_at("1.2.3.4", 8443), "1.2.3.4:8443");
        assert_eq!(uri_authority_at("vhost.example:8443", 8443), "vhost.example:8443");
        assert_eq!(uri_authority_at("vhost.example:8443", 80), "vhost.example:8443");
        assert_eq!(uri_authority_at("[2001:db8::1]:8443", 8080), "[2001:db8::1]:8443");
    }

    #[test]
    fn cap_truncates_a_oversized_chunk_to_the_remaining_budget() {
        let mut snippet = Vec::new();
        let mut read = 0u64;
        let status = push_bounded_body(&mut snippet, None, &mut read, 5, b"abcdefghij");
        assert_eq!(read, 5, "only the cap budget is consumed");
        assert_eq!(snippet, b"abcde");
        assert!(status.cap_reached, "reaching the cap must flag the end");
        assert!(status.overflowed, "the chunk itself carried bytes beyond the cap");
    }

    #[test]
    fn zero_cap_reads_nothing_but_is_immediately_capped() {
        let mut snippet = Vec::new();
        let mut read = 0u64;
        let status = push_bounded_body(&mut snippet, None, &mut read, 0, b"hello");
        assert_eq!(read, 0);
        assert_eq!(snippet, Vec::<u8>::new());
        assert!(status.cap_reached);
        assert!(status.overflowed, "any non-empty body exceeds a zero cap");
    }

    #[test]
    fn accumulation_stops_exactly_at_the_cap_across_chunks() {
        let mut snippet = Vec::new();
        let mut read = 0u64;
        let first = push_bounded_body(&mut snippet, None, &mut read, 10, b"abcdef");
        assert!(!first.cap_reached && !first.overflowed);
        let second = push_bounded_body(&mut snippet, None, &mut read, 10, b"ghij");
        assert!(
            second.cap_reached && !second.overflowed,
            "a chunk landing exactly on the cap is not itself evidence of truncation"
        );
        assert_eq!(read, 10);
        assert_eq!(snippet, b"abcdefghij");

        let third = push_bounded_body(&mut snippet, None, &mut read, 10, b"xxxx");
        assert!(third.cap_reached && third.overflowed);
        assert_eq!(read, 10);
        assert_eq!(snippet, b"abcdefghij");
    }

    #[test]
    fn header_cap_is_applied_after_filtering() {
        let mut map = hyper::HeaderMap::new();
        map.insert("location", hyper::header::HeaderValue::from_static("/moved"));
        for i in 0..24 {
            let name =
                hyper::header::HeaderName::from_bytes(format!("x-hdr-{i}").as_bytes()).expect("valid header name");
            map.append(name, hyper::header::HeaderValue::from_static("v"));
        }
        let collected = collect_response_headers(&map);
        assert_eq!(collected.len(), 24, "all 24 valid headers survive the filter-first cap");
        assert!(
            collected.iter().all(|(n, _)| !n.eq_ignore_ascii_case("location")),
            "Location must be excluded before the cap: {collected:?}"
        );
        assert_eq!(collected[0].0, "x-hdr-0", "iteration order preserved: {collected:?}");
    }

    #[test]
    fn h2_h3_request_header_validation_rejects_connection_specific_fields() {
        assert!(validate_h2_h3_request_headers::<&str, &str>(&[]).is_ok());
        assert!(validate_h2_h3_request_headers(&[("x-custom", "1")]).is_ok());
        assert!(validate_h2_h3_request_headers(&[("te", "trailers")]).is_ok());
        for (name, value) in [
            ("connection", "close"),
            ("proxy-connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
        ] {
            assert!(
                validate_h2_h3_request_headers(&[(name, value)]).is_err(),
                "{name}: {value} must be rejected"
            );
        }
        assert!(validate_h2_h3_request_headers(&[("te", "gzip")]).is_err());
    }

    #[test]
    fn response_headers_keep_valid_utf8_and_skip_invalid_bytes() {
        let mut map = hyper::HeaderMap::new();
        map.insert(
            "x-note",
            hyper::header::HeaderValue::from_bytes("café".as_bytes()).expect("valid UTF-8 header"),
        );
        map.insert(
            "x-bad",
            hyper::header::HeaderValue::from_bytes(&[0xff, 0xfe]).expect("obs-text header"),
        );
        map.insert("location", hyper::header::HeaderValue::from_static("/next"));
        let headers = collect_response_headers(&map);
        assert_eq!(headers, vec![("x-note".to_string(), "café".to_string())]);
    }

    #[test]
    fn content_length_accepts_identical_duplicates_and_rejects_non_decimal_lists() {
        let mut headers = hyper::HeaderMap::new();
        assert_eq!(parse_content_length(&headers), Ok(None));
        headers.append(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from_static("10"),
        );
        assert_eq!(parse_content_length(&headers), Ok(Some(10)));
        headers.append(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from_static("10"),
        );
        assert_eq!(parse_content_length(&headers), Ok(Some(10)));
        headers.append(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from_static("11"),
        );
        assert!(parse_content_length(&headers).is_err());

        for bad in ["", " 10 ", "5, 5", "-1", "+1", "1x", "1 2", "5,,5"] {
            let mut map = hyper::HeaderMap::new();
            map.insert(
                hyper::header::CONTENT_LENGTH,
                hyper::header::HeaderValue::from_str(bad).expect("header value"),
            );
            assert!(parse_content_length(&map).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn request_target_validation_rejects_authority_rewriting_paths() {
        assert!(validate_request_target("GET", "/").is_ok());
        assert!(validate_request_target("CUSTOM", "/a?b=c").is_ok());
        for (method, path) in [
            ("GET", "healthz"),
            ("GET", "@evil/x"),
            ("GET", ""),
            ("GET", "/a b"),
            ("GET", "/a#frag"),
            ("BAD METHOD", "/"),
            ("", "/"),
        ] {
            assert!(
                validate_request_target(method, path).is_err(),
                "{method:?} {path:?} must be rejected"
            );
        }
        assert!(validate_request_authority("example.com", 443).is_ok());
        assert!(validate_request_authority("example.com.", 443).is_ok());
        assert!(validate_request_authority("my_service.internal", 443).is_ok());
        assert!(validate_request_authority("EXAMPLE.COM", 443).is_ok());
        assert!(validate_request_authority("[::1]", 8443).is_ok());
        assert!(validate_request_authority("::1", 443).is_ok());
        assert!(validate_request_authority("example.com:8443", 443).is_ok());
        assert!(validate_request_authority("evil@example.com", 443).is_err());
        assert!(validate_request_authority("example.com/path", 443).is_err());
        assert!(validate_request_authority("example.com:notaport", 443).is_err());
        assert!(validate_request_authority("example.com:+443", 443).is_err());
        assert!(validate_request_authority("example.com:99999", 443).is_err());
        assert!(validate_request_authority("example.com:0", 443).is_err());
        assert!(validate_request_authority("[::1]:+443", 443).is_err());
        assert!(validate_request_authority("[::1]extra", 443).is_err());
        assert!(validate_request_authority("", 443).is_err());
    }

    #[test]
    fn body_write_replaces_atomically_and_cleans_up_on_failure() {
        let dir = std::env::temp_dir().join(format!(
            "ip-tools-atomic-write-{}-{}",
            std::process::id(),
            TEMP_TEST_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("capture.bin");
        std::fs::write(&path, b"old").expect("seed file");
        super::write_body_to_file(&path, b"new body").expect("atomic write");
        assert_eq!(std::fs::read(&path).expect("read capture"), b"new body");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name() != "capture.bin")
            .collect();
        assert!(leftovers.is_empty(), "no temp files may remain: {leftovers:?}");
        let bad = dir.join("subdir");
        std::fs::create_dir(&bad).expect("create subdir");
        assert!(super::write_body_to_file(&bad, b"x").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .filter(|name| name != "capture.bin" && name != "subdir")
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed write must remove its temp file: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retained_output_body_obeys_the_same_cap() {
        let mut full = Vec::new();
        let mut snippet = Vec::new();
        let mut read = 0u64;
        push_bounded_body(&mut snippet, Some(&mut full), &mut read, 4, b"abcdefgh");
        assert_eq!(full, b"abcd", "the --output-body copy must not exceed the cap");
        assert_eq!(read, 4);
    }

    #[test]
    fn request_validators_survive_arbitrary_fuzz_inputs() {
        let mut state = 0x8EBC_6AF0_9C88_C6E3u64;
        for _ in 0..3000 {
            let mut next = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state >> 32
            };
            let len = (next() % 24) as usize;
            let value: String = (0..len).map(|_| char::from((next() % 0x80) as u8)).collect();
            let path: String = format!("/{value}");
            if validate_request_target("GET", &path).is_ok() {
                assert!(
                    !path.chars().any(char::is_control),
                    "accepted control in path: {path:?}"
                );
            }
            let _ = validate_request_authority(&value, 443);
            let _ = wire_host(&value);
            let _ = wire_authority(&value, 443, true);
        }
    }

    #[test]
    fn body_collector_distinguishes_an_exact_cap_from_body_overflow() {
        let mut collector = BodyCollector::new(4, true, false);
        assert!(!collector.accept(b"abcd"), "landing exactly on the cap is not overflow");
        assert!(!collector.ended());
        assert!(!collector.body_capped());
        assert!(!collector.accept(b""), "an empty chunk does not prove more body bytes");
        assert!(!collector.ended() && !collector.body_capped());
        assert!(collector.accept(b"x"), "a further non-empty chunk proves truncation");
        assert!(collector.ended());
        assert!(collector.body_capped());
        assert_eq!(collector.bytes_read(), 4);
        assert_eq!(collector.snippet_string().as_deref(), Some("abcd…"));
        assert_eq!(collector.into_full_body(), b"abcd");
    }

    #[test]
    fn body_collector_stream_end_and_skipped_body_states() {
        let mut collector = BodyCollector::new(16, false, false);
        assert!(!collector.accept(b"abc"));
        assert!(!collector.ended());
        collector.mark_stream_ended();
        assert!(collector.ended());
        assert_eq!(collector.bytes_read(), 3);
        assert_eq!(collector.snippet_string().as_deref(), Some("abc"));

        let skipped = BodyCollector::new(16, true, true);
        assert!(skipped.ended());
        assert_eq!(skipped.bytes_read(), 0);
        assert!(skipped.snippet_string().is_none());
    }
}
