use crate::model::{CertificateSummary, FailureKind, HttpObservation, ProbeError, ProbeStage, TlsObservation};
use crate::tls;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
    let mut host_headers = 0usize;
    for (name, value) in headers {
        hyper::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| format!("invalid request header name {name:?}: {e}"))?;
        hyper::header::HeaderValue::from_str(value)
            .map_err(|e| format!("invalid request header value for {name:?}: {e}"))?;
        if name.eq_ignore_ascii_case("host") {
            host_headers += 1;
            if host_headers > 1 {
                return Err("multiple 'host' headers are not allowed (a request has one Host authority)".to_string());
            }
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

/// Maximum encoded response header block accepted by HTTP/2 and HTTP/3.
pub const MAX_RESPONSE_HEADER_BYTES: u32 = 64 * 1024;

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

/// Validate a parsed response `Content-Length` against statuses that forbid a
/// non-zero body length.
pub fn validate_response_content_length(status: u16, declared: Option<u64>) -> Result<(), String> {
    if matches!(status, 204 | 205) && declared.is_some_and(|length| length > 0) {
        return Err(format!(
            "HTTP {status} response must not declare a non-zero content-length"
        ));
    }
    Ok(())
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

pub fn build_failed_tls_observation(
    destination: SocketAddr,
    host: &str,
    failure: ProbeError,
    certificate: Option<CertificateSummary>,
) -> TlsObservation {
    TlsObservation {
        destination,
        sni: wire_host(host).to_string(),
        success: false,
        version: None,
        cipher: None,
        alpn: None,
        certificate,
        latency_ms: None,
        failure: Some(failure),
    }
}

/// Retain failed TLS evidence only when the failure actually belongs to the
/// TLS layer (certificate validation or a captured leaf certificate), not for
/// pre-connect TCP errors or pre-network SNI validation.
pub fn retain_failed_tls_observation(
    destination: SocketAddr,
    host: &str,
    failure: &ProbeError,
    certificate: Option<CertificateSummary>,
) -> Option<TlsObservation> {
    let retain = failure.kind == FailureKind::Certificate || certificate.is_some();
    retain.then(|| build_failed_tls_observation(destination, host, failure.clone(), certificate))
}

pub fn http_error(step: &str, e: impl std::fmt::Display) -> ProbeError {
    ProbeError {
        kind: FailureKind::Http,
        message: format!("{step} failed: {e}"),
        stage: Some(crate::model::ProbeStage::Http),
    }
}

/// Build the failure recorded when a bounded response body cannot be written
/// to the requested output path.
///
/// Only the stable error kind is included so reports do not leak local
/// filesystem paths or OS error details.
pub fn body_write_failure(error: &std::io::Error) -> ProbeError {
    ProbeError {
        kind: FailureKind::Io,
        message: format!("could not write response body ({:?})", error.kind()),
        stage: Some(ProbeStage::Http),
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn body_temp_path(path: &Path) -> std::io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "output body path has no file name"))?;
    Ok(parent.join(format!(
        ".{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    )))
}

fn existing_output_permissions(path: &Path) -> std::io::Result<Option<std::fs::Permissions>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output-body path is a symlink",
        )),
        Ok(metadata) if metadata.is_dir() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output-body path is a directory",
        )),
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata.permissions())),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output-body path is not a regular file",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Validate that an output body can be written through the same parent
/// directory temporary-file path used by the atomic writer.
///
/// # Errors
///
/// Returns an I/O error when the destination is a directory, symlink, special
/// file, has no file name, or the parent directory cannot create a temporary file.
pub fn preflight_body_output(path: &Path) -> std::io::Result<()> {
    existing_output_permissions(path)?;
    let temp = body_temp_path(path)?;
    let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    drop(file);
    std::fs::remove_file(&temp)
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
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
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
            .is_some_and(|(_, after)| after.strip_prefix(':').is_some_and(valid_port));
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

pub fn unsupported_plain(
    destination: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    protocol: &str,
) -> HttpObservation {
    HttpObservation {
        protocol: Some(protocol.to_string()),
        ..HttpObservation::base(destination, host, method, path)
    }
    .with_failure(ProbeError {
        kind: FailureKind::Protocol,
        message: "cleartext HTTP is only supported for HTTP/1.1".to_string(),
        stage: Some(crate::model::ProbeStage::Http),
    })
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
    let permissions = existing_output_permissions(path)?;
    let temp = body_temp_path(path)?;
    let result = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(body)?;
        file.flush()?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Abort-on-drop guard for a spawned hyper/h3 connection driver task.
pub struct DriverGuard(tokio::task::JoinHandle<()>);

impl DriverGuard {
    /// Keep a hyper/h3 connection driver alive for the probe and abort it on
    /// return so no detached driver outlives the probe deadline.
    pub fn spawn<F>(future: F, timeout: Duration) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self(tokio::spawn(async move {
            let _ = tokio::time::timeout(timeout, future).await;
        }))
    }
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn write_body_file_async(path: &std::path::Path, body: Vec<u8>) -> std::io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_body_to_file(&path, &body))
        .await
        .map_err(|e| std::io::Error::other(format!("body write task failed: {e}")))?
}

#[cfg(test)]
mod tests;
