pub use assert_cmd::Command;
pub use ip_x::diagnostics::{DiagnosticInput, diagnose};
pub use ip_x::http::{self, HttpProbeOptions};
pub use ip_x::http2;
pub use ip_x::http3;
pub use ip_x::model::{HttpObservation, TlsObservation};
pub use ip_x::probe;
pub use ip_x::tcp;
pub use ip_x::test_support::FixtureServer;
pub use ip_x::tls::{self, TlsProbeOptions, TlsProtocol, TlsTrust};
pub use std::net::SocketAddr;
pub use std::time::Duration;

#[path = "../support/closed_port.rs"]
mod closed_port;
pub use closed_port::closed_loopback_port;

pub const fn timeout() -> Duration {
    Duration::from_secs(5)
}

pub fn temp_path(prefix: &str, suffix: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.subsec_nanos());
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos:x}-{id}{suffix}", std::process::id()))
}

pub fn http_opts<'a>(host: &'a str, method: &'a str, path: &'a str, timeout: Duration) -> HttpProbeOptions<'a> {
    HttpProbeOptions::new(host, method, path, timeout)
}

pub fn http_plain<'a>(host: &'a str, method: &'a str, path: &'a str, timeout: Duration) -> HttpProbeOptions<'a> {
    http_opts(host, method, path, timeout).plain(true)
}

pub fn http_insecure<'a>(host: &'a str, method: &'a str, path: &'a str, timeout: Duration) -> HttpProbeOptions<'a> {
    http_opts(host, method, path, timeout).trust(TlsTrust::Insecure)
}

pub fn http_roots<'a>(
    host: &'a str,
    method: &'a str,
    path: &'a str,
    timeout: Duration,
    roots: &'a rustls::RootCertStore,
) -> HttpProbeOptions<'a> {
    http_opts(host, method, path, timeout).trust(TlsTrust::CustomRoots(roots))
}

pub async fn http_probe(addr: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    http::probe_with_options(addr, options).await
}

pub async fn http2_probe(addr: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    http2::probe_with_options(addr, options).await
}

pub async fn http3_probe(addr: SocketAddr, options: HttpProbeOptions<'_>) -> HttpObservation {
    http3::probe_with_options(addr, options).await
}

pub fn tls_opts(sni: &str, timeout: Duration) -> TlsProbeOptions<'_> {
    TlsProbeOptions::new(sni, timeout)
}

pub fn tls_insecure(sni: &str, timeout: Duration) -> TlsProbeOptions<'_> {
    tls_opts(sni, timeout).trust(TlsTrust::Insecure)
}

pub fn tls_roots<'a>(sni: &'a str, timeout: Duration, roots: &'a rustls::RootCertStore) -> TlsProbeOptions<'a> {
    tls_opts(sni, timeout).trust(TlsTrust::CustomRoots(roots))
}

pub async fn tls_probe(addr: SocketAddr, options: TlsProbeOptions<'_>) -> TlsObservation {
    tls::probe_with_options(addr, options).await
}

pub fn parse_body_bytes(json: &str) -> Option<u64> {
    let needle = r#""body_bytes":"#;
    let idx = json.find(needle)?;
    let rest = &json[idx + needle.len()..];
    let trimmed = rest.trim_start();
    let num: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    num.parse().ok()
}
