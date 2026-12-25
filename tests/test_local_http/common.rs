#![allow(dead_code)]

pub use assert_cmd::Command;
pub use ip_x::diagnostics::{DiagnosticInput, diagnose};
pub use ip_x::http;
pub use ip_x::http2;
pub use ip_x::http3;
pub use ip_x::probe;
pub use ip_x::tcp;
pub use ip_x::test_support::FixtureServer;
pub use ip_x::tls;
pub use std::net::SocketAddr;
pub use std::time::Duration;

pub const fn timeout() -> Duration {
    Duration::from_secs(5)
}

pub fn parse_body_bytes(json: &str) -> Option<u64> {
    let needle = r#""body_bytes":"#;
    let idx = json.find(needle)?;
    let rest = &json[idx + needle.len()..];
    let trimmed = rest.trim_start();
    let num: String = trimmed.chars().take_while(char::is_ascii_digit).collect();
    num.parse().ok()
}
