//! TCP probes.

use crate::model::{FailureKind, ProbeError, ProbeStage, TcpObservation};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Probe one TCP destination.
pub async fn probe(destination: SocketAddr, timeout: Duration) -> TcpObservation {
    let start = Instant::now();
    let outcome = tokio::time::timeout(timeout, TcpStream::connect(destination)).await;

    match outcome {
        Ok(Ok(_stream)) => TcpObservation {
            destination,
            success: true,
            latency_ms: Some(start.elapsed().as_millis() as u64),
            failure: None,
        },
        Ok(Err(e)) => {
            let kind = classify_io_error(&e);
            TcpObservation {
                destination,
                success: false,
                latency_ms: None,
                failure: Some(ProbeError {
                    kind,
                    message: e.to_string(),
                    stage: Some(ProbeStage::Tcp),
                }),
            }
        }
        Err(_elapsed) => TcpObservation {
            destination,
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: format!("connect to {destination} timed out after {timeout:?}"),
                stage: Some(ProbeStage::Tcp),
            }),
        },
    }
}

pub(crate) fn classify_io_error(e: &std::io::Error) -> FailureKind {
    use FailureKind::{ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable, Timeout};
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => ConnectionRefused,
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => ConnectionReset,
        std::io::ErrorKind::TimedOut => Timeout,
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::NetworkDown => NetworkUnreachable,
        std::io::ErrorKind::HostUnreachable => HostUnreachable,
        _ => classify_raw_os_error(e.raw_os_error()),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const fn classify_raw_os_error(code: Option<i32>) -> FailureKind {
    use FailureKind::{ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable, Other, Timeout};
    let Some(code) = code else {
        return Other;
    };
    if code == libc::ENETUNREACH || code == libc::ENETDOWN || code == libc::EADDRNOTAVAIL || code == libc::EAFNOSUPPORT
    {
        NetworkUnreachable
    } else if code == libc::EHOSTUNREACH || code == libc::EHOSTDOWN || code == libc::EACCES || code == libc::EPERM {
        HostUnreachable
    } else if code == libc::ETIMEDOUT {
        Timeout
    } else if code == libc::ECONNRESET || code == libc::ECONNABORTED {
        ConnectionReset
    } else if code == libc::ECONNREFUSED {
        ConnectionRefused
    } else {
        Other
    }
}

#[cfg(windows)]
const fn classify_raw_os_error(code: Option<i32>) -> FailureKind {
    use FailureKind::{ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable, Other, Timeout};
    const WSAEACCES: i32 = 10_013;
    const WSAEADDRNOTAVAIL: i32 = 10_049;
    const WSAEAFNOSUPPORT: i32 = 10_047;
    const WSAENETDOWN: i32 = 10_050;
    const WSAENETUNREACH: i32 = 10_051;
    const WSAECONNABORTED: i32 = 10_053;
    const WSAECONNRESET: i32 = 10_054;
    const WSAETIMEDOUT: i32 = 10_060;
    const WSAECONNREFUSED: i32 = 10_061;
    const WSAEHOSTDOWN: i32 = 10_064;
    const WSAEHOSTUNREACH: i32 = 10_065;
    let Some(code) = code else {
        return Other;
    };
    if code == WSAENETUNREACH || code == WSAENETDOWN || code == WSAEADDRNOTAVAIL || code == WSAEAFNOSUPPORT {
        NetworkUnreachable
    } else if code == WSAEHOSTUNREACH || code == WSAEHOSTDOWN || code == WSAEACCES {
        HostUnreachable
    } else if code == WSAETIMEDOUT {
        Timeout
    } else if code == WSAECONNRESET || code == WSAECONNABORTED {
        ConnectionReset
    } else if code == WSAECONNREFUSED {
        ConnectionRefused
    } else {
        Other
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn classify_raw_os_error(_code: Option<i32>) -> FailureKind {
    FailureKind::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(code: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(code)
    }

    #[test]
    fn classifies_refused_by_kind() {
        let e = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "r");
        assert_eq!(classify_io_error(&e), FailureKind::ConnectionRefused);
    }

    #[test]
    fn classifies_reset_by_kind() {
        let e = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "r");
        assert_eq!(classify_io_error(&e), FailureKind::ConnectionReset);
    }

    #[test]
    fn classifies_timeout_by_kind() {
        let e = std::io::Error::new(std::io::ErrorKind::TimedOut, "t");
        assert_eq!(classify_io_error(&e), FailureKind::Timeout);
    }

    #[test]
    fn classifies_unreachable_by_portable_kind() {
        let net = std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "net");
        let host = std::io::Error::new(std::io::ErrorKind::HostUnreachable, "host");
        assert_eq!(classify_io_error(&net), FailureKind::NetworkUnreachable);
        assert_eq!(classify_io_error(&host), FailureKind::HostUnreachable);
    }

    #[test]
    fn classifies_aborted_and_network_down_by_portable_kind() {
        let aborted = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "aborted");
        let down = std::io::Error::new(std::io::ErrorKind::NetworkDown, "down");
        assert_eq!(classify_io_error(&aborted), FailureKind::ConnectionReset);
        assert_eq!(classify_io_error(&down), FailureKind::NetworkUnreachable);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn classifies_unreachable_by_os_code() {
        assert_eq!(
            classify_io_error(&err(libc::ENETUNREACH)),
            FailureKind::NetworkUnreachable
        );
        assert_eq!(classify_io_error(&err(libc::ENETDOWN)), FailureKind::NetworkUnreachable);
        assert_eq!(
            classify_io_error(&err(libc::EHOSTUNREACH)),
            FailureKind::HostUnreachable
        );
        assert_eq!(classify_io_error(&err(libc::EHOSTDOWN)), FailureKind::HostUnreachable);
        assert_eq!(classify_io_error(&err(libc::ETIMEDOUT)), FailureKind::Timeout);
        assert_eq!(classify_io_error(&err(libc::ECONNRESET)), FailureKind::ConnectionReset);
        assert_eq!(
            classify_io_error(&err(libc::ECONNREFUSED)),
            FailureKind::ConnectionRefused
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn classifies_local_stack_denials_as_local_unreachability() {
        assert_eq!(
            classify_io_error(&err(libc::EADDRNOTAVAIL)),
            FailureKind::NetworkUnreachable
        );
        assert_eq!(
            classify_io_error(&err(libc::EAFNOSUPPORT)),
            FailureKind::NetworkUnreachable
        );
        assert_eq!(classify_io_error(&err(libc::EHOSTDOWN)), FailureKind::HostUnreachable);
        assert_eq!(classify_io_error(&err(libc::EACCES)), FailureKind::HostUnreachable);
        assert_eq!(classify_io_error(&err(libc::EPERM)), FailureKind::HostUnreachable);
    }

    #[cfg(windows)]
    #[test]
    fn classifies_windows_wsa_codes_as_local_unreachability() {
        assert_eq!(classify_io_error(&err(10_051)), FailureKind::NetworkUnreachable); // WSAENETUNREACH
        assert_eq!(classify_io_error(&err(10_049)), FailureKind::NetworkUnreachable); // WSAEADDRNOTAVAIL
        assert_eq!(classify_io_error(&err(10_047)), FailureKind::NetworkUnreachable); // WSAEAFNOSUPPORT
        assert_eq!(classify_io_error(&err(10_065)), FailureKind::HostUnreachable); // WSAEHOSTUNREACH
        assert_eq!(classify_io_error(&err(10_064)), FailureKind::HostUnreachable); // WSAEHOSTDOWN
        assert_eq!(classify_io_error(&err(10_013)), FailureKind::HostUnreachable);
    }

    #[test]
    fn unknown_os_error_is_other() {
        assert_eq!(classify_io_error(&err(9999)), FailureKind::Other);
    }
}
