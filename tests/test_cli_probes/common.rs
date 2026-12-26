//! Integration tests for the probe-family and diagnose CLI subcommands
//! against local listeners and fixtures. No privileges required; a few
//! resolver-path tests still query the host's configured system resolver (in
//! addition to local `--server` fixtures), so they assume its normal
//! `.invalid`/`.example` NXDOMAIN behaviour.
//!
//! These cover the thin `cli/*` handler wrappers (`tcp`, `tls`, `http`,
//! `http2`, `http3`, `probe`, `dns`, `diagnose`, `route`) that the probe
//! engine itself cannot test in-process.

pub use assert_cmd::Command;
pub use predicates::prelude::PredicateBooleanExt;
pub use predicates::str::contains;
pub use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
pub use std::thread;

pub fn temp_path(prefix: &str, suffix: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.subsec_nanos());
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos:x}-{id}{suffix}", std::process::id()))
}

#[cfg(unix)]
pub fn closed_loopback_port() -> SocketAddr {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::sync::{LazyLock, Mutex};

    static RESERVED: LazyLock<Mutex<Vec<OwnedFd>>> = LazyLock::new(|| Mutex::new(Vec::new()));

    // SAFETY: every FFI call receives initialized pointers of the documented
    // size; `fd` is an owned socket descriptor converted to `OwnedFd` exactly
    // once and kept alive so the bound port stays reserved without listening.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0;
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::bind(fd, (&raw const addr).cast::<libc::sockaddr>(), len) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            panic!("bind reserved port: {err}");
        }
        let mut bound: libc::sockaddr_in = std::mem::zeroed();
        let mut bound_len = len;
        if libc::getsockname(fd, (&raw mut bound).cast::<libc::sockaddr>(), &raw mut bound_len) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            panic!("getsockname reserved port: {err}");
        }
        let port = u16::from_be(bound.sin_port);
        assert_ne!(port, 0, "kernel returned ephemeral port 0");
        let owned = OwnedFd::from_raw_fd(fd);
        RESERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(owned);
        SocketAddr::from(([127, 0, 0, 1], port))
    }
}

#[cfg(not(unix))]
pub fn closed_loopback_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe port");
    listener.local_addr().expect("probe port addr")
}

/// Bind a plain TCP listener on the loopback that accepts connections.
/// Returns its socket address; a background thread consumes them (accepted
/// connections are dropped immediately, so clients see a reset, not a hang).
pub fn local_tcp_listener() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
    let addr = listener.local_addr().expect("listener address");
    thread::spawn(move || while listener.accept().is_ok() {});
    addr
}

/// A minimal in-process DNS server answering A / AAAA queries for any name
/// with the configured addresses (mirrors the unit-test responder in dns.rs).
pub fn local_dns_server(ipv4: &[&str], ipv6: &[&str]) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind dns server");
    let addr = sock.local_addr().expect("dns server address");
    let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
    let ipv6: Vec<IpAddr> = ipv6.iter().map(|a| a.parse().unwrap()).collect();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            if let Some(resp) = response(&buf[..n], &ipv4, &ipv6) {
                let _ = sock.send_to(&resp, peer);
            }
        }
    });
    addr
}

/// A local DNS server answering A with `ipv4` and SERVFAIL for AAAA.
pub fn servfail_aaaa_dns_server(ipv4: &[&str]) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind dns server");
    let addr = sock.local_addr().expect("dns server address");
    let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            if let Some(mut resp) = response(&buf[..n], &ipv4, &[]) {
                let ancount = u16::from_be_bytes([resp[6], resp[7]]);
                if ancount == 0 {
                    resp[3] = 0x82; // flags: QR|RD|RA, rcode SERVFAIL
                }
                let _ = sock.send_to(&resp, peer);
            }
        }
    });
    addr
}

/// A local DNS server that returns NXDOMAIN for names under `prefix` and
/// otherwise answers A queries with `ipv4`.
pub fn nxdomain_prefix_dns_server(ipv4: &[&str], prefix: &str) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind dns server");
    let addr = sock.local_addr().expect("dns server address");
    let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
    let prefix = prefix.to_ascii_lowercase();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let query = &buf[..n];
            let mut pos = 12usize;
            let mut name = String::new();
            while let Some(&len) = query.get(pos) {
                pos += 1;
                if len == 0 {
                    break;
                }
                let Some(label) = query.get(pos..pos + usize::from(len)) else {
                    name.clear();
                    break;
                };
                name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
                name.push('.');
                pos += usize::from(len);
            }
            let nxdomain = name.starts_with(&prefix);
            let Some(mut resp) = response(query, if nxdomain { &[] } else { &ipv4 }, &[]) else {
                continue;
            };
            if nxdomain {
                resp[3] = 0x83; // flags: QR|RD|RA, rcode NXDomain
            }
            let _ = sock.send_to(&resp, peer);
        }
    });
    addr
}

/// A local DNS server answering every query with NXDOMAIN (rcode 3, empty
/// answer). Used to verify that a custom resolver's nonexistent-name response
/// stays a failure rather than being mistaken for NODATA.
pub fn nxdomain_dns_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind nxdomain dns server");
    let addr = sock.local_addr().expect("dns server address");
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            if let Some(mut resp) = response(&buf[..n], &[], &[]) {
                resp[3] = 0x83; // flags: QR|RD|RA, rcode NXDomain
                let _ = sock.send_to(&resp, peer);
            }
        }
    });
    addr
}

/// A DNS server that holds the first query until a second query arrives, then
/// answers both. A sequential A-then-AAAA resolver times out on the first
/// lookup; a concurrent fan-out delivers both records within one timeout.
pub fn barrier_dns_server(ipv4: &[&str], ipv6: &[&str]) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind barrier dns server");
    let addr = sock.local_addr().expect("barrier dns server address");
    let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
    let ipv6: Vec<IpAddr> = ipv6.iter().map(|a| a.parse().unwrap()).collect();
    thread::spawn(move || {
        let mut held: Vec<(Vec<u8>, std::net::SocketAddr)> = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            held.push((buf[..n].to_vec(), peer));
            if held.len() >= 2 {
                for (query, peer) in std::mem::take(&mut held) {
                    if let Some(resp) = response(&query, &ipv4, &ipv6) {
                        let _ = sock.send_to(&resp, peer);
                    }
                }
            }
        }
    });
    addr
}

/// Build a standard DNS response to one A/AAAA query.
pub fn response(query: &[u8], ipv4: &[IpAddr], ipv6: &[IpAddr]) -> Option<Vec<u8>> {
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
            return None;
        }
        pos += len;
    }
    let question = &query[12..pos + 4];
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let answers: Vec<IpAddr> = match qtype {
        1 => ipv4.to_vec(),
        28 => ipv6.to_vec(),
        _ => Vec::new(),
    };
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    let ancount = u16::try_from(answers.len()).expect("fewer than 65536 answers");
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(question);
    for ip in &answers {
        out.extend_from_slice(&[0xC0, 0x0C]);
        let (type_code, rdlen): (u16, u16) = if ip.is_ipv4() { (1, 4) } else { (28, 16) };
        out.extend_from_slice(&type_code.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&rdlen.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
    }
    Some(out)
}

/// A minimal in-process DNS server answering every query with a single CNAME
/// whose target name embeds a raw ANSI ESC byte (`\x1b[31mEVIL`) — a control
/// byte on the wire; the report must escape it, never emit a live terminal
/// sequence.
pub fn cname_escape_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind dns server");
    let addr = sock.local_addr().expect("dns server address");
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            if let Some(resp) = cname_response(&buf[..n]) {
                let _ = sock.send_to(&resp, peer);
            }
        }
    });
    addr
}

/// Build a DNS answer: one CNAME whose target is the label
/// `ESC [ 3 1 m E V I L` (9 bytes) then root.
pub fn cname_response(query: &[u8]) -> Option<Vec<u8>> {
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
            return None;
        }
        pos += len;
    }
    let question = &query[12..pos + 4];
    let target: Vec<u8> = {
        let mut t = vec![9u8];
        t.extend_from_slice(&[0x1b, b'[', b'3', b'1', b'm', b'E', b'V', b'I', b'L']);
        t.push(0u8); // root
        t
    };
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&id);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // one answer
    out.extend_from_slice(&[0u8; 4]); // ns, ar counts
    out.extend_from_slice(question);
    out.extend_from_slice(&[0xC0, 0x0C]); // answer name: pointer to qname
    out.extend_from_slice(&5u16.to_be_bytes()); // CNAME
    out.extend_from_slice(&[0, 1]); // IN
    out.extend_from_slice(&60u32.to_be_bytes()); // ttl
    let rdlen = u16::try_from(target.len()).expect("short target");
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&target);
    Some(out)
}

pub fn cmd() -> Command {
    Command::cargo_bin("ip-x").expect("ip-x binary")
}

pub fn stdout(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

pub fn stderr(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}
