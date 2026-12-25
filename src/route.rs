use crate::model::{LatencyStats, LatencySummary};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// One traceroute hop.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RouteHop {
    /// Hop TTL.
    pub ttl: u8,
    /// Responding router, if any.
    pub addr: Option<IpAddr>,
    /// Reverse-DNS name, if resolved.
    pub hostname: Option<String>,
    /// Round-trip time in milliseconds.
    pub rtt_ms: Option<u64>,
    /// Whether the hop timed out.
    pub lost: bool,
}

/// Traceroute parameters.
#[derive(Debug, Clone, Copy)]
pub struct TracerouteConfig {
    /// Maximum hop count.
    pub max_hops: u8,
    /// Per-probe timeout.
    pub timeout: Duration,
    /// Probes per hop.
    pub probes_per_hop: u8,
}

impl Default for TracerouteConfig {
    fn default() -> Self {
        Self {
            max_hops: 30,
            timeout: Duration::from_secs(1),
            probes_per_hop: 3,
        }
    }
}

/// Aggregated statistics for one hop across repeated runs.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RouteHopStats {
    /// Hop TTL.
    pub ttl: u8,
    /// Number of runs with a response.
    pub answered: u16,
    /// Distinct responder addresses.
    pub addrs: Vec<IpAddr>,
    /// Resolved hostname, if any.
    pub hostname: Option<String>,
    /// Latency statistics.
    pub rtt: LatencySummary,
    /// Whether the responder changed between runs.
    pub path_changed: bool,
}

/// Aggregated repeated traceroute.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RouteRepeat {
    /// Number of runs.
    pub runs: usize,
    /// Per-hop statistics.
    pub hops: Vec<RouteHopStats>,
}

/// Aggregate repeated traceroute runs per hop.
#[must_use]
pub fn aggregate_runs(hops_by_run: &[Vec<RouteHop>]) -> RouteRepeat {
    let mut by_ttl: BTreeMap<u8, (u16, Vec<IpAddr>, Option<String>, LatencyStats)> = BTreeMap::new();
    for run in hops_by_run {
        for hop in run {
            let entry = by_ttl
                .entry(hop.ttl)
                .or_insert_with(|| (0, Vec::new(), None, LatencyStats::default()));
            if hop.lost {
                continue;
            }
            entry.0 = entry.0.saturating_add(1);
            if let Some(addr) = hop.addr
                && !entry.1.contains(&addr)
            {
                entry.1.push(addr);
            }
            if let Some(ms) = hop.rtt_ms {
                entry.3.push(ms);
            }
            if let Some(name) = &hop.hostname
                && entry.2.is_none()
                && !name.is_empty()
            {
                entry.2 = Some(name.clone());
            }
        }
    }
    let runs = hops_by_run.len();
    let hops = by_ttl
        .into_iter()
        .map(|(ttl, (answered, addrs, hostname, latency))| RouteHopStats {
            ttl,
            answered,
            path_changed: addrs.len() > 1,
            addrs,
            hostname,
            rtt: latency.summarize(),
        })
        .collect();
    RouteRepeat { runs, hops }
}

/// Run `count` traces and aggregate them per hop.
///
/// # Errors
///
/// Returns a platform or socket error from the trace.
pub fn traceroute_repeat(target: IpAddr, cfg: TracerouteConfig, count: usize) -> Result<RouteRepeat, String> {
    let mut runs = Vec::with_capacity(count.max(1));
    for _ in 0..count.max(1) {
        runs.push(traceroute(target, &cfg)?);
    }
    Ok(aggregate_runs(&runs))
}

/// Trace the route to `target`.
///
/// # Errors
///
/// Returns a platform or socket error, or an unsupported-platform message.
pub fn traceroute(target: IpAddr, cfg: &TracerouteConfig) -> Result<Vec<RouteHop>, String> {
    #[cfg(target_os = "linux")]
    {
        traceroute_linux(target, cfg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target, cfg);
        Err("route diagnostics are currently supported only on Linux".to_string())
    }
}

#[cfg(target_os = "linux")]
fn traceroute_linux(target: IpAddr, cfg: &TracerouteConfig) -> Result<Vec<RouteHop>, String> {
    let IpAddr::V4(target_v4) = target else {
        return Err("route diagnostics are currently IPv4-only on Linux".to_string());
    };

    let icmp_fd = open_icmp_socket()?;
    let mut hops = Vec::new();
    let mut recv_buf = [0u8; ICMP_RECV_BUFFER];

    for ttl in 1..=cfg.max_hops {
        let mut terminal_reply = false;
        let mut hop = RouteHop {
            ttl,
            addr: None,
            hostname: None,
            rtt_ms: None,
            lost: true,
        };

        for probe in 0..cfg.probes_per_hop {
            let udp = match UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)) {
                Ok(u) => u,
                Err(e) => return Err(format!("failed to bind UDP probe socket: {e}")),
            };
            let local_port = match udp.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return Err(format!("failed to read UDP probe socket port: {e}")),
            };
            if let Err(e) = udp.set_ttl(u32::from(ttl)) {
                return Err(format!("failed to set TTL {ttl}: {e}"));
            }
            let probe_dest = SocketAddr::new(target, 33_434 + u16::from(probe));
            let probe_payload = next_probe_payload();
            if let Err(e) = udp.send_to(&probe_payload, probe_dest) {
                return Err(format!("failed to send traceroute probe to {probe_dest}: {e}"));
            }

            let start = std::time::Instant::now();
            let deadline = start
                .checked_add(cfg.timeout)
                .unwrap_or_else(|| start + Duration::from_hours(365 * 24));
            while std::time::Instant::now() < deadline {
                match recv_icmp(icmp_fd.0, &mut recv_buf, deadline) {
                    Ok(None) => break, // timeout
                    Ok(Some((src, reply))) => {
                        if icmp_reply_matches(&reply, target_v4, local_port, probe_dest.port(), probe_payload) {
                            hop.addr = Some(src);
                            hop.rtt_ms = Some(start.elapsed().as_millis() as u64);
                            hop.lost = false;
                            terminal_reply = is_terminal_icmp_reply(&reply, src, target_v4);
                            break;
                        }
                    }
                    Err(e) => return Err(format!("failed to receive ICMP reply: {e}")),
                }
            }
            if !hop.lost {
                break;
            }
        }

        hops.push(hop);
        if terminal_reply {
            break;
        }
    }

    Ok(hops)
}

#[cfg(target_os = "linux")]
struct RawSocket(i32);

#[cfg(target_os = "linux")]
impl Drop for RawSocket {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open raw-socket descriptor owned by this RAII guard.
        unsafe {
            libc::close(self.0);
        }
    }
}

#[cfg(target_os = "linux")]
fn open_icmp_socket() -> Result<RawSocket, String> {
    use libc::{AF_INET, IPPROTO_ICMP, socket};
    use std::io;

    // SAFETY: `socket` takes no pointers and the constants are valid for an ICMP socket.
    let fd = unsafe { socket(AF_INET, ICMP_SOCKET_TYPE, IPPROTO_ICMP) };
    if fd < 0 {
        return Err(format!(
            "failed to open raw ICMP socket (requires root/CAP_NET_RAW): {}",
            io::Error::last_os_error()
        ));
    }
    let socket = RawSocket(fd);
    if let Err(e) = set_icmp_recv_timeout(socket.0, Duration::from_millis(100)) {
        return Err(format!("failed to configure raw ICMP socket receive timeout: {e}"));
    }
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn set_icmp_recv_timeout(fd: i32, timeout: Duration) -> std::io::Result<()> {
    use libc::{SO_RCVTIMEO, SOL_SOCKET, setsockopt, timeval};

    let timeout = timeout.max(Duration::from_micros(1));
    let tv = timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `tv` is a valid `timeval` and the pointer/length match `SO_RCVTIMEO`.
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<timeval>() as u32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn recv_icmp(fd: i32, buf: &mut [u8], deadline: std::time::Instant) -> std::io::Result<Option<(IpAddr, IcmpReply)>> {
    // SAFETY: `sockaddr_in` is plain-old-data and valid when zero-initialized.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut addr_len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        set_icmp_recv_timeout(fd, deadline.saturating_duration_since(now))?;
        // SAFETY: `buf` and `addr` are live for the call; lengths match their sizes.
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                (&raw mut addr).cast::<libc::sockaddr>().cast(),
                &raw mut addr_len,
            )
        };
        if n > 0 {
            let Some(src) = decode_icmp_source(&addr, addr_len) else {
                continue;
            };
            if let Some(reply) = parse_icmp_reply(buf, n as usize) {
                return Ok(Some((src, reply)));
            }
            continue;
        }
        if n == 0 {
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut {
            continue;
        }
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
const ICMP_RECV_BUFFER: usize = 2048;

#[cfg(target_os = "linux")]
const ICMP_SOCKET_TYPE: libc::c_int = libc::SOCK_RAW | libc::SOCK_CLOEXEC;

#[cfg(target_os = "linux")]
static NEXT_PROBE_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(target_os = "linux")]
fn next_probe_payload() -> [u8; 8] {
    let sequence = NEXT_PROBE_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    (sequence ^ (u64::from(std::process::id()) << 32)).to_be_bytes()
}

#[cfg(target_os = "linux")]
fn decode_icmp_source(addr: &libc::sockaddr_in, addr_len: libc::socklen_t) -> Option<IpAddr> {
    if addr.sin_family != libc::AF_INET as libc::sa_family_t
        || addr_len < std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
    {
        return None;
    }
    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr))))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IcmpReply {
    icmp_type: u8,
    icmp_code: u8,
    src_port: u16,
    dst_port: u16,
    quoted_dst: Ipv4Addr,
    payload: Option<[u8; 8]>,
}

#[cfg(target_os = "linux")]
fn is_terminal_icmp_reply(reply: &IcmpReply, src: IpAddr, target: Ipv4Addr) -> bool {
    src == IpAddr::V4(target) || (reply.icmp_type == 3 && reply.icmp_code == 3)
}

#[cfg(target_os = "linux")]
fn icmp_reply_matches(reply: &IcmpReply, target: Ipv4Addr, local_port: u16, dst_port: u16, payload: [u8; 8]) -> bool {
    reply.src_port == local_port
        && reply.dst_port == dst_port
        && reply.quoted_dst == target
        && reply.payload.is_none_or(|quoted| quoted == payload)
}

#[cfg(target_os = "linux")]
fn parse_icmp_reply(buf: &[u8], len: usize) -> Option<IcmpReply> {
    if len < 28 || len > buf.len() {
        return None;
    }
    let outer_ihl = ((buf[0] & 0x0f) as usize) * 4;
    if outer_ihl < 20 || outer_ihl + 8 > len {
        return None;
    }
    let icmp_type = buf[outer_ihl];
    let icmp_code = buf[outer_ihl + 1];
    if icmp_type != 11 && icmp_type != 3 {
        return None;
    }
    let inner_start = outer_ihl + 8;
    if inner_start + 20 > len {
        return None;
    }
    if buf[inner_start] >> 4 != 4 || buf[inner_start + 9] != 17 {
        return None;
    }
    let inner_ihl = ((buf[inner_start] & 0x0f) as usize) * 4;
    if inner_ihl < 20 {
        return None;
    }
    let udp_start = inner_start + inner_ihl;
    if udp_start + 8 > len {
        return None;
    }
    let quoted_dst = Ipv4Addr::new(
        buf[inner_start + 16],
        buf[inner_start + 17],
        buf[inner_start + 18],
        buf[inner_start + 19],
    );
    let src_port = u16::from_be_bytes([buf[udp_start], buf[udp_start + 1]]);
    let dst_port = u16::from_be_bytes([buf[udp_start + 2], buf[udp_start + 3]]);
    let payload = if len >= udp_start + 16 {
        let mut value = [0u8; 8];
        value.copy_from_slice(&buf[udp_start + 8..udp_start + 16]);
        Some(value)
    } else {
        None
    };
    Some(IcmpReply {
        icmp_type,
        icmp_code,
        src_port,
        dst_port,
        quoted_dst,
        payload,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        ICMP_RECV_BUFFER, ICMP_SOCKET_TYPE, IcmpReply, RouteHop, aggregate_runs, decode_icmp_source,
        icmp_reply_matches, is_terminal_icmp_reply, next_probe_payload, parse_icmp_reply,
    };

    #[test]
    fn aggregate_runs_saturates_answered_at_u16_max() {
        let answered = u16::MAX as usize + 2;
        let mut runs = Vec::with_capacity(answered);
        for _ in 0..answered {
            runs.push(vec![RouteHop {
                ttl: 1,
                addr: Some("192.0.2.1".parse().unwrap()),
                hostname: None,
                rtt_ms: Some(3),
                lost: false,
            }]);
        }
        let rep = aggregate_runs(&runs);
        assert_eq!(rep.hops[0].answered, u16::MAX, "must saturate, not wrap");
        assert!(!rep.hops[0].path_changed);
    }

    fn build_icmp_time_exceeded(inner_udp_src: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0x45); // version 4, IHL 5
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        p.push(11);
        p.push(0);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        p.push(0x45);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(&inner_udp_src.to_be_bytes());
        p.extend_from_slice(&[0x82, 0x9a, 0, 8, 0, 0]);
        p
    }

    #[test]
    fn parses_inner_udp_source_port() {
        let p = build_icmp_time_exceeded(0x1234);
        let reply = parse_icmp_reply(&p, p.len()).expect("valid ICMP reply");
        assert_eq!(
            (reply.icmp_type, reply.icmp_code, reply.src_port, reply.dst_port),
            (11, 0, 0x1234, 0x829a)
        );
        assert_eq!(reply.quoted_dst, std::net::Ipv4Addr::UNSPECIFIED);
        assert_eq!(reply.payload, None, "UDP-header-only quote has no payload");
        assert_eq!(parse_icmp_reply(&p[..20], p.len()), None, "len must not exceed buffer");
    }

    #[test]
    fn parses_quoted_payload_and_matches_by_nonce() {
        let mut p = build_icmp_time_exceeded(0x1234);
        let nonce = *b"nonce-01";
        p.extend_from_slice(&nonce);
        let reply = parse_icmp_reply(&p, p.len()).expect("valid reply");
        assert_eq!(reply.payload, Some(nonce));
        let target = std::net::Ipv4Addr::UNSPECIFIED;
        assert!(icmp_reply_matches(&reply, target, 0x1234, 0x829a, nonce,));
        assert!(
            !icmp_reply_matches(&reply, target, 0x1234, 0x829a, *b"other-01"),
            "a wrong nonce must never match"
        );
        assert!(
            !icmp_reply_matches(&reply, target, 0x1111, 0x829a, nonce),
            "a wrong local port must never match"
        );
        assert!(
            !icmp_reply_matches(&reply, std::net::Ipv4Addr::new(192, 0, 2, 7), 0x1234, 0x829a, nonce),
            "a mismatched quoted destination must never match"
        );
        let minimal = build_icmp_time_exceeded(0x1234);
        let no_payload = parse_icmp_reply(&minimal, minimal.len()).expect("header quote");
        assert!(
            icmp_reply_matches(&no_payload, target, 0x1234, 0x829a, nonce),
            "minimal quotes without payload remain matchable by ports"
        );
    }

    #[test]
    fn terminal_icmp_requires_destination_or_port_unreachable() {
        let target = std::net::Ipv4Addr::new(192, 0, 2, 9);
        let router: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let reply = |icmp_type, icmp_code| IcmpReply {
            icmp_type,
            icmp_code,
            src_port: 1,
            dst_port: 2,
            quoted_dst: target,
            payload: None,
        };
        assert!(is_terminal_icmp_reply(&reply(3, 3), router, target));
        assert!(!is_terminal_icmp_reply(&reply(3, 4), router, target));
        assert!(!is_terminal_icmp_reply(&reply(3, 9), router, target));
        assert!(!is_terminal_icmp_reply(&reply(11, 0), router, target));
        assert!(is_terminal_icmp_reply(&reply(3, 4), target.into(), target));
        assert!(is_terminal_icmp_reply(&reply(11, 0), target.into(), target));
    }

    #[test]
    fn source_address_validation_rejects_bad_family_and_short_length() {
        // SAFETY: `sockaddr_in` is plain-old-data and valid when zero-initialized.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::new(192, 0, 2, 5)).to_be();
        let full = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            decode_icmp_source(&addr, full),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 5)))
        );
        assert_eq!(decode_icmp_source(&addr, full - 1), None);
        addr.sin_family = libc::AF_INET6 as libc::sa_family_t;
        assert_eq!(decode_icmp_source(&addr, full), None);
    }

    #[test]
    fn socket_flags_nonzero_nonces_and_recv_buffer_are_hardened() {
        assert_ne!(ICMP_SOCKET_TYPE & libc::SOCK_CLOEXEC, 0);
        assert_ne!(next_probe_payload(), next_probe_payload());
        const {
            assert!(ICMP_RECV_BUFFER >= 1500);
        }
    }

    #[test]
    fn parses_outer_ip_options_and_a_large_quote() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&[0x46, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
        packet.push(0x45);
        packet.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let local = 0x1234u16.to_be_bytes();
        let remote = 0x829au16.to_be_bytes();
        packet.extend_from_slice(&local);
        packet.extend_from_slice(&remote);
        packet.extend_from_slice(&[0, 16, 0, 0]);
        packet.extend_from_slice(b"nonce-02");
        let reply = parse_icmp_reply(&packet, packet.len()).expect("IP options parsed");
        assert_eq!(reply.icmp_type, 11);
        assert_eq!(reply.payload, Some(*b"nonce-02"));
    }

    #[test]
    fn parses_destination_unreachable_as_the_final_hop_reply() {
        let mut p = build_icmp_time_exceeded(0x1234);
        p[20] = 3; // type: destination unreachable
        let reply = parse_icmp_reply(&p, p.len()).expect("destination unreachable");
        assert_eq!(reply.icmp_type, 3);
        assert_eq!(reply.src_port, 0x1234);
        assert_eq!(reply.dst_port, 0x829a);
    }

    #[test]
    fn rejects_non_icmp_types() {
        let mut p = build_icmp_time_exceeded(0x1234);
        p[20] = 0; // echo reply
        assert_eq!(parse_icmp_reply(&p, p.len()), None);
        p[20] = 5;
        assert_eq!(parse_icmp_reply(&p, p.len()), None);
    }

    #[test]
    fn rejects_quoted_datagrams_that_are_not_ipv4_udp() {
        let mut no_udp = build_icmp_time_exceeded(0x1234);
        no_udp[37] = 1; // inner protocol: ICMP instead of UDP
        assert_eq!(parse_icmp_reply(&no_udp, no_udp.len()), None);

        let mut no_ipv4 = build_icmp_time_exceeded(0x1234);
        no_ipv4[28] = (no_ipv4[28] & 0x0f) | 0x60; // inner version: 6 instead of 4
        assert_eq!(parse_icmp_reply(&no_ipv4, no_ipv4.len()), None);
    }

    #[test]
    fn rejects_short_buffers() {
        assert_eq!(parse_icmp_reply(&[0u8; 8], 8), None);
    }

    #[test]
    fn rejects_zero_header_lengths() {
        let mut outer = build_icmp_time_exceeded(0x1234);
        outer[0] = 0x40; // outer IHL 0
        assert_eq!(parse_icmp_reply(&outer, outer.len()), None);

        let mut inner = build_icmp_time_exceeded(0x1234);
        inner[28] = 0x40; // inner IHL 0
        assert_eq!(parse_icmp_reply(&inner, inner.len()), None);
    }

    #[test]
    fn parse_icmp_reply_survives_arbitrary_fuzz_inputs() {
        let mut state = 0xA076_1D64_78BD_642Fu64;
        for _ in 0..4000 {
            let mut next = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state >> 32
            };
            let len = (next() % 256) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let reported = if len == 0 { 0 } else { (next() as usize) % (len + 8) };
            let _ = parse_icmp_reply(&bytes, reported);
            let _ = parse_icmp_reply(&bytes, len);
        }
    }
}

#[cfg(test)]
mod repeat_tests {
    use super::aggregate_runs;
    use crate::RouteHop;

    fn hop(ttl: u8, addr: Option<&str>, rtt_ms: Option<u64>, lost: bool) -> RouteHop {
        RouteHop {
            ttl,
            addr: addr.map(|s| s.parse().unwrap()),
            hostname: None,
            rtt_ms,
            lost,
        }
    }

    #[test]
    fn stable_path_aggregates_a_single_router() {
        let runs = vec![
            vec![
                hop(1, Some("192.0.2.1"), Some(3), false),
                hop(2, Some("192.0.2.2"), Some(9), false),
            ],
            vec![
                hop(1, Some("192.0.2.1"), Some(5), false),
                hop(2, Some("192.0.2.2"), Some(11), false),
            ],
        ];
        let rep = aggregate_runs(&runs);
        assert_eq!(rep.runs, 2);
        assert_eq!(rep.hops.len(), 2);
        let h1 = &rep.hops[0];
        assert_eq!(h1.ttl, 1);
        assert_eq!(h1.answered, 2);
        assert_eq!(h1.addrs, vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
        assert!(!h1.path_changed, "a stable router must not flag a path change");
        assert_eq!(h1.rtt.count, 2);
        assert_eq!(h1.rtt.min, Some(3));
        assert_eq!(h1.rtt.max, Some(5));
    }

    #[test]
    fn divergent_path_lists_both_routers_and_flags_change() {
        let runs = vec![
            vec![hop(1, Some("192.0.2.1"), Some(2), false)],
            vec![hop(1, Some("192.0.2.9"), Some(4), false)],
        ];
        let rep = aggregate_runs(&runs);
        assert_eq!(rep.hops.len(), 1);
        let h = &rep.hops[0];
        assert_eq!(h.answered, 2);
        assert_eq!(h.addrs.len(), 2);
        assert!(h.path_changed, "two distinct routers must flag a path change");
        assert_eq!(h.rtt.min, Some(2));
        assert_eq!(h.rtt.max, Some(4));
    }

    #[test]
    fn lost_hops_count_answered_and_stay_empty() {
        let runs = vec![
            vec![hop(1, Some("192.0.2.1"), Some(3), false), hop(2, None, None, true)],
            vec![hop(1, None, None, true), hop(2, None, None, true)],
        ];
        let rep = aggregate_runs(&runs);
        assert_eq!(rep.hops.len(), 2);
        let h1 = &rep.hops[0];
        assert_eq!(h1.answered, 1, "hop answered in one of two runs");
        assert_eq!(h1.addrs, vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(h1.rtt.count, 1);
        let h2 = &rep.hops[1];
        assert_eq!(h2.answered, 0, "a fully-lost hop never answers");
        assert_eq!(h2.addrs, Vec::<std::net::IpAddr>::new());
    }

    #[test]
    fn runs_with_different_hop_sets_union_by_ttl() {
        let runs = vec![
            vec![
                hop(1, Some("192.0.2.1"), Some(2), false),
                hop(2, Some("192.0.2.2"), Some(3), false),
            ],
            vec![hop(1, Some("192.0.2.1"), Some(1), false)],
        ];
        let rep = aggregate_runs(&runs);
        assert_eq!(rep.hops.len(), 2, "both hops are in the union");
        assert_eq!(rep.hops[0].answered, 2);
        assert_eq!(rep.hops[1].answered, 1, "hop 2 only answered in the first run");
    }
}
