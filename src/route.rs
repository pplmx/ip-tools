//! Hop-by-hop traceroute.

use crate::model::{LatencyStats, LatencySummary};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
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

/// Per-run strict-mode coverage for a repeated traceroute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteRepeatCoverage {
    /// Number of runs that had at least one lost hop.
    pub runs_with_lost_hops: usize,
    /// Number of runs that reached the target address.
    pub runs_reaching_target: usize,
}

#[derive(Default)]
struct HopAccumulator {
    answered: u16,
    addrs: Vec<IpAddr>,
    seen: HashSet<IpAddr>,
    hostname: Option<String>,
    latency: LatencyStats,
}

#[derive(Default)]
struct RepeatAccumulator {
    by_ttl: BTreeMap<u8, HopAccumulator>,
}

impl RepeatAccumulator {
    fn push_run(&mut self, run: &[RouteHop]) {
        for hop in run {
            let entry = self.by_ttl.entry(hop.ttl).or_default();
            if hop.lost {
                continue;
            }
            entry.answered = entry.answered.saturating_add(1);
            if let Some(addr) = hop.addr
                && entry.seen.insert(addr)
            {
                entry.addrs.push(addr);
            }
            if let Some(ms) = hop.rtt_ms {
                entry.latency.push(ms);
            }
            if let Some(name) = &hop.hostname
                && entry.hostname.is_none()
                && !name.is_empty()
            {
                entry.hostname = Some(name.clone());
            }
        }
    }

    fn finish(self, runs: usize) -> RouteRepeat {
        let hops = self
            .by_ttl
            .into_iter()
            .map(|(ttl, hop)| RouteHopStats {
                ttl,
                answered: hop.answered,
                path_changed: hop.addrs.len() > 1,
                addrs: hop.addrs,
                hostname: hop.hostname,
                rtt: hop.latency.summarize(),
            })
            .collect();
        RouteRepeat { runs, hops }
    }
}

fn record_run_coverage(coverage: &mut RouteRepeatCoverage, run: &[RouteHop], target: IpAddr) {
    if run.iter().any(|hop| hop.lost) {
        coverage.runs_with_lost_hops += 1;
    }
    if run.iter().any(|hop| hop.addr == Some(target)) {
        coverage.runs_reaching_target += 1;
    }
}

/// Aggregate repeated traceroute runs per hop.
#[must_use]
pub fn aggregate_runs(hops_by_run: &[Vec<RouteHop>]) -> RouteRepeat {
    let mut accumulator = RepeatAccumulator::default();
    for run in hops_by_run {
        accumulator.push_run(run);
    }
    accumulator.finish(hops_by_run.len())
}

/// Run `count` traces, aggregate them per hop, and report strict-mode coverage.
///
/// # Errors
///
/// Returns an error when `count` is zero, the config is invalid, or a platform
/// or socket error from the trace occurs.
pub fn traceroute_repeat_with_coverage(
    target: IpAddr,
    cfg: TracerouteConfig,
    count: usize,
) -> Result<(RouteRepeat, RouteRepeatCoverage), String> {
    if count == 0 {
        return Err("traceroute repeat count must be at least 1".to_string());
    }
    let mut accumulator = RepeatAccumulator::default();
    let mut coverage = RouteRepeatCoverage {
        runs_with_lost_hops: 0,
        runs_reaching_target: 0,
    };
    for _ in 0..count {
        let run = traceroute(target, &cfg)?;
        record_run_coverage(&mut coverage, &run, target);
        accumulator.push_run(&run);
    }
    Ok((accumulator.finish(count), coverage))
}

/// Run `count` traces and aggregate them per hop.
///
/// # Errors
///
/// Returns an error when `count` is zero, the config is invalid, or a platform
/// or socket error from the trace occurs.
pub fn traceroute_repeat(target: IpAddr, cfg: TracerouteConfig, count: usize) -> Result<RouteRepeat, String> {
    traceroute_repeat_with_coverage(target, cfg, count).map(|(repeat, _)| repeat)
}

/// Trace the route to `target`.
///
/// # Errors
///
/// Returns an error for an invalid config, or a platform or socket error or
/// unsupported-platform message.
pub fn traceroute(target: IpAddr, cfg: &TracerouteConfig) -> Result<Vec<RouteHop>, String> {
    if cfg.max_hops == 0 {
        return Err("traceroute max_hops must be at least 1".to_string());
    }
    if cfg.probes_per_hop == 0 {
        return Err("traceroute probes_per_hop must be at least 1".to_string());
    }
    if cfg.timeout.is_zero() {
        return Err("traceroute timeout must be greater than zero".to_string());
    }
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
    let ipv6 = target.is_ipv6();
    let icmp_fd = open_icmp_socket(ipv6)?;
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
            let unspecified = if ipv6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let udp = match UdpSocket::bind(SocketAddr::new(unspecified, 0)) {
                Ok(u) => u,
                Err(e) => return Err(format!("failed to bind UDP probe socket: {e}")),
            };
            let local_port = match udp.local_addr() {
                Ok(a) => a.port(),
                Err(e) => return Err(format!("failed to read UDP probe socket port: {e}")),
            };
            if ipv6 {
                set_ipv6_hop_limit(&udp, ttl)?;
            } else if let Err(e) = udp.set_ttl(u32::from(ttl)) {
                return Err(format!("failed to set TTL {ttl}: {e}"));
            }
            let probe_dest = SocketAddr::new(target, probe_destination_port(ttl, probe));
            let probe_payload = next_probe_payload();
            if let Err(e) = udp.send_to(&probe_payload, probe_dest) {
                return Err(format!("failed to send traceroute probe to {probe_dest}: {e}"));
            }

            let start = std::time::Instant::now();
            let deadline = start
                .checked_add(cfg.timeout)
                .unwrap_or_else(|| start + Duration::from_hours(365 * 24));
            while std::time::Instant::now() < deadline {
                match recv_icmp(icmp_fd.0, &mut recv_buf, deadline, ipv6) {
                    Ok(None) => break, // timeout
                    Ok(Some((src, reply))) => {
                        if icmp_reply_matches(&reply, target, local_port, probe_dest.port(), probe_payload) {
                            hop.addr = Some(src);
                            hop.rtt_ms = Some(start.elapsed().as_millis() as u64);
                            hop.lost = false;
                            terminal_reply = is_terminal_icmp_reply(&reply, src, target);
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
fn set_ipv6_hop_limit(udp: &UdpSocket, ttl: u8) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;

    let hop_limit = libc::c_int::from(ttl);
    // SAFETY: the fd is owned by `udp`, and the pointer/length point to a live c_int.
    let rc = unsafe {
        libc::setsockopt(
            udp.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_HOPS,
            (&raw const hop_limit).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "failed to set IPv6 hop limit {ttl}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_destination_port(ttl: u8, probe: u8) -> u16 {
    (u16::from(ttl) << 8) | u16::from(probe)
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
fn open_icmp_socket(ipv6: bool) -> Result<RawSocket, String> {
    use libc::{AF_INET, AF_INET6, IPPROTO_ICMP, IPPROTO_ICMPV6, socket};
    use std::io;

    let (domain, protocol) = if ipv6 {
        (AF_INET6, IPPROTO_ICMPV6)
    } else {
        (AF_INET, IPPROTO_ICMP)
    };
    // SAFETY: `socket` takes no pointers and the constants are valid for the selected ICMP domain.
    let fd = unsafe { socket(domain, ICMP_SOCKET_TYPE, protocol) };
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
fn recv_icmp(
    fd: i32,
    buf: &mut [u8],
    deadline: std::time::Instant,
    ipv6: bool,
) -> std::io::Result<Option<(IpAddr, IcmpReply)>> {
    // SAFETY: `sockaddr_storage` is plain-old-data and valid when zero-initialized.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        set_icmp_recv_timeout(fd, deadline.saturating_duration_since(now))?;
        let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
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
            let reply = if ipv6 {
                parse_icmpv6_reply(buf, n as usize)
            } else {
                parse_icmp_reply(buf, n as usize)
            };
            if let Some(reply) = reply {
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
fn decode_icmp_source(addr: &libc::sockaddr_storage, addr_len: libc::socklen_t) -> Option<IpAddr> {
    match libc::c_int::from(addr.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family is AF_INET and `sockaddr_storage` is suitably aligned.
            let addr = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in>() };
            decode_ipv4_source(addr, addr_len)
        }
        libc::AF_INET6 => {
            // SAFETY: the family is AF_INET6 and `sockaddr_storage` is suitably aligned.
            let addr = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in6>() };
            decode_ipv6_source(addr, addr_len)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn decode_ipv4_source(addr: &libc::sockaddr_in, addr_len: libc::socklen_t) -> Option<IpAddr> {
    if addr.sin_family != libc::AF_INET as libc::sa_family_t
        || addr_len < std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
    {
        return None;
    }
    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr))))
}

#[cfg(target_os = "linux")]
fn decode_ipv6_source(addr: &libc::sockaddr_in6, addr_len: libc::socklen_t) -> Option<IpAddr> {
    if addr.sin6_family != libc::AF_INET6 as libc::sa_family_t
        || addr_len < std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
    {
        return None;
    }
    Some(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IcmpReply {
    icmp_type: u8,
    icmp_code: u8,
    src_port: u16,
    dst_port: u16,
    quoted_dst: IpAddr,
    payload: Option<[u8; 8]>,
}

#[cfg(target_os = "linux")]
fn is_terminal_icmp_reply(reply: &IcmpReply, src: IpAddr, target: IpAddr) -> bool {
    let port_unreachable = match target {
        IpAddr::V4(_) => reply.icmp_type == 3 && reply.icmp_code == 3,
        IpAddr::V6(_) => reply.icmp_type == 1 && reply.icmp_code == 4,
    };
    src == target || port_unreachable
}

#[cfg(target_os = "linux")]
fn icmp_reply_matches(reply: &IcmpReply, target: IpAddr, local_port: u16, dst_port: u16, payload: [u8; 8]) -> bool {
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
        quoted_dst: IpAddr::V4(quoted_dst),
        payload,
    })
}

#[cfg(target_os = "linux")]
fn parse_icmpv6_reply(buf: &[u8], len: usize) -> Option<IcmpReply> {
    if len < 8 || len > buf.len() {
        return None;
    }
    // Linux raw ICMPv6 sockets normally deliver the ICMPv6 message without
    // an outer IPv6 header, but some configurations include it.
    let outer_header = if buf[0] >> 4 == 6 {
        if len < 40 {
            return None;
        }
        40usize
    } else {
        0usize
    };
    let quoted_start = outer_header + 8;
    if len < quoted_start + 48 {
        return None;
    }
    let icmp_type = buf[outer_header];
    let icmp_code = buf[outer_header + 1];
    if icmp_type != 1 && icmp_type != 3 {
        return None;
    }
    if buf[quoted_start] >> 4 != 6 || buf[quoted_start + 6] != 17 {
        return None;
    }
    let quoted_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[quoted_start + 24..quoted_start + 40]).ok()?);
    let udp_start = quoted_start + 40;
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
        quoted_dst: IpAddr::V6(quoted_dst),
        payload,
    })
}

#[cfg(test)]
mod repeat_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;
