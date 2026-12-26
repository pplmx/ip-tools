use super::{
    ICMP_RECV_BUFFER, ICMP_SOCKET_TYPE, IcmpReply, RouteHop, aggregate_runs, decode_icmp_source, icmp_reply_matches,
    is_terminal_icmp_reply, next_probe_payload, parse_icmp_reply, probe_destination_port,
};

#[test]
fn probe_ports_are_unique_across_ttls_and_probes() {
    let mut seen = std::collections::HashSet::new();
    for ttl in 1..=u8::MAX {
        for probe in 0..u8::MAX {
            assert!(
                seen.insert(probe_destination_port(ttl, probe)),
                "duplicate port for ttl {ttl} probe {probe}"
            );
        }
    }
    assert_eq!(probe_destination_port(1, 0), 0x0100);
    assert_eq!(probe_destination_port(255, 255), 0xFFFF);
}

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
