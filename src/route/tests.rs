use super::{
    ICMP_RECV_BUFFER, ICMP_SOCKET_TYPE, IcmpReply, RouteHop, aggregate_runs, decode_ipv4_source, decode_ipv6_source,
    icmp_reply_matches, is_terminal_icmp_reply, next_probe_payload, parse_icmp_reply, parse_icmpv6_reply,
    probe_destination_port,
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
    assert_eq!(reply.quoted_dst, std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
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
    let target = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    assert!(icmp_reply_matches(&reply, target, 0x1234, 0x829a, nonce));
    assert!(
        !icmp_reply_matches(&reply, target, 0x1234, 0x829a, *b"other-01"),
        "a wrong nonce must never match"
    );
    assert!(
        !icmp_reply_matches(&reply, target, 0x1111, 0x829a, nonce),
        "a wrong local port must never match"
    );
    assert!(
        !icmp_reply_matches(
            &reply,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            0x1234,
            0x829a,
            nonce
        ),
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
    let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
    let v6 = std::net::IpAddr::V6("2001:db8::9".parse().unwrap());
    let router: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let reply = |target, icmp_type, icmp_code| IcmpReply {
        icmp_type,
        icmp_code,
        src_port: 1,
        dst_port: 2,
        quoted_dst: target,
        payload: None,
    };
    assert!(is_terminal_icmp_reply(&reply(v4, 3, 3), router, v4));
    assert!(!is_terminal_icmp_reply(&reply(v4, 3, 4), router, v4));
    assert!(!is_terminal_icmp_reply(&reply(v4, 3, 9), router, v4));
    assert!(!is_terminal_icmp_reply(&reply(v4, 11, 0), router, v4));
    assert!(is_terminal_icmp_reply(&reply(v4, 3, 4), v4, v4));
    assert!(is_terminal_icmp_reply(&reply(v4, 11, 0), v4, v4));

    assert!(is_terminal_icmp_reply(&reply(v6, 1, 4), router, v6));
    assert!(!is_terminal_icmp_reply(&reply(v6, 1, 3), router, v6));
    assert!(!is_terminal_icmp_reply(&reply(v6, 3, 0), router, v6));
    assert!(is_terminal_icmp_reply(&reply(v6, 1, 4), v6, v6));
    assert!(is_terminal_icmp_reply(&reply(v6, 3, 0), v6, v6));
}

#[test]
fn source_address_validation_rejects_bad_family_and_short_length() {
    // SAFETY: both sockaddr structs are plain-old-data and valid when zero-initialized.
    let mut addr4: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr4.sin_family = libc::AF_INET as libc::sa_family_t;
    addr4.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::new(192, 0, 2, 5)).to_be();
    let full4 = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    assert_eq!(
        decode_ipv4_source(&addr4, full4),
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 5)))
    );
    assert_eq!(decode_ipv4_source(&addr4, full4 - 1), None);
    addr4.sin_family = libc::AF_INET6 as libc::sa_family_t;
    assert_eq!(decode_ipv4_source(&addr4, full4), None);

    // SAFETY: `sockaddr_in6` is plain-old-data and valid when zero-initialized.
    let mut addr6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    let ipv6: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
    addr6.sin6_addr.s6_addr = ipv6.octets();
    let full6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    assert_eq!(decode_ipv6_source(&addr6, full6), Some(std::net::IpAddr::V6(ipv6)));
    assert_eq!(decode_ipv6_source(&addr6, full6 - 1), None);
    addr6.sin6_family = libc::AF_INET as libc::sa_family_t;
    assert_eq!(decode_ipv6_source(&addr6, full6), None);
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

fn build_icmpv6_time_exceeded(inner_udp_src: u16, dst: std::net::Ipv6Addr) -> Vec<u8> {
    let mut packet = vec![3, 0, 0, 0, 0, 0, 0, 0]; // ICMPv6 time exceeded
    packet.extend_from_slice(&[0x60, 0, 0, 0, 0, 16, 17, 64]);
    packet.extend_from_slice(&[0u8; 16]); // quoted source address
    packet.extend_from_slice(&dst.octets()); // quoted destination address
    packet.extend_from_slice(&inner_udp_src.to_be_bytes());
    packet.extend_from_slice(&[0x82, 0x9a, 0, 16, 0, 0]);
    packet
}

#[test]
fn parses_icmpv6_quotes_with_and_without_outer_header() {
    let target: std::net::IpAddr = "2001:db8::9".parse().unwrap();
    let mut packet = build_icmpv6_time_exceeded(0x1234, "2001:db8::9".parse().unwrap());
    let nonce = *b"nonce-v6";
    packet.extend_from_slice(&nonce);
    let reply = parse_icmpv6_reply(&packet, packet.len()).expect("valid ICMPv6 reply");
    assert_eq!(
        (reply.icmp_type, reply.icmp_code, reply.src_port, reply.dst_port),
        (3, 0, 0x1234, 0x829a)
    );
    assert_eq!(reply.quoted_dst, target);
    assert_eq!(reply.payload, Some(nonce));
    assert!(icmp_reply_matches(&reply, target, 0x1234, 0x829a, nonce));
    assert!(!icmp_reply_matches(
        &reply,
        "2001:db8::10".parse().unwrap(),
        0x1234,
        0x829a,
        nonce
    ));
    assert!(!icmp_reply_matches(&reply, target, 0x1234, 0x829a, *b"other-v6"));

    let minimal = build_icmpv6_time_exceeded(0x1234, "2001:db8::9".parse().unwrap());
    let no_payload = parse_icmpv6_reply(&minimal, minimal.len()).expect("header-only quote");
    assert!(no_payload.payload.is_none());
    assert!(icmp_reply_matches(&no_payload, target, 0x1234, 0x829a, nonce));

    let mut with_outer = vec![0u8; 40];
    with_outer[0] = 0x60;
    with_outer.extend_from_slice(&packet);
    let wrapped = parse_icmpv6_reply(&with_outer, with_outer.len()).expect("outer IPv6 header");
    assert_eq!(wrapped.quoted_dst, target);
    assert_eq!(wrapped.payload, Some(nonce));
}

#[test]
fn rejects_malformed_icmpv6_quotes() {
    let target = "2001:db8::9".parse().unwrap();
    let base = build_icmpv6_time_exceeded(0x1234, target);
    assert_eq!(parse_icmpv6_reply(&base[..8], 8), None);
    assert_eq!(parse_icmpv6_reply(&base[..40], 40), None);

    let mut not_udp = base.clone();
    not_udp[8 + 6] = 6; // quoted IPv6 next header is TCP
    assert_eq!(parse_icmpv6_reply(&not_udp, not_udp.len()), None);

    let mut not_ipv6 = base.clone();
    not_ipv6[8] = 0x40; // quoted version 4
    assert_eq!(parse_icmpv6_reply(&not_ipv6, not_ipv6.len()), None);

    let mut echo = base;
    echo[0] = 128; // ICMPv6 echo request is not an error reply
    assert_eq!(parse_icmpv6_reply(&echo, echo.len()), None);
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
        let _ = parse_icmpv6_reply(&bytes, reported);
        let _ = parse_icmpv6_reply(&bytes, len);
    }
}
