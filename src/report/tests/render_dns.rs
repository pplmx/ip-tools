use super::*;

#[test]
fn render_dns_covers_success_and_failure() {
    let obs = [
        dns_obs(
            ResolverKind::System,
            DnsRecordType::A,
            &["1.1.1.1", "8.8.8.8"],
            Some(5),
            None,
        ),
        dns_obs(
            ResolverKind::Custom("9.9.9.9:53".parse().unwrap()),
            DnsRecordType::Aaaa,
            &[],
            Some(7),
            None,
        ),
        dns_obs(ResolverKind::System, DnsRecordType::Aaaa, &[], None, Some("no answer")),
    ];
    let out = render_dns(&Style::plain(), "example.com", &obs);
    assert!(out.contains("DNS example.com"));
    assert!(out.contains("system"));
    assert!(out.contains("1.1.1.1"));
    assert!(out.contains("8.8.8.8"));
    assert!(out.contains("9.9.9.9:53"));
    assert!(out.contains('A'));
    assert!(out.contains("AAAA"));
    assert!(out.contains("no answer"));
}

#[test]
fn render_dns_handles_empty_and_no_records() {
    let obs = [dns_obs(ResolverKind::System, DnsRecordType::A, &[], None, None)];
    assert!(render_dns(&Style::plain(), "example.com", &obs).contains("no records"));
    assert!(render_dns(&Style::plain(), "example.com", &[]).contains("DNS example.com"));
}

#[test]
fn render_dns_keeps_every_observation_not_just_the_first_per_resolver() {
    let ptr = |addr: &str, target: &str| DnsObservation {
        hostname: addr.to_string(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Ptr,
        records: vec![DnsRecord::Ptr(target.to_string())],
        ttl: Some(60),
        latency_ms: Some(2),
        error: None,
    };
    let obs = [ptr("192.0.2.1", "one.example"), ptr("192.0.2.2", "two.example")];
    let out = render_dns(&Style::plain(), "example.com", &obs);
    assert!(
        out.contains("192.0.2.1 :: one.example"),
        "the first reverse row must carry its address label: {out}"
    );
    assert!(
        out.contains("192.0.2.2 :: two.example"),
        "the second reverse row must not be dropped: {out}"
    );
}

#[test]
fn render_dns_treats_zero_padded_ipv6_header_and_canonical_observation_as_same() {
    let ptr = DnsObservation {
        hostname: "2001:db8::1".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Ptr,
        records: vec![DnsRecord::Ptr("host.example".into())],
        ttl: Some(60),
        latency_ms: Some(2),
        error: None,
    };
    let out = render_dns(&Style::plain(), "[2001:0db8::1]", &[ptr]);
    assert!(
        !out.contains("2001:db8::1 :: "),
        "canonical reverse address must not be repeated as a label: {out}"
    );
    assert!(out.contains("PTR : host.example"), "{out}");
}

#[test]
fn render_dns_does_not_double_name_a_bracketed_ipv6_literal() {
    let ptr = |addr: &str, target: &str| DnsObservation {
        hostname: addr.to_string(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Ptr,
        records: vec![DnsRecord::Ptr(target.to_string())],
        ttl: Some(60),
        latency_ms: Some(2),
        error: None,
    };
    let out = render_dns(&Style::plain(), "[::1]", &[ptr("::1", "localhost")]);
    assert!(
        !out.contains("::1 :: "),
        "the bracketed header and the bare-IP observation are the same address, no label: {out}"
    );
    assert!(out.contains("PTR : localhost"), "the record must render plainly: {out}");

    let out = render_dns(&Style::plain(), "::1", &[ptr("[::1]", "localhost")]);
    assert!(!out.contains("[::1] ::"), "no label either way: {out}");

    let out = render_dns(&Style::plain(), "[::1]", &[ptr("::1", "localhost")]);
    let mixed = render_dns(&Style::plain(), "[::1]", &[ptr("192.0.2.9", "other.example")]);
    assert!(
        mixed.contains("192.0.2.9 :: other.example"),
        "a different address must still be labelled: {mixed}"
    );
    assert!(!out.contains("::1 :: "), "same-address must stay unlabelled: {out}");
}

#[test]
fn render_dns_shows_non_address_record_types() {
    let mx = DnsObservation {
        hostname: "example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Mx,
        ttl: Some(60),
        records: vec![DnsRecord::Mx {
            preference: 10,
            exchange: "mail.example.com".into(),
        }],
        latency_ms: Some(4),
        error: None,
    };
    let txt = DnsObservation {
        hostname: "example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Txt,
        ttl: Some(60),
        records: vec![DnsRecord::Txt("v=spf1 include:spf.example ~all".into())],
        latency_ms: Some(4),
        error: None,
    };
    let out = render_dns(&Style::plain(), "example.com", &[mx, txt]);
    assert!(out.contains("MX"), "MX row missing: {out}");
    assert!(out.contains("10 mail.example.com"), "MX record missing: {out}");
    assert!(out.contains("TXT"), "TXT row missing: {out}");
    assert!(
        out.contains("\"v=spf1 include:spf.example ~all\""),
        "TXT record missing: {out}"
    );
}

#[test]
fn render_dns_shows_service_binding_records() {
    let https = DnsObservation {
        hostname: "example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Https,
        ttl: Some(300),
        records: vec![DnsRecord::Svc {
            priority: 1,
            target: "alt.example".into(),
            params: "alpn=h3,h2 port=8443".into(),
        }],
        latency_ms: Some(4),
        error: None,
    };
    let svcb = DnsObservation {
        hostname: "_svc.example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Svcb,
        ttl: Some(300),
        records: vec![DnsRecord::Svc {
            priority: 0,
            target: ".".into(),
            params: String::new(),
        }],
        latency_ms: Some(4),
        error: None,
    };
    let out = render_dns(&Style::plain(), "example.com", &[https, svcb]);
    assert!(out.contains("HTTPS"), "HTTPS row missing: {out}");
    assert!(
        out.contains("1 alt.example alpn=h3,h2 port=8443"),
        "HTTPS record missing: {out}"
    );
    assert!(out.contains("SVCB"), "SVCB row missing: {out}");
    assert!(out.contains("0 ."), "SVCB record missing: {out}");
}

#[test]
fn render_dns_shows_caa_and_srv() {
    let caa = DnsObservation {
        hostname: "example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Caa,
        ttl: Some(60),
        records: vec![DnsRecord::Caa {
            flags: 0,
            tag: "issue".into(),
            value: "letsencrypt.org".into(),
        }],
        latency_ms: Some(4),
        error: None,
    };
    let srv = DnsObservation {
        hostname: "_sip._tcp.example.com".into(),
        resolver: ResolverKind::System,
        record_type: DnsRecordType::Srv,
        ttl: Some(60),
        records: vec![DnsRecord::Srv {
            priority: 1,
            weight: 2,
            port: 5060,
            target: "sip.example.com".into(),
        }],
        latency_ms: Some(4),
        error: None,
    };
    let out = render_dns(&Style::plain(), "example.com", &[caa, srv]);
    assert!(out.contains("CAA"), "CAA row missing: {out}");
    assert!(out.contains("0 issue letsencrypt.org"), "CAA record missing: {out}");
    assert!(out.contains("SRV"), "SRV row missing: {out}");
    assert!(out.contains("1 2 5060 sip.example.com"), "SRV record missing: {out}");
}
