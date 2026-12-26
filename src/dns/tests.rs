use super::*;
use crate::model::{DnsObservation, DnsRecord, DnsRecordType, FailureKind, ResolverKind};
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn build_query_accepts_a_single_trailing_root_dot() {
    let bare = build_query("example.com", DnsRecordType::A).unwrap();
    let trailing = build_query("example.com.", DnsRecordType::A).unwrap();
    assert_eq!(bare, trailing, "a trailing root dot must not change the question");
    assert!(build_query("example.com..", DnsRecordType::A).is_err());
    let root = build_query(".", DnsRecordType::Ns).expect("root zone is queryable");
    assert_eq!(root[12], 0, "the root question must be the single root label");
    assert!(build_query("", DnsRecordType::A).is_err());
    let mut expected = vec![7];
    expected.extend_from_slice(b"example");
    expected.push(3);
    expected.extend_from_slice(b"com");
    expected.push(0);
    assert!(trailing[12..].starts_with(&expected));
}

fn addr_rec(ip: &str) -> DnsRecord {
    match ip.parse::<IpAddr>().unwrap() {
        IpAddr::V4(v) => DnsRecord::A(v),
        IpAddr::V6(v) => DnsRecord::Aaaa(v),
    }
}

struct FakeDns {
    addr: SocketAddr,
}

impl FakeDns {
    fn start(ipv4: &[&str], ipv6: &[&str]) -> Self {
        let ipv4: Vec<IpAddr> = ipv4.iter().map(|a| a.parse().unwrap()).collect();
        let ipv6: Vec<IpAddr> = ipv6.iter().map(|a| a.parse().unwrap()).collect();
        Self::spawn(move |query| fake_dns_response(query, &ipv4, &ipv6))
    }

    fn start_nxdomain() -> Self {
        Self::spawn(fake_nxdomain_response)
    }

    fn spawn(build: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> Self {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("bind fake dns server"));
        let addr = sock.local_addr().expect("fake dns local addr");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                if let Some(resp) = build(&buf[..n]) {
                    let _ = sock.send_to(&resp, peer);
                }
            }
        });
        Self { addr }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

fn fake_dns_response(query: &[u8], ipv4: &[IpAddr], ipv6: &[IpAddr]) -> Option<Vec<u8>> {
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
            return None; // no compression in the query
        }
        pos += len;
    }
    let question = &query[12..pos + 4];
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);

    let answers: Vec<IpAddr> = match qtype {
        1 => ipv4.to_vec(),  // A
        28 => ipv6.to_vec(), // AAAA
        _ => Vec::new(),
    };

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&id);
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA, NOERROR
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    out.extend_from_slice(question);
    for ip in &answers {
        out.extend_from_slice(&[0xC0, 0x0C]); // name pointer -> question name
        let type_code: u16 = if ip.is_ipv4() { 1 } else { 28 };
        let rdlen: u16 = if ip.is_ipv4() { 4 } else { 16 };
        out.extend_from_slice(&type_code.to_be_bytes());
        out.extend_from_slice(&[0, 1]); // class IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL
        out.extend_from_slice(&rdlen.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
    }
    Some(out)
}

fn fake_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    let mut resp = fake_dns_response(query, &[], &[])?;
    resp[3] = 0x83; // flags: QR|RD|RA, rcode NXDomain
    Some(resp)
}

fn fake_dns_reply(query: &[u8], answers: Vec<hickory_resolver::proto::rr::Record>) -> Option<Vec<u8>> {
    let request = Message::from_vec(query).ok()?;
    let question = request.queries.first()?.clone();
    let mut message = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.metadata.recursion_available = true;
    message.add_query(question);
    message.add_answers(answers);
    message.to_vec().ok()
}

fn custom(servers: &[SocketAddr], timeout: Duration) -> DnsClient {
    DnsClient::new(servers, timeout, 1)
}

#[tokio::test]
async fn resolves_https_and_svcb_service_binding_records_from_custom_server() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::svcb::{Alpn, SvcParamKey, SvcParamValue};
    use hickory_resolver::proto::rr::rdata::{HTTPS, SVCB};

    for (host, record_type) in [
        ("host.example", DnsRecordType::Https),
        ("host.example", DnsRecordType::Svcb),
        // RFC 6761 names use the raw custom UDP parser instead of hickory's cache.
        ("foo.invalid", DnsRecordType::Https),
        ("foo.invalid", DnsRecordType::Svcb),
    ] {
        let fake = FakeDns::spawn(move |query| {
            let svcb = SVCB::new(
                1,
                Name::from_utf8("alt.example.").unwrap(),
                vec![
                    (
                        SvcParamKey::Alpn,
                        SvcParamValue::Alpn(Alpn(vec!["h3".into(), "h2".into()])),
                    ),
                    (SvcParamKey::Port, SvcParamValue::Port(8443)),
                ],
            );
            let rdata = match record_type {
                DnsRecordType::Https => RData::HTTPS(HTTPS(svcb)),
                _ => RData::SVCB(svcb),
            };
            fake_dns_reply(
                query,
                vec![Record::from_rdata(
                    Name::from_utf8(format!("{host}.")).unwrap(),
                    60,
                    rdata,
                )],
            )
        });
        let client = custom(&[fake.addr()], Duration::from_secs(2));
        let observations = client.resolve(host, record_type).await;
        let observation = observations
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver observation");
        assert!(observation.error.is_none(), "{record_type}: {:?}", observation.error);
        assert_eq!(observation.ttl, Some(60));
        assert_eq!(
            observation.records,
            vec![DnsRecord::Svc {
                priority: 1,
                target: "alt.example".into(),
                params: "alpn=h3,h2 port=8443".into(),
            }]
        );
    }
}

#[test]
fn build_query_encodes_https_and_svcb_types() {
    for (record_type, type_code) in [(DnsRecordType::Https, 65u16), (DnsRecordType::Svcb, 64u16)] {
        let query = build_query("example.com", record_type).unwrap();
        assert_eq!(&query[query.len() - 4..query.len() - 2], &type_code.to_be_bytes());
    }
}

#[tokio::test]
async fn resolves_a_records_from_custom_server() {
    let fake = FakeDns::start(&["192.0.2.1", "192.0.2.2"], &[]);
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("host.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(o.error.is_none(), "unexpected error: {:?}", o.error);
    let expected: Vec<DnsRecord> = vec![addr_rec("192.0.2.1"), addr_rec("192.0.2.2")];
    assert_eq!(o.records, expected);
    assert!(o.latency_ms.is_some());
    assert_eq!(o.record_type, DnsRecordType::A);
}

#[tokio::test]
async fn custom_server_rejects_answers_for_unrelated_owner_names() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::A;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let qtype = request.queries.first()?.query_type();
        let answers = if qtype == RecordType::A {
            vec![
                Record::from_rdata(
                    Name::from_utf8("host.example").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
                ),
                Record::from_rdata(
                    Name::from_utf8("evil.example").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                ),
            ]
        } else {
            Vec::new()
        };
        fake_dns_reply(query, answers)
    });
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("host.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    let err = o.error.as_ref().expect("unrelated owner answer must fail");
    assert!(err.message.contains("unrelated name"), "unexpected error: {err:?}");
    assert!(
        o.latency_ms.is_none(),
        "unrelated owner answer must not count as success: {o:?}"
    );
}

#[tokio::test]
async fn custom_server_preserves_ttls_above_86400_seconds() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::A;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let question = request.queries.first()?;
        let answers = if question.query_type() == RecordType::A {
            vec![Record::from_rdata(
                question.name().clone(),
                172_800,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
            )]
        } else {
            Vec::new()
        };
        fake_dns_reply(query, answers)
    });
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("long-ttl.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(o.error.is_none(), "unexpected error: {:?}", o.error);
    assert_eq!(o.ttl, Some(172_800));
}

#[tokio::test]
async fn custom_server_is_queried_for_rfc6761_special_use_names() {
    let fake = FakeDns::start(&["192.0.2.9"], &[]);
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    for host in ["foo.invalid", "localhost"] {
        let obs = client.resolve(host, DnsRecordType::A).await;
        let o = obs
            .iter()
            .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
            .expect("custom resolver observation");
        assert!(o.error.is_none(), "{host} must be queried via the custom server: {o:?}");
        assert_eq!(
            o.records,
            vec![addr_rec("192.0.2.9")],
            "{host} must return the configured server's answer, not a synthetic one"
        );
    }
}

#[tokio::test]
async fn custom_udp_answer_is_not_cut_off_at_half_the_timeout() {
    let fake = FakeDns::spawn(|query| {
        std::thread::sleep(Duration::from_millis(350));
        fake_dns_response(query, &["192.0.2.7".parse().unwrap()], &[])
    });
    let client = custom(&[fake.addr()], Duration::from_millis(500));
    let obs = client.resolve("slow.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(
        o.error.is_none(),
        "an answer within the full timeout must succeed: {o:?}"
    );
    assert_eq!(o.records, vec![addr_rec("192.0.2.7")]);
}
#[tokio::test]
async fn custom_server_cname_to_nodata_is_still_a_successful_empty_answer() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::CNAME;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let question = request.queries.first()?;
        let name = question.name().to_utf8();
        let answers = if name == "alias.example." {
            vec![Record::from_rdata(
                question.name().clone(),
                60,
                RData::CNAME(CNAME(Name::from_utf8("target.example").unwrap())),
            )]
        } else {
            Vec::new()
        };
        fake_dns_reply(query, answers)
    });
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("alias.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(
        o.error.is_none() && o.latency_ms.is_some() && o.records.is_empty(),
        "a CNAME pointing at a NODATA name is still NODATA: {o:?}"
    );
}

#[tokio::test]
async fn custom_server_looping_cname_chain_is_not_reported_as_nodata() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::CNAME;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let question = request.queries.first()?;
        let name = question.name().to_utf8();
        let next = if name == "loop-a.example." {
            "loop-b.example"
        } else {
            "loop-a.example"
        };
        let answers = if question.query_type() == RecordType::A || question.query_type() == RecordType::CNAME {
            vec![Record::from_rdata(
                question.name().clone(),
                60,
                RData::CNAME(CNAME(Name::from_utf8(next).unwrap())),
            )]
        } else {
            Vec::new()
        };
        fake_dns_reply(query, answers)
    });
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("loop-a.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(
        o.error.is_some() && o.latency_ms.is_none(),
        "a looping CNAME chain must fail instead of reporting NODATA: {o:?}"
    );
}

#[tokio::test]
async fn custom_server_deep_cname_chain_is_not_reported_as_nodata() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::CNAME;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let question = request.queries.first()?;
        if question.query_type() != RecordType::A {
            return fake_dns_reply(query, Vec::new());
        }
        let name = question.name().to_utf8();
        let depth = name
            .strip_prefix("depth")
            .and_then(|rest| rest.split('.').next())
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(0);
        let next = Name::from_utf8(format!("depth{}.example", depth + 1)).unwrap();
        let cname = Record::from_rdata(question.name().clone(), 60, RData::CNAME(CNAME(next)));
        fake_dns_reply(query, vec![cname])
    });
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("depth0.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(
        o.error.is_some() && o.latency_ms.is_none(),
        "a chain exhausted at the resolver depth limit must not be reported as NODATA: {o:?}"
    );
}

#[tokio::test]
async fn custom_server_nxdomain_is_a_failure_not_nodata() {
    let fake = FakeDns::start_nxdomain();
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("missing.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(o.latency_ms.is_none(), "NXDOMAIN must not count as success: {o:?}");
    assert!(o.records.is_empty(), "NXDOMAIN has no records: {o:?}");
    let err = o.error.as_ref().expect("NXDOMAIN must carry an error");
    assert_eq!(err.kind, FailureKind::Dns);
    assert!(err.message.contains("NXDOMAIN"), "error must name NXDOMAIN: {err:?}");
}

#[tokio::test]
async fn custom_server_falls_back_to_tcp_when_udp_is_unreachable() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp-only dns server");
    let addr = listener.local_addr().expect("tcp dns local addr");
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        let Some(response) = fake_dns_response(&query, &["192.0.2.9".parse().unwrap()], &[]) else {
            return;
        };
        let _ = stream.write_all(&(response.len() as u16).to_be_bytes()).await;
        let _ = stream.write_all(&response).await;
    });
    let client = custom(&[addr], Duration::from_secs(2));
    let obs = client.resolve("host.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(addr))
        .expect("custom resolver observation");
    assert!(o.error.is_none(), "TCP fallback should resolve: {:?}", o.error);
    assert_eq!(o.records, vec![addr_rec("192.0.2.9")]);
    server.abort();
}

#[tokio::test]
async fn resolves_aaaa_records_from_custom_server() {
    let fake = FakeDns::start(&[], &["2001:db8::1"]);
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let obs = client.resolve("host.example", DnsRecordType::Aaaa).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver observation");
    assert!(o.error.is_none(), "unexpected error: {:?}", o.error);
    assert_eq!(o.records, vec![addr_rec("2001:db8::1")]);
    assert_eq!(o.record_type, DnsRecordType::Aaaa);
}

#[tokio::test]
async fn resolve_repeat_aggregates_per_resolver_successes_and_latency() {
    let fake = FakeDns::start(&["192.0.2.1"], &[]);
    let client = custom(&[fake.addr()], Duration::from_secs(2));
    let results = client.resolve_repeat("host.example", DnsRecordType::A, 5).await;
    let r = results
        .iter()
        .find(|r| r.resolver == ResolverKind::Custom(fake.addr()))
        .expect("custom resolver repeat row");
    assert_eq!(r.record_type, DnsRecordType::A);
    assert_eq!(r.attempts, 5);
    assert_eq!(r.successes, 5, "all five queries should succeed: {r:?}");
    assert_eq!(r.failures, 0, "no failures expected: {r:?}");
    assert!(r.failure_counts.is_empty(), "no failure kinds: {r:?}");
    assert_eq!(r.latency.count, 5, "five latency samples: {r:?}");
    assert!(r.latency.min.is_some() && r.latency.max.is_some());

    assert!(
        results.iter().any(|r| r.resolver == ResolverKind::Custom(fake.addr())),
        "custom row must be present: {results:?}"
    );
}

#[test]
fn nodata_requires_the_noerror_response_code() {
    let query = Query::query(Name::from_utf8("host.example").unwrap(), RecordType::A);
    let make = |code| {
        hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
            hickory_resolver::net::NoRecords::new(query.clone(), code),
        ))
    };
    assert!(is_nodata(&make(ResponseCode::NoError)));
    assert!(!is_nodata(&make(ResponseCode::NXDomain)));
    assert!(!is_nodata(&make(ResponseCode::ServFail)));
    assert!(!is_nodata(&hickory_resolver::net::NetError::Timeout));
}

#[test]
fn aggregate_repeat_counts_nodata_as_success() {
    let addr: SocketAddr = "192.0.2.53:53".parse().expect("static addr");
    let bucket = vec![
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::Aaaa,
            records: Vec::new(),
            ttl: None,
            latency_ms: Some(4),
            error: None,
        },
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::Aaaa,
            records: Vec::new(),
            ttl: None,
            latency_ms: Some(5),
            error: None,
        },
    ];
    let r = aggregate_repeat(&bucket, DnsRecordType::Aaaa, 2);
    assert_eq!(r.successes, 2);
    assert_eq!(r.failures, 0);
    assert_eq!(r.success_rate, 1.0);
    assert_eq!(r.latency.count, 2);
    assert_eq!(r.failure_counts, Vec::<crate::model::FailureCount>::new());
    assert_eq!(r.ttl, None);
}

#[test]
fn aggregate_repeat_buckets_failures_and_keeps_resolver_identity() {
    use crate::model::ProbeError;
    let addr: SocketAddr = "192.0.2.53:53".parse().expect("static addr");
    let bucket = vec![
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::A,
            records: vec![addr_rec("192.0.2.1")],
            ttl: Some(60),
            latency_ms: Some(3),
            error: None,
        },
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::A,
            records: vec![addr_rec("192.0.2.2")],
            ttl: Some(30),
            latency_ms: Some(3),
            error: None,
        },
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::A,
            records: Vec::new(),
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: crate::model::FailureKind::Dns,
                message: "SERVFAIL".into(),
                stage: None,
            }),
        },
        DnsObservation {
            hostname: "host.example".into(),
            resolver: ResolverKind::Custom(addr),
            record_type: DnsRecordType::A,
            records: Vec::new(),
            ttl: None,
            latency_ms: None,
            error: Some(ProbeError {
                kind: crate::model::FailureKind::Timeout,
                message: "timed out".into(),
                stage: None,
            }),
        },
    ];
    let r = aggregate_repeat(&bucket, DnsRecordType::A, 4);
    assert_eq!(r.resolver, ResolverKind::Custom(addr));
    assert_eq!(r.attempts, 4);
    assert_eq!(r.successes, 2);
    assert_eq!(r.failures, 2);
    assert_eq!(r.successes + r.failures, r.attempts);
    assert!((r.success_rate - 0.5).abs() < f64::EPSILON);
    assert_eq!(r.latency.count, 2);
    assert_eq!(r.latency.min, Some(3));
    assert_eq!(r.ttl, Some(30));
    let kinds: Vec<crate::model::FailureKind> = r.failure_counts.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&crate::model::FailureKind::Dns));
    assert!(kinds.contains(&crate::model::FailureKind::Timeout));
    assert!(r.failure_counts.iter().all(|f| f.count == 1));
    assert_eq!(r.failure_counts.iter().map(|f| f.count).sum::<usize>(), r.failures);

    let short = aggregate_repeat(&bucket[..2], DnsRecordType::A, 3);
    assert_eq!(short.attempts, 3);
    assert_eq!(short.successes, 2);
    assert_eq!(short.failures, 1);
    assert_eq!(short.failure_counts.len(), 1);
    assert_eq!(short.failure_counts[0].kind, crate::model::FailureKind::Unknown);
    assert_eq!(short.failure_counts[0].count, 1);
    assert_eq!(
        short.failure_counts.iter().map(|f| f.count).sum::<usize>(),
        short.failures
    );

    let overfull = aggregate_repeat(&bucket, DnsRecordType::A, 1);
    assert_eq!(overfull.attempts, 4);
    assert_eq!(overfull.successes + overfull.failures, overfull.attempts);
    assert!(overfull.success_rate <= 1.0);
}

#[test]
fn wire_response_validation_checks_id_question_type_and_class() {
    let mut bytes = response_with(&[(1, vec![192, 0, 2, 1])]);
    bytes[0] = 0;
    bytes[1] = 0; // match build_query's fixed id 0
    let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
    assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_ok());
    assert!(
        response_matches_query(&parsed, "HOST.EXAMPLE", DnsRecordType::A).is_ok(),
        "DNS question matching is case-insensitive"
    );
    assert!(response_matches_query(&parsed, "other.example", DnsRecordType::A).is_err());
    assert!(response_matches_query(&parsed, "host.example", DnsRecordType::Aaaa).is_err());

    let mut wrong_id = bytes.clone();
    wrong_id[0] = 0x12;
    wrong_id[1] = 0x34;
    let parsed = parse_dns_response(&wrong_id, DnsRecordType::A).unwrap();
    assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_err());

    let mut wrong_qclass = bytes.clone();
    wrong_qclass[29] = 3; // question class CH instead of IN
    let parsed = parse_dns_response(&wrong_qclass, DnsRecordType::A).unwrap();
    assert!(response_matches_query(&parsed, "host.example", DnsRecordType::A).is_err());

    let mut wrong_answer_class = bytes;
    wrong_answer_class[35] = 3; // first answer class CH
    assert!(
        parse_dns_response(&wrong_answer_class, DnsRecordType::A).is_err(),
        "wanted-type answer records must be IN class"
    );
}

#[test]
fn base64url_encodes_without_padding() {
    assert_eq!(base64url(b""), "");
    assert_eq!(base64url(b"f"), "Zg");
    assert_eq!(base64url(b"fo"), "Zm8");
    assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64url(&[0xFB, 0xEF, 0xFF]), "--__");
}

#[test]
fn doh_url_is_parsed_into_host_port_path() {
    assert_eq!(
        parse_doh_url("https://1.1.1.1/dns-query").unwrap(),
        ("1.1.1.1".to_string(), 443, "/dns-query".to_string())
    );
    assert_eq!(
        parse_doh_url("https://cloudflare-dns.com").unwrap(),
        ("cloudflare-dns.com".to_string(), 443, "/dns-query".to_string())
    );
    assert_eq!(
        parse_doh_url("https://dns.google:443/resolve").unwrap(),
        ("dns.google".to_string(), 443, "/resolve".to_string())
    );
    assert_eq!(
        parse_doh_url("https://[::1]:8853/dns-query").unwrap(),
        ("::1".to_string(), 8853, "/dns-query".to_string())
    );
    assert!(parse_doh_url("http://1.1.1.1/dns-query").is_err());
    assert!(parse_doh_url("https://").is_err());
    assert!(parse_doh_url("").is_err());
}

#[test]
fn endpoint_parsers_reject_malformed_hosts() {
    for bad in [
        "https://user@doh.example/dns-query",
        "https://doh.example\\evil/dns-query",
        "https://doh..example/dns-query",
    ] {
        assert!(parse_doh_url(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
    }
    for bad in [
        "user@dns.example",
        "dns.example/path",
        "dns.example/path:853",
        "dns..example",
    ] {
        assert!(
            parse_dot_endpoint(bad).is_err(),
            "DoT endpoint {bad:?} must be rejected"
        );
    }
    assert!(parse_dot_endpoint("dns.example:853").is_ok());
    assert!(parse_doh_url("https://dns.example/dns-query").is_ok());
}

#[test]
fn doh_url_strips_query_and_fragment_from_the_path() {
    assert_eq!(
        parse_doh_url("https://1.1.1.1/resolve?key=abc").unwrap(),
        ("1.1.1.1".to_string(), 443, "/resolve".to_string())
    );
    assert_eq!(
        parse_doh_url("https://1.1.1.1/resolve#frag").unwrap(),
        ("1.1.1.1".to_string(), 443, "/resolve".to_string())
    );
    assert_eq!(
        parse_doh_url("https://1.1.1.1/resolve?key=abc#frag").unwrap(),
        ("1.1.1.1".to_string(), 443, "/resolve".to_string())
    );
    assert_eq!(
        parse_doh_url("https://dns.example?key=abc").unwrap(),
        ("dns.example".to_string(), 443, "/dns-query".to_string())
    );
    assert_eq!(
        parse_doh_url("https://dns.example#frag").unwrap(),
        ("dns.example".to_string(), 443, "/dns-query".to_string())
    );
    assert_eq!(
        parse_doh_url("https://dns.example:8443?key=abc").unwrap(),
        ("dns.example".to_string(), 8443, "/dns-query".to_string())
    );
}

#[test]
fn doh_url_rejects_malformed_authorities() {
    assert!(parse_doh_url("https://[::1/dns-query").is_err());
    assert!(parse_doh_url("https://1.1.1.1").is_ok());
    assert!(parse_doh_url("https://[::1]:dns/dns-query").is_err());
    assert!(parse_doh_url("https://example.com:port/dns-query").is_err());
    assert!(parse_doh_url("https://example.com:+443/dns-query").is_err());
    assert!(parse_doh_url("https://example.com:0/dns-query").is_err());
    assert!(parse_doh_url("https://[::1]:+443/dns-query").is_err());
    assert!(parse_doh_url("https://[dns.example]/dns-query").is_err());
    assert!(parse_doh_url("https://[]/dns-query").is_err());
    assert!(parse_doh_url("https://:443/dns-query").is_err());
    assert!(
        parse_doh_url("https://::1/dns-query").is_err(),
        "unbracketed IPv6 authority must be rejected up front"
    );
    assert!(parse_doh_url("https://a:b:c/dns-query").is_err());
}

#[test]
fn no_resolver_fallback_is_a_real_dns_failure_observation() {
    let obs = no_resolver_observation("host.example", DnsRecordType::A);
    assert_eq!(obs.resolver, ResolverKind::System);
    assert_eq!(obs.records.len(), 0);
    let err = obs.error.expect("fallback must carry an error");
    assert_eq!(err.kind, FailureKind::Dns);
    assert!(err.message.contains("no DNS resolver available"));
}

#[test]
fn query_builds_a_standard_message() {
    let q = build_query("host.example", DnsRecordType::A).unwrap();
    assert_eq!(&q[0..4], &[0, 0, 0x01, 0x00]);
    assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT
    assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    assert_eq!(
        &q[12..],
        &[
            4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1
        ]
    );
    let q6 = build_query("host.example", DnsRecordType::Aaaa).unwrap();
    assert_eq!(&q6[q6.len() - 4..], &[0, 28, 0, 1]);
    let qptr = build_query("77.2.0.192.in-addr.arpa", DnsRecordType::Ptr).unwrap();
    assert_eq!(&qptr[qptr.len() - 4..], &[0, 12, 0, 1]);
    assert!(build_query("foo..example", DnsRecordType::A).is_err()); // empty label
    assert!(build_query(&"a".repeat(64), DnsRecordType::A).is_err()); // label > 63 bytes
    assert!(build_query("", DnsRecordType::A).is_err());
}

#[test]
fn parses_answers_with_compression_pointers() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]); // header
    bytes.extend_from_slice(&[
        4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
    ]); // name
    bytes.extend_from_slice(&[0, 1, 0, 1]); // qtype A, qclass IN
    bytes.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // ptr -> A
    bytes.extend_from_slice(&[192, 0, 2, 77]);
    bytes.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]); // ptr -> AAAA
    bytes.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77]);

    let a = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
    assert_eq!(a.rcode, 0, "NOERROR expected");
    assert_eq!(a.records, vec![addr_rec("192.0.2.77")]);
    let aaaa = parse_dns_response(&bytes, DnsRecordType::Aaaa).unwrap();
    assert_eq!(aaaa.rcode, 0);
    assert_eq!(aaaa.records, vec![addr_rec("2001:db8::77")]);

    let mut nxdomain = bytes.clone();
    nxdomain[3] = 0x80 | 0x03; // flags 0x8183, rcode NXDomain
    nxdomain[7] = 0; // ANCOUNT 0: NXDOMAIN carries no answers
    let nx = parse_dns_response(&nxdomain, DnsRecordType::A).unwrap();
    assert_eq!(nx.rcode, 3);
    assert_eq!(nx.records, Vec::<DnsRecord>::new());

    assert!(parse_dns_response(&bytes[..6], DnsRecordType::A).is_err());
    let mut bad = bytes.clone();
    bad[7] = 200; // ANCOUNT claims 200 answers: truncated -> rejected
    assert!(parse_dns_response(&bad, DnsRecordType::A).is_err());
    let looped = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0E, 0xC0, 0x0C];
    assert!(parse_dns_response(&looped, DnsRecordType::A).is_err());
}

#[test]
fn parse_dns_response_rejects_non_query_opcodes() {
    let mut bytes = response_with(&[(1, vec![192, 0, 2, 1])]);
    bytes[2] = (bytes[2] & !0x78) | (2 << 3); // STATUS opcode
    let err = parse_dns_response(&bytes, DnsRecordType::A).unwrap_err();
    assert!(err.contains("opcode"), "unexpected error: {err}");
}

#[test]
fn parse_dns_response_rejects_query_echo_and_truncated_answers() {
    let mut echo = response_with(&[(1, vec![192, 0, 2, 1])]);
    echo[2] &= !0x80;
    let err = parse_dns_response(&echo, DnsRecordType::A).unwrap_err();
    assert!(err.contains("QR=0"), "unexpected error: {err}");

    let mut truncated = response_with(&[(1, vec![192, 0, 2, 1])]);
    truncated[2] |= 0x02; // TC=1
    let err = parse_dns_response(&truncated, DnsRecordType::A).unwrap_err();
    assert!(err.contains("TC=1"), "unexpected error: {err}");
}

#[test]
fn endpoint_address_interleaving_and_attempt_budget_preserve_families() {
    let v4: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let v6: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap()];
    assert_eq!(
        interleave_addresses(v4, v6),
        vec![
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap(),
            "192.0.2.2".parse::<IpAddr>().unwrap(),
        ]
    );
    assert_eq!(
        attempt_budget(Duration::from_millis(100), 1),
        Duration::from_millis(100)
    );
    assert_eq!(attempt_budget(Duration::from_millis(100), 2), Duration::from_millis(50));
    assert_eq!(attempt_budget(Duration::from_millis(100), 4), Duration::from_millis(25));
}

#[tokio::test]
async fn endpoint_host_resolution_uses_the_configured_dns_client() {
    let server = FakeDns::start(&["192.0.2.77"], &[]);
    let client = DnsClient::new(&[server.addr()], Duration::from_secs(1), 1);
    let ips = resolve_endpoint_host("endpoint.example", Duration::from_secs(1), Some(&client))
        .await
        .expect("configured resolver must resolve endpoint host");
    assert_eq!(ips, vec!["192.0.2.77".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn endpoint_host_resolution_does_not_wait_for_a_silent_address_family() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::A;
    let fake = FakeDns::spawn(|query| {
        let request = Message::from_vec(query).ok()?;
        let question = request.queries.first()?;
        if question.query_type() == RecordType::AAAA {
            return None;
        }
        let answer = Record::from_rdata(question.name().clone(), 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 79))));
        fake_dns_reply(query, vec![answer])
    });
    let client = DnsClient::new(&[fake.addr()], Duration::from_secs(2), 1);
    let start = std::time::Instant::now();
    let ips = resolve_endpoint_host("fast-v4.example", Duration::from_secs(1), Some(&client))
        .await
        .expect("responsive A family must win over a silent AAAA family");
    assert_eq!(ips, vec!["192.0.2.79".parse::<IpAddr>().unwrap()]);
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "endpoint resolution waited for the silent address family: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn endpoint_host_resolution_does_not_wait_for_a_silent_resolver() {
    let good = FakeDns::start(&["192.0.2.77"], &[]);
    let silent = UdpSocket::bind("127.0.0.1:0").expect("bind silent dns server");
    let silent_addr = silent.local_addr().expect("silent dns local addr");
    let client = DnsClient::new(&[good.addr(), silent_addr], Duration::from_secs(2), 1);
    let ips = resolve_endpoint_host("fast-endpoint.example", Duration::from_millis(500), Some(&client))
        .await
        .expect("a responsive resolver must win over a silent configured resolver");
    assert_eq!(ips, vec!["192.0.2.77".parse::<IpAddr>().unwrap()]);
    drop(silent);
}

#[tokio::test]
async fn endpoint_host_resolution_caches_configured_resolver_answers() {
    let answered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&answered);
    let server = FakeDns::spawn(move |query| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        fake_dns_response(query, &["192.0.2.78".parse().unwrap()], &[])
    });
    let client = DnsClient::new(&[server.addr()], Duration::from_secs(1), 1);
    let first = resolve_endpoint_host("cached-endpoint.example", Duration::from_millis(500), Some(&client))
        .await
        .expect("first lookup");
    let first_queries = answered.load(std::sync::atomic::Ordering::SeqCst);
    assert!(first_queries > 0, "first lookup must query the resolver");
    let second = resolve_endpoint_host("cached-endpoint.example", Duration::from_millis(50), Some(&client))
        .await
        .expect("cached lookup must not need the resolver again");
    assert_eq!(first, vec!["192.0.2.78".parse::<IpAddr>().unwrap()]);
    assert_eq!(first, second);
    assert_eq!(
        answered.load(std::sync::atomic::Ordering::SeqCst),
        first_queries,
        "cached lookup must not query the resolver again"
    );
}

#[test]
fn endpoint_validation_rejects_invisible_format_characters() {
    for endpoint in [
        "https://dns.example/dns-query\u{202e}",
        "https://dns.example/dns-query?x=\u{110bd}",
        "https://dns.example/dns-query#\u{110cd}",
    ] {
        let err = validate_doh_endpoint(endpoint).expect_err("format characters must be rejected");
        assert!(err.contains("invisible format characters"), "unexpected error: {err}");
    }
    let err = validate_dot_endpoint("dns.example\u{202e}").expect_err("format characters must be rejected");
    assert!(err.contains("invisible format characters"), "unexpected error: {err}");
}

#[test]
fn name_matching_is_case_insensitive_and_display_drops_root_dot() {
    let a = Name::from_utf8("Host.Example").unwrap();
    let b = Name::from_utf8("host.example.").unwrap();
    assert!(names_equal_ci(&a, &b));
    assert!(!names_equal_ci(&a, &Name::from_utf8("other.example").unwrap()));
    assert_eq!(
        name_text(&Name::from_utf8("www.example.com.").unwrap()),
        "www.example.com"
    );
    assert_eq!(name_text(&Name::root()), ".");
}

#[test]
fn rcode_names_cover_common_codes() {
    assert_eq!(rcode_name(0), "NoError");
    assert_eq!(rcode_name(2), "ServFail");
    assert_eq!(rcode_name(3), "NXDomain");
    assert_eq!(rcode_name(5), "Refused");
    assert_eq!(rcode_name(16), "BADVERS");
    assert_eq!(rcode_name(23), "BADCOOKIE");
    assert_eq!(rcode_name(77), "UnknownError");
}

#[test]
fn hickory_transport_errors_keep_their_failure_kind() {
    let io_error = hickory_resolver::net::NetError::Io(std::sync::Arc::new(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "refused",
    )));
    let mapped = net_error_probe_error("host.example", DnsRecordType::A, Duration::from_secs(1), &io_error);
    assert_eq!(mapped.kind, crate::model::FailureKind::ConnectionRefused);

    let timeout = net_error_probe_error(
        "host.example",
        DnsRecordType::A,
        Duration::from_secs(1),
        &hickory_resolver::net::NetError::Timeout,
    );
    assert_eq!(timeout.kind, crate::model::FailureKind::Timeout);

    let dns = net_error_probe_error(
        "host.example",
        DnsRecordType::A,
        Duration::from_secs(1),
        &hickory_resolver::net::NetError::Message("bad response"),
    );
    assert_eq!(dns.kind, crate::model::FailureKind::Dns);
}

#[test]
fn doh_url_rejects_invalid_request_paths() {
    assert!(parse_doh_url("https://dns.example/a<b").is_err());
    assert!(validate_doh_endpoint("https://dns.example/a<b").is_err());
    assert!(parse_doh_url("https://dns.example/healthz").is_ok());
    assert_eq!(
        parse_doh_url("HTTPS://DNS.EXAMPLE/dns-query").unwrap(),
        parse_doh_url("https://DNS.EXAMPLE/dns-query").unwrap()
    );
    assert!(parse_doh_url("http://dns.example/dns-query").is_err());
}

fn message_response(question_name: &str, answers: Vec<hickory_resolver::proto::rr::Record>) -> Vec<u8> {
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.metadata.recursion_available = true;
    message.add_query(Query::query(
        Name::from_utf8(question_name).expect("valid question name"),
        RecordType::A,
    ));
    message.add_answers(answers);
    message.to_vec().expect("encode test response")
}

#[test]
fn parse_rejects_wanted_answers_for_unrelated_owner_names() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::A;
    let unrelated = Record::from_rdata(
        Name::from_utf8("evil.example").unwrap(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    );
    let bytes = message_response("host.example", vec![unrelated]);
    let err = parse_dns_response(&bytes, DnsRecordType::A).unwrap_err();
    assert!(err.contains("unrelated name"), "unexpected error: {err}");
}

#[test]
fn parse_accepts_answers_owned_by_a_cname_chain_target() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, CNAME};
    let cname = Record::from_rdata(
        Name::from_utf8("host.example").unwrap(),
        3600,
        RData::CNAME(CNAME(Name::from_utf8("target.example").unwrap())),
    );
    let address = Record::from_rdata(
        Name::from_utf8("target.example").unwrap(),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
    );
    let bytes = message_response("host.example", vec![cname, address]);
    let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 9))]);
    assert_eq!(parsed.ttl, Some(60));
    assert!(parsed.saw_cname);
}

#[test]
fn parse_accepts_qdcount_zero_error_responses() {
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    message.metadata.response_code = hickory_resolver::proto::op::ResponseCode::ServFail;
    let bytes = message.to_vec().expect("encode SERVFAIL");
    let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
    assert_eq!(parsed.rcode, 2);
    assert!(parsed.question.is_none());
    assert_eq!(parsed.records, Vec::<DnsRecord>::new());
    assert!(
        response_matches_query(&parsed, "host.example", DnsRecordType::A).is_ok(),
        "a QDCOUNT=0 error response is valid and surfaces its rcode"
    );
}

#[tokio::test]
async fn endpoint_resolution_uses_the_full_timeout_for_concurrent_families() {
    let fake = FakeDns::spawn(|query| {
        std::thread::sleep(Duration::from_millis(350));
        fake_dns_response(
            query,
            &["192.0.2.8".parse().unwrap()],
            &["2001:db8::8".parse().unwrap()],
        )
    });
    let client = custom(&[fake.addr()], Duration::from_millis(500));
    let ips = client
        .resolve_endpoint_addresses("endpoint.example", Duration::from_millis(500))
        .await
        .expect("an answer within the full timeout must resolve");
    let v4 = "192.0.2.8".parse::<IpAddr>().unwrap();
    let v6 = "2001:db8::8".parse::<IpAddr>().unwrap();
    assert!(!ips.is_empty(), "at least the first answered family must be returned");
    assert!(ips.iter().all(|ip| *ip == v4 || *ip == v6), "{ips:?}");
}

#[test]
fn parse_reverse_cname_chain_is_linear_and_resolves_the_wanted_record() {
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, CNAME};
    const N: usize = 600;
    let name = |i: usize| Name::from_utf8(format!("x{i}.example")).unwrap();
    let mut answers = Vec::with_capacity(N + 1);
    for i in (1..N).rev() {
        answers.push(Record::from_rdata(name(i - 1), 60, RData::CNAME(CNAME(name(i)))));
    }
    answers.push(Record::from_rdata(
        Name::from_utf8("host.example").unwrap(),
        60,
        RData::CNAME(CNAME(name(0))),
    ));
    answers.push(Record::from_rdata(
        name(N - 1),
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 44))),
    ));
    let bytes = message_response("host.example", answers);
    let parsed = parse_dns_response(&bytes, DnsRecordType::A).expect("deep chain response");
    assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 44))]);
    assert!(parsed.saw_cname);
}

#[test]
fn search_expanded_nodata_names_are_recognized() {
    let requested = Name::from_utf8("api.internal").unwrap();
    let expanded = Name::from_utf8("api.internal.corp.example").unwrap();
    assert!(is_search_expanded(&expanded, &requested));
    assert!(!is_search_expanded(&requested, &expanded));
    assert!(!is_search_expanded(
        &Name::from_utf8("api.internalx").unwrap(),
        &requested
    ));
}

#[test]
fn txt_split_utf8_characters_are_reassembled_before_decoding() {
    use hickory_resolver::proto::rr::rdata::TXT;
    let txt = RData::TXT(
        TXT::try_new([vec![b'c', b'a', b'f', 0xC3], vec![0xA9]].into_iter()).expect("valid split UTF-8 TXT"),
    );
    assert_eq!(
        record_from_rdata(DnsRecordType::Txt, &txt),
        Some(DnsRecord::Txt("café".into()))
    );
}

#[test]
fn record_names_drop_the_trailing_root_dot_in_both_paths() {
    use hickory_resolver::proto::rr::rdata::CNAME;
    let target = Name::from_utf8("target.example.").unwrap();
    let cname = RData::CNAME(CNAME(target));
    assert_eq!(
        record_from_rdata(DnsRecordType::Cname, &cname),
        Some(DnsRecord::Cname("target.example".into()))
    );
    let root_cname = RData::CNAME(CNAME(Name::root()));
    assert_eq!(
        record_from_rdata(DnsRecordType::Cname, &root_cname),
        Some(DnsRecord::Cname(".".into()))
    );
    let parsed = parse_dns_response(&response_with(&[(5, vec![0xC0, 0x0C])]), DnsRecordType::Cname).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
    let parsed_root = parse_dns_response(&response_with(&[(5, vec![0])]), DnsRecordType::Cname).unwrap();
    assert_eq!(parsed_root.records, vec![DnsRecord::Cname(".".into())]);
}

fn response_with(answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
    response_with_ttls(&answers.iter().map(|(t, d)| (*t, d.clone(), 60u32)).collect::<Vec<_>>())
}

fn response_with_ttls(answers: &[(u16, Vec<u8>, u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let ancount = answers.len() as u16;
    bytes.extend_from_slice(&[
        0x12,
        0x34,
        0x81,
        0x80,
        0,
        1,
        (ancount >> 8) as u8,
        (ancount as u8),
        0,
        0,
        0,
        0,
    ]);
    bytes.extend_from_slice(&[
        4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
    ]);
    bytes.extend_from_slice(&[0, 1, 0, 1]); // qtype A, qclass IN
    for (rtype, rdata, ttl) in answers {
        bytes.extend_from_slice(&[0xC0, 0x0C]); // owner name ptr -> question
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]); // class IN
        bytes.extend_from_slice(&ttl.to_be_bytes());
        bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        bytes.extend_from_slice(rdata);
    }
    bytes
}

#[test]
fn parse_dns_response_marks_a_cname_only_answer_as_not_nodata() {
    let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"

    let parsed = parse_dns_response(&response_with(&[(5, name_ptr.clone())]), DnsRecordType::A).unwrap();
    assert_eq!(parsed.records, Vec::<DnsRecord>::new(), "no A behind the CNAME");
    assert!(parsed.saw_cname, "a CNAME-only A answer is not plain NODATA");

    let parsed = parse_dns_response(&response_with(&[(16, vec![0])]), DnsRecordType::A).unwrap();
    assert_eq!(parsed.records, Vec::<DnsRecord>::new());
    assert!(!parsed.saw_cname, "a non-CNAME answer is plain NODATA");

    let parsed = parse_dns_response(&response_with(&[(5, name_ptr)]), DnsRecordType::Cname).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
    assert!(parsed.saw_cname);
}

#[test]
fn parse_dns_response_decodes_wider_record_types() {
    let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"

    let parsed = parse_dns_response(&response_with(&[(5, name_ptr.clone())]), DnsRecordType::Cname).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Cname("host.example".into())]);
    let parsed = parse_dns_response(&response_with(&[(2, name_ptr.clone())]), DnsRecordType::Ns).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Ns("host.example".into())]);

    let parsed = parse_dns_response(&response_with(&[(12, name_ptr)]), DnsRecordType::Ptr).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Ptr("host.example".into())]);

    let mx = vec![0, 10, 0xC0, 0x0C];
    let parsed = parse_dns_response(&response_with(&[(15, mx)]), DnsRecordType::Mx).unwrap();
    assert_eq!(
        parsed.records,
        vec![DnsRecord::Mx {
            preference: 10,
            exchange: "host.example".into()
        }]
    );

    let txt = vec![6, b'v', b'=', b's', b'p', b'f', b'1'];
    let parsed = parse_dns_response(&response_with(&[(16, txt)]), DnsRecordType::Txt).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::Txt("v=spf1".into())]);

    let mut soa = vec![0xC0, 0x0C, 0xC0, 0x0C];
    soa.extend_from_slice(&2u32.to_be_bytes());
    soa.extend_from_slice(&3u32.to_be_bytes());
    soa.extend_from_slice(&4u32.to_be_bytes());
    soa.extend_from_slice(&5u32.to_be_bytes());
    soa.extend_from_slice(&6u32.to_be_bytes());
    let parsed = parse_dns_response(&response_with(&[(6, soa)]), DnsRecordType::Soa).unwrap();
    assert_eq!(
        parsed.records,
        vec![DnsRecord::Soa(
            "host.example host.example serial 2 refresh 3 retry 4 expire 5 minimum 6".into()
        )]
    );
}

#[test]
fn parse_dns_response_captures_ttl() {
    let parsed = parse_dns_response(&response_with(&[(1, vec![192, 0, 2, 1])]), DnsRecordType::A).unwrap();
    assert_eq!(parsed.ttl, Some(60));
    assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1))]);
}

#[test]
fn parse_dns_response_ttl_comes_from_the_wanted_record_type() {
    let name_ptr = vec![0xC0, 0x0C]; // compression pointer to "host.example"
    let bytes = response_with_ttls(&[(5, name_ptr, 3600), (1, vec![192, 0, 2, 1], 300)]);
    let parsed = parse_dns_response(&bytes, DnsRecordType::A).unwrap();
    assert_eq!(parsed.records, vec![DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1))]);
    assert_eq!(
        parsed.ttl,
        Some(300),
        "the TTL must be the A record's, not the leading CNAME's"
    );
}

#[test]
fn parse_dns_response_decodes_caa_and_srv() {
    let mut caa = vec![0u8, 5];
    caa.extend_from_slice(b"issue");
    caa.extend_from_slice(b"letsencrypt.org");
    let parsed = parse_dns_response(&response_with(&[(257, caa)]), DnsRecordType::Caa).unwrap();
    assert_eq!(
        parsed.records,
        vec![DnsRecord::Caa {
            flags: 0,
            tag: "issue".into(),
            value: "letsencrypt.org".into()
        }]
    );

    let srv = vec![0, 1, 0, 2, 0x1F, 0x90, 0xC0, 0x0C];
    let parsed = parse_dns_response(&response_with(&[(33, srv)]), DnsRecordType::Srv).unwrap();
    assert_eq!(
        parsed.records,
        vec![DnsRecord::Srv {
            priority: 1,
            weight: 2,
            port: 8080,
            target: "host.example".into()
        }]
    );
}

#[test]
fn record_from_rdata_maps_txt_and_addresses_and_filters_mismatches() {
    use hickory_resolver::proto::rr::rdata::{A, TXT};
    let a = RData::A(A(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(
        record_from_rdata(DnsRecordType::A, &a),
        Some(DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    let txt = RData::TXT(TXT::try_new([b"v=spf1".to_vec()].into_iter()).expect("valid TXT"));
    assert_eq!(
        record_from_rdata(DnsRecordType::Txt, &txt),
        Some(DnsRecord::Txt("v=spf1".into()))
    );
    assert_eq!(record_from_rdata(DnsRecordType::Mx, &txt), None);
}

#[test]
fn parse_dns_response_survives_arbitrary_fuzz_inputs() {
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    for _ in 0..3000 {
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 32
        };
        let len = (next() % 300) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = parse_dns_response(&bytes, DnsRecordType::A);
        let _ = parse_dns_response(&bytes, DnsRecordType::Txt);
    }
}

#[test]
fn dot_endpoint_is_parsed_into_host_port() {
    assert_eq!(parse_dot_endpoint("1.1.1.1").unwrap(), ("1.1.1.1".to_string(), 853));
    assert_eq!(
        parse_dot_endpoint("8.8.8.8:8853").unwrap(),
        ("8.8.8.8".to_string(), 8853)
    );
    assert_eq!(
        parse_dot_endpoint("dns.google").unwrap(),
        ("dns.google".to_string(), 853)
    );
    assert_eq!(parse_dot_endpoint("[::1]:8853").unwrap(), ("::1".to_string(), 8853));
    assert!(parse_dot_endpoint("").is_err());
    assert!(parse_dot_endpoint("::1").is_err(), "bare IPv6 needs brackets");
    assert!(parse_dot_endpoint("[::1").is_err(), "unterminated bracket");
    assert!(parse_dot_endpoint("host:notaport").is_err());
    assert!(parse_dot_endpoint("host:+853").is_err());
    assert!(parse_dot_endpoint("host:0").is_err());
    assert!(parse_dot_endpoint("[::1]:+853").is_err());
    assert!(parse_dot_endpoint("[dns.example]:853").is_err());
    assert!(parse_dot_endpoint("[]").is_err());
}

#[tokio::test]
async fn unreachable_custom_server_reports_classified_failure() {
    let port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe port");
        s.local_addr().expect("probe local addr").port()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let client = custom(&[addr], Duration::from_millis(300));
    let obs = client.resolve("host.example", DnsRecordType::A).await;
    let o = obs
        .iter()
        .find(|o| o.resolver == ResolverKind::Custom(addr))
        .expect("custom resolver observation");
    assert_eq!(o.records, Vec::<DnsRecord>::new());
    let err = o.error.as_ref().expect("expected a failure observation");
    assert!(
        matches!(
            err.kind,
            FailureKind::Timeout | FailureKind::ConnectionRefused | FailureKind::Dns
        ),
        "got unexpected failure kind: {err:?}"
    );
    assert!(o.latency_ms.is_none());
}
