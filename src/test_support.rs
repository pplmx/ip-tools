#![cfg(feature = "test-server")]
#![allow(clippy::module_name_repetitions)]

use bytes::Buf;
use rustls::RootCertStore;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::task::JoinHandle;

/// Local TLS/HTTP/DNS fixture server for integration tests.
pub struct FixtureServer {
    tcp_addr: SocketAddr,
    plain_addr: SocketAddr,
    dot_addr: SocketAddr,
    udp_addr: SocketAddr,
    stalled_quic_addr: SocketAddr,
    /// Root store trusting the fixture certificate.
    pub roots: RootCertStore,
    handles: Vec<JoinHandle<()>>,
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl FixtureServer {
    /// Start all fixture listeners.
    ///
    /// # Panics
    ///
    /// Panics if fixture certificate generation fails.
    pub async fn start() -> Self {
        let _ = crate::tls::ring_provider().install_default();

        let CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("generate self-signed cert");

        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add self-signed cert to roots");

        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            signing_key.serialize_der(),
        ));

        let mut tls_server = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der.clone_key())
            .expect("build TLS server config");
        tls_server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let mut dot_tls_server = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der.clone_key())
            .expect("build DoT TLS server config");
        dot_tls_server.alpn_protocols = vec![b"dot".to_vec()];

        let mut quic_rustls = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der)
            .expect("build QUIC server config");
        quic_rustls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cfg =
            quinn::crypto::rustls::QuicServerConfig::try_from(quic_rustls).expect("build QUIC crypto config");
        let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let tcp_addr = tcp_listener.local_addr().expect("tcp local addr");

        let plain_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plain tcp");
        let plain_addr = plain_listener.local_addr().expect("plain tcp local addr");

        let dot_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dot tcp");
        let dot_addr = dot_listener.local_addr().expect("dot local addr");

        let quic_endpoint = quinn::Endpoint::server(quic_cfg.clone(), "127.0.0.1:0".parse().expect("udp bind addr"))
            .expect("bind quic endpoint");
        let udp_addr = quic_endpoint.local_addr().expect("udp local addr");

        let stalled_endpoint = quinn::Endpoint::server(quic_cfg, "127.0.0.1:0".parse().expect("stalled udp bind addr"))
            .expect("bind stalled quic endpoint");
        let stalled_quic_addr = stalled_endpoint.local_addr().expect("stalled udp local addr");

        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_server));
        let dot_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(dot_tls_server));
        let counters = Arc::new(FixtureCounters::default());

        let handles = vec![
            tokio::spawn(run_tcp_server(tcp_listener, tls_acceptor, counters.clone())),
            tokio::spawn(run_plain_http_server(plain_listener)),
            tokio::spawn(run_dot_server(dot_listener, dot_acceptor)),
            tokio::spawn(run_quic_server(quic_endpoint, counters)),
            tokio::spawn(run_stalled_quic_server(stalled_endpoint)),
        ];

        Self {
            tcp_addr,
            plain_addr,
            dot_addr,
            udp_addr,
            stalled_quic_addr,
            roots,
            handles,
        }
    }

    /// Address of the TLS/HTTP fixture listener.
    #[must_use]
    pub const fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Address of the cleartext HTTP fixture listener.
    #[must_use]
    pub const fn plain_addr(&self) -> SocketAddr {
        self.plain_addr
    }

    /// Address of the DNS-over-TLS fixture listener.
    #[must_use]
    pub const fn dot_addr(&self) -> SocketAddr {
        self.dot_addr
    }

    /// Address of the DNS/UDP fixture listener.
    #[must_use]
    pub const fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// Address of the stalled QUIC fixture listener.
    #[must_use]
    pub const fn stalled_quic_addr(&self) -> SocketAddr {
        self.stalled_quic_addr
    }
}

use rcgen::CertifiedKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixtureRoute {
    Normal,
    Redirect,
    LargeBody,
    StalledBody,
    BodyEcho,
    Quiesce,
    MarkerPresent,
    Flap,
    SlowFlap,
    EarlyHints,
    TruncatedLength,
    OverlongLength,
    EarlyResponse,
}

const LARGE_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct FixtureCounters {
    flap: std::sync::atomic::AtomicUsize,
    quic_flap: std::sync::atomic::AtomicUsize,
    slow_flap: std::sync::atomic::AtomicUsize,
    quic_slow_flap: std::sync::atomic::AtomicUsize,
}

fn host_header_bare(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(addr, _)| addr);
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host;
    }
    value
}

fn route_for(req: &hyper::Request<impl Sized>) -> FixtureRoute {
    if req.headers().get("x-fixture-marker") == Some(&hyper::header::HeaderValue::from_static("present")) {
        return FixtureRoute::MarkerPresent;
    }
    let host = req
        .uri()
        .authority()
        .map(hyper::http::uri::Authority::host)
        .or_else(|| {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(host_header_bare)
        })
        .unwrap_or("");
    match host {
        "redirect.invalid" => FixtureRoute::Redirect,
        "big.invalid" => FixtureRoute::LargeBody,
        "stall.invalid" => FixtureRoute::StalledBody,
        "echo.invalid" => FixtureRoute::BodyEcho,
        "quiesce.invalid" => FixtureRoute::Quiesce,
        "flap.invalid" => FixtureRoute::Flap,
        "slowflap.invalid" => FixtureRoute::SlowFlap,
        "earlyhints.invalid" => FixtureRoute::EarlyHints,
        "shortbody.invalid" => FixtureRoute::TruncatedLength,
        "longbody.invalid" => FixtureRoute::OverlongLength,
        "early.invalid" => FixtureRoute::EarlyResponse,
        _ => FixtureRoute::Normal,
    }
}

struct StalledBody {
    sent: bool,
}

impl hyper::body::Body for StalledBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if !self.sent {
            self.sent = true;
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
                b"partial",
            )))));
        }
        std::task::Poll::Pending
    }
}

const DOH_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o', b's', b't', 0x07, b'e',
    b'x', b'a', b'm', b'p', b'l', b'e', 0x00, // qtype A, qclass IN
    0x00, 0x01, 0x00, 0x01, // answer 1: pointer to the question name, type A, class IN, ttl 60, rdlen 4
    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 192, 0, 2, 77, 0xC0, 0x0C, 0x00, 0x1C,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x77,
];

const DOH_PTR_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, b'7', b'7', 0x01, b'2', 0x01, b'0',
    0x03, b'1', b'9', b'2', 0x07, b'i', b'n', b'-', b'a', b'd', b'd', b'r', 0x04, b'a', b'r', b'p', b'a',
    0x00, // qtype PTR, qclass IN
    0x00, 0x0C, 0x00, 0x01, // answer 1: pointer to the question name, type PTR, class IN, ttl 60, rdlen 14
    0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x0E, // rdata name: host.example
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
];

const DOH_EMPTY_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o', b's', b't', 0x07, b'e',
    b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
];

const DOH_CNAME_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o', b's', b't', 0x07, b'e',
    b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x3C, 0x00, 0x10, 0x06, b't', b'a', b'r', b'g', b'e', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
    0x00,
];

const DOH_ESCAPE_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o', b's', b't', 0x07, b'e',
    b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x3C, 0x00, 0x0B, 0x09, 0x1B, b'[', b'3', b'1', b'm', b'E', b'V', b'I', b'L', 0x00,
];

const DOH_NXDOMAIN_RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, b'h', b'o', b's', b't', 0x07, b'e',
    b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
];

#[allow(clippy::too_many_lines)] // one hand-written arm per fixture route is clearest inline
async fn run_tcp_server(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    counters: Arc<FixtureCounters>,
) {
    loop {
        let Ok((tcp, _peer)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let counters = counters.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let negotiated_h2 = tls.get_ref().1.alpn_protocol().is_some_and(|a| a == b"h2");
            let io = hyper_util::rt::TokioIo::new(tls);
            let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let counters = Arc::clone(&counters);
                async move {
                    use http_body_util::BodyExt as _;
                    if req.uri().path().starts_with("/dns-query") {
                        let sent = doh_body_for_request(&req, DOH_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-created") {
                        let sent = doh_body_for_request(&req, DOH_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(203)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh 203 response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-wrong-id") {
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(DOH_RESPONSE)).boxed())
                            .expect("doh wrong id response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-ptr-query") {
                        let sent = doh_body_for_request(&req, DOH_PTR_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh ptr response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-empty") {
                        let sent = doh_body_for_request(&req, DOH_EMPTY_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh empty response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-cname") {
                        let sent = doh_body_for_request(&req, DOH_CNAME_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh cname response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-escape") {
                        let sent = doh_body_for_request(&req, DOH_ESCAPE_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh escape response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-nxdomain") {
                        let sent = doh_body_for_request(&req, DOH_NXDOMAIN_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh nxdomain response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-oversized") {
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(vec![0u8; 70_000])).boxed())
                            .expect("doh oversized response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    match route_for(&req) {
                        FixtureRoute::Redirect => {
                            let resp = hyper::Response::builder()
                                .status(302)
                                .header("location", "https://redirect.invalid/landed")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"")).boxed())
                                .expect("static redirect response");
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                        FixtureRoute::LargeBody => Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from(vec![b'x'; LARGE_BODY_BYTES])).boxed(),
                        )),
                        FixtureRoute::StalledBody | FixtureRoute::Quiesce => {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(StalledBody { sent: false }.boxed()))
                        }
                        FixtureRoute::MarkerPresent => Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(202)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"marker")).boxed())
                                .expect("static marker response"),
                        ),
                        FixtureRoute::Flap => {
                            let status = if counters
                                .flap
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                .is_multiple_of(2)
                            {
                                200
                            } else {
                                503
                            };
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .body(http_body_util::Full::new(bytes::Bytes::from_static(b"flap")).boxed())
                                    .expect("static flap response"),
                            )
                        }
                        FixtureRoute::SlowFlap => {
                            if counters.slow_flap.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 3 == 2 {
                                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"slow")).boxed())
                                        .expect("static slow response"),
                                )
                            } else {
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"fast")).boxed())
                                        .expect("static fast response"),
                                )
                            }
                        }
                        FixtureRoute::BodyEcho => {
                            let body = http_body_util::BodyExt::collect(req.into_body()).await;
                            let bytes = body.map_or_default(http_body_util::Collected::to_bytes);
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "text/plain")
                                    .body(http_body_util::Full::new(bytes).boxed())
                                    .expect("static echo response"),
                            )
                        }
                        FixtureRoute::TruncatedLength => Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-length", "10")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"abc")).boxed())
                                .expect("short response"),
                        ),
                        FixtureRoute::OverlongLength => Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-length", "3")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"abcdef")).boxed())
                                .expect("long response"),
                        ),
                        FixtureRoute::Normal | FixtureRoute::EarlyHints | FixtureRoute::EarlyResponse => {
                            let response = hyper::Response::builder()
                                .status(200)
                                .header("server", "ip-x-fixture")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")).boxed())
                                .expect("static ok response");
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    }
                }
            });
            let result = if negotiated_h2 {
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, service)
                    .await
            } else {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await
            };
            let _ = result;
        });
    }
}

async fn run_plain_http_server(listener: tokio::net::TcpListener) {
    use http_body_util::BodyExt as _;
    loop {
        let Ok((tcp, _peer)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let io = hyper_util::rt::TokioIo::new(tcp);
            let service = hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let route = route_for(&req);
                match route {
                    FixtureRoute::Redirect => {
                        let resp = hyper::Response::builder()
                            .status(302)
                            .header("location", "https://redirect.invalid/landed")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(b"")).boxed())
                            .expect("static redirect response");
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                    FixtureRoute::BodyEcho => {
                        let body = http_body_util::BodyExt::collect(req.into_body()).await;
                        let bytes = body.map_or_default(http_body_util::Collected::to_bytes);
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("content-type", "text/plain")
                                .body(http_body_util::Full::new(bytes).boxed())
                                .expect("static echo response"),
                        )
                    }
                    FixtureRoute::LargeBody => Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from(vec![b'x'; LARGE_BODY_BYTES])).boxed(),
                    )),
                    _ => Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header("server", "ip-x-plain")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")).boxed())
                            .expect("static plain response"),
                    ),
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
    }
}

fn dns_question_end(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let b = *bytes.get(pos)?;
        if b == 0 {
            pos += 1;
            break;
        }
        if b & 0xC0 == 0xC0 {
            pos = pos.checked_add(2)?;
            if pos > bytes.len() {
                return None;
            }
            break;
        }
        let len = usize::from(b);
        if len > 63 {
            return None;
        }
        pos = pos.checked_add(1 + len)?;
        if pos > bytes.len() {
            return None;
        }
    }
    let end = pos.checked_add(4)?;
    (end <= bytes.len()).then_some(end)
}

fn dns_response_for_query(query: &[u8], template: &[u8]) -> Option<Vec<u8>> {
    let query_end = dns_question_end(query)?;
    let template_end = dns_question_end(template)?;
    let mut out = Vec::with_capacity(12 + (query_end - 12) + (template.len() - template_end));
    out.extend_from_slice(&query[..2]); // matching transaction id
    out.extend_from_slice(&template[2..4]); // flags incl. rcode
    out.extend_from_slice(&[0, 1]); // QDCOUNT = 1
    out.extend_from_slice(&template[6..8]); // ANCOUNT from template
    out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    out.extend_from_slice(&query[12..query_end]); // echo question verbatim
    out.extend_from_slice(&template[template_end..]); // answer section
    Some(out)
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

fn doh_body_for_request(req: &hyper::Request<hyper::body::Incoming>, template: &'static [u8]) -> Vec<u8> {
    let query = req
        .uri()
        .query()
        .and_then(|q| {
            q.split('&')
                .find_map(|pair| pair.strip_prefix("dns="))
                .and_then(base64url_decode)
        })
        .and_then(|message| dns_response_for_query(&message, template));
    query.unwrap_or_else(|| template.to_vec())
}

async fn run_dot_server(listener: tokio::net::TcpListener, acceptor: tokio_rustls::TlsAcceptor) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let Ok((tcp, _peer)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            if tls.get_ref().1.alpn_protocol().is_none_or(|p| p != b"dot".as_slice()) {
                return;
            }
            let mut buf = [0u8; 2];
            let _ = AsyncReadExt::read_exact(&mut tls, &mut buf).await;
            let len = u16::from_be_bytes(buf) as usize;
            let mut query = vec![0u8; len];
            let _ = AsyncReadExt::read_exact(&mut tls, &mut query).await;
            let Some(response) = dns_response_for_query(&query, DOH_RESPONSE) else {
                return;
            };
            let mut wire = Vec::with_capacity(2 + response.len());
            wire.extend_from_slice(&(response.len() as u16).to_be_bytes());
            wire.extend_from_slice(&response);
            let _ = AsyncWriteExt::write_all(&mut tls, &wire).await;
        });
    }
}

async fn run_quic_server(endpoint: quinn::Endpoint, counters: Arc<FixtureCounters>) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(serve_quic_connection(incoming, Arc::clone(&counters)));
    }
}

async fn run_stalled_quic_server(endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let _conn = incoming.await.ok();
            std::future::pending::<()>().await;
        });
    }
}

#[allow(clippy::too_many_lines)] // one hand-written arm per fixture route is clearest inline
async fn serve_quic_connection(incoming: quinn::Incoming, counters: Arc<FixtureCounters>) {
    let Ok(conn) = incoming.await else {
        return;
    };
    let Ok(mut h3_conn) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await else {
        return;
    };
    loop {
        let Ok(Some(resolver)) = h3_conn.accept().await else {
            return;
        };
        let Ok((request, mut stream)) = resolver.resolve_request().await else {
            return;
        };
        match route_for(&request) {
            FixtureRoute::Quiesce => {
                std::future::pending::<()>().await;
            }
            FixtureRoute::Redirect => {
                let response = hyper::Response::builder()
                    .status(302)
                    .header("location", "https://redirect.invalid/landed")
                    .body(())
                    .expect("status 302");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::LargeBody => {
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let chunk = bytes::Bytes::from(vec![b'x'; 64 * 1024]);
                for _ in 0..(LARGE_BODY_BYTES / (64 * 1024)) {
                    if stream.send_data(chunk.clone()).await.is_err() {
                        return;
                    }
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::StalledBody => {
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.send_data(bytes::Bytes::from_static(b"partial")).await;
                std::future::pending::<()>().await;
            }
            FixtureRoute::BodyEcho => {
                let mut received = Vec::new();
                while let Ok(Some(chunk)) = stream.recv_data().await {
                    received.extend_from_slice(chunk.chunk());
                }
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                if stream.send_data(bytes::Bytes::from(received)).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::Normal => {
                let response = hyper::Response::builder()
                    .status(200)
                    .header("server", "ip-x-fixture")
                    .body(())
                    .expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                if stream.send_data(bytes::Bytes::from_static(b"ok")).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::MarkerPresent => {
                let response = hyper::Response::builder().status(202).body(()).expect("status 202");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                if stream.send_data(bytes::Bytes::from_static(b"marker")).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::Flap => {
                let status = if counters
                    .quic_flap
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    .is_multiple_of(2)
                {
                    200
                } else {
                    503
                };
                let response = hyper::Response::builder().status(status).body(()).expect("status");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::EarlyHints => {
                let interim = hyper::Response::builder().status(103).body(()).expect("status 103");
                if stream.send_response(interim).await.is_err() {
                    return;
                }
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                if stream.send_data(bytes::Bytes::from_static(b"final")).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::TruncatedLength => {
                let response = hyper::Response::builder()
                    .status(200)
                    .header("content-length", "10")
                    .body(())
                    .expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.send_data(bytes::Bytes::from_static(b"abc")).await;
                let _ = stream.finish().await;
            }
            FixtureRoute::EarlyResponse => {
                let response = hyper::Response::builder().status(413).body(()).expect("status 413");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
            FixtureRoute::OverlongLength => {
                let response = hyper::Response::builder()
                    .status(200)
                    .header("content-length", "3")
                    .body(())
                    .expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.send_data(bytes::Bytes::from_static(b"abcdef")).await;
                let _ = stream.finish().await;
            }
            FixtureRoute::SlowFlap => {
                if counters
                    .quic_slow_flap
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    % 3
                    == 2
                {
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                }
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
            }
        }
    }
}
