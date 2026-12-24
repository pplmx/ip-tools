//! In-process TLS/HTTP fixture server, used only by integration tests
//! (enabled by the `test-server` cargo feature).
//!
//! Serves a single self-signed certificate over TCP+TLS for HTTP/1.1 and
//! HTTP/2 (hyper), and over UDP+QUIC for HTTP/3 (quinn + h3). The generated
//! certificate is added to a [`rustls::RootCertStore`] that callers pass to
//! the `*_with_roots` probe variants so everything runs locally and
//! deterministically with no external network. The servers run as tasks on
//! the caller's Tokio runtime (call [`FixtureServer::start`] inside an async
//! context).
#![cfg(feature = "test-server")]
#![allow(clippy::module_name_repetitions)]

use bytes::Buf;
use rustls::RootCertStore;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::task::JoinHandle;

/// A running local TLS/QUIC test server and the trust store for its
/// certificate.
pub struct FixtureServer {
    tcp_addr: SocketAddr,
    plain_addr: SocketAddr,
    dot_addr: SocketAddr,
    udp_addr: SocketAddr,
    /// QUIC endpoint that completes the handshake but never drives h3.
    stalled_quic_addr: SocketAddr,
    /// Root store containing the server's self-signed certificate.
    pub roots: RootCertStore,
    /// Aborted on teardown so ephemeral listeners do not outlive the fixture.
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
    /// Generate a self-signed certificate and start the TCP (HTTP/1.1 + h2)
    /// and UDP (HTTP/3) servers on ephemeral loopback ports, as tasks on the
    /// current Tokio runtime.
    ///
    /// # Panics
    ///
    /// Panics if the self-signed certificate cannot be generated or the
    /// loopback sockets cannot be bound (e.g. in a sandbox without network).
    pub async fn start() -> Self {
        // rustls needs a default crypto provider; ring is the only selected
        // provider, so install it explicitly (idempotent).
        let _ = crate::tls::ring_provider().install_default();

        let CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("generate self-signed cert");

        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add self-signed cert to roots");

        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            signing_key.serialize_der(),
        ));

        // TCP/TLS server cert (ALPN h2 + http/1.1).
        let mut tls_server = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der.clone_key())
            .expect("build TLS server config");
        tls_server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        // DNS-over-TLS server: a TLS listener that speaks raw RFC 7858 framing
        // with the standard ALPN protocol id `dot` and answers by echoing the
        // query (id + question) around the canned answer section.
        let mut dot_tls_server = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der.clone_key())
            .expect("build DoT TLS server config");
        dot_tls_server.alpn_protocols = vec![b"dot".to_vec()];

        // QUIC server cert (ALPN h3).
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

        // A second QUIC endpoint that completes handshakes but never speaks
        // h3, for the "server accepted QUIC but the h3 layer is absent"
        // error-path tests.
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

    /// TCP (HTTP/1.1 + HTTP/2) listen address.
    #[must_use]
    pub const fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Plaintext HTTP (no TLS) listen address.
    #[must_use]
    pub const fn plain_addr(&self) -> SocketAddr {
        self.plain_addr
    }

    /// TCP DNS-over-TLS (RFC 7858) listen address.
    #[must_use]
    pub const fn dot_addr(&self) -> SocketAddr {
        self.dot_addr
    }

    /// UDP (HTTP/3) listen address.
    #[must_use]
    pub const fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// UDP (QUIC) address of a server that completes the handshake but never
    /// establishes h3, for error-path tests.
    #[must_use]
    pub const fn stalled_quic_addr(&self) -> SocketAddr {
        self.stalled_quic_addr
    }
}

use rcgen::CertifiedKey;

/// How the fixture answers a request, chosen by the request's host (URI
/// authority or `Host` header). Ordinary probes use `localhost`; the special
/// hosts let tests exercise documented behaviors that `200 ok` cannot show:
/// redirect-recording (the probes record a redirect, they do not chase it) and
/// the `MAX_BODY_BYTES` response-body cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixtureRoute {
    Normal,
    Redirect,
    LargeBody,
    StalledBody,
    /// Echo the request body back verbatim, to prove a `--body` reached the
    /// server on the wire.
    BodyEcho,
    /// Accept the HTTP/3 request but never send a response (a hung server).
    Quiesce,
    /// A custom request header (`x-fixture-marker: present`) was sent; answers
    /// 202 to prove the header reached the server on the wire.
    MarkerPresent,
    /// Alternate 200 / 503 per request so a repeated HTTP probe observes HTTP
    /// status flapping on an otherwise transport-healthy path.
    Flap,
    /// Alternate fast / slow responses (stable 200 status) so a repeated HTTP
    /// probe observes a long latency tail on an otherwise healthy path.
    SlowFlap,
    /// HTTP/3 sends a `103 Early Hints` interim response before the final 200.
    EarlyHints,
    /// HTTP/3 declares 10 bytes but ends the stream after 3.
    TruncatedLength,
    /// HTTP/3 declares 3 bytes but sends 6.
    OverlongLength,
    /// HTTP/3 replies 413 immediately without reading the request body.
    EarlyResponse,
}

/// Size of the oversized body served for [`FixtureRoute::LargeBody`] — larger
/// than the probes' `MAX_BODY_BYTES` (1 MiB) so the cap must truncate it.
/// `bytes::Bytes` needs a runtime buffer, so this is built per request.
const LARGE_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Per-fixture request counters for the flapping routes. Keeping these on the
/// fixture instance (rather than process-global statics) prevents tests that
/// run in parallel in the same binary from interleaving each other's
/// 200/503 or fast/slow sequences.
#[derive(Default)]
struct FixtureCounters {
    /// Alternates TCP HTTP status (200/503).
    flap: std::sync::atomic::AtomicUsize,
    /// Separate QUIC flap counter so the two transports do not desynchronize.
    quic_flap: std::sync::atomic::AtomicUsize,
    /// Fast-fast-slow (mod 3) TCP latency pattern.
    slow_flap: std::sync::atomic::AtomicUsize,
    /// Separate QUIC latency pattern counter.
    quic_slow_flap: std::sync::atomic::AtomicUsize,
}

/// Strip the port (and any IPv6 brackets) from a `Host` header value, so the
/// host-keyed routes match whether or not the probe named its non-default
/// port: `localhost:8080` → `localhost`, `[::1]:8443` → `::1`, while a bare
/// `host` or `::1` passes through. Mirrors `Authority::host` on the
/// `:authority` branch (which the h2/h3 requests use) and how a real vhost
/// router typically keys on the host name alone.
fn host_header_bare(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('[') {
        // Bracket form `[addr]:port` or `[addr]`: strip through the closing
        // bracket; `:port` after it is naturally dropped too.
        return rest.split_once(']').map_or(rest, |(addr, _)| addr);
    }
    // A single trailing `:port` on a hostname/IPv4 is dropped; a bare IPv6
    // literal (multiple colons) passes through untouched.
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host;
    }
    value
}

/// Classify a request by its host (URI authority first, then `Host` header,
/// which covers HTTP/2/3's `:authority` and HTTP/1.1's `Host` alike).
fn route_for(req: &hyper::Request<impl Sized>) -> FixtureRoute {
    // A custom header route, checked first so the host-keyed routes below are
    // unaffected: when the request carries `x-fixture-marker: present`, answer
    // 202 so a probe that actually sent the `--header` is distinguishable on
    // the wire from one that did not.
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

/// A response body that yields one partial chunk and then never completes:
/// the server sends headers + a little data and stalls. A client that bounds
/// its body read observes a timeout mid-body, not a clean end-of-stream.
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
        // Never become ready again: the read hangs until the client times out.
        std::task::Poll::Pending
    }
}

/// Canned `DNS`-over-HTTPS response served by the fixture at `/dns-query`:
/// `host.example` `IN A` (`192.0.2.77`) and `IN AAAA` (`2001:db8::77`), both
/// using a compression pointer (`0xC00C`) to the question name.
const DOH_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8180, QD=1, AN=2, NS=0, AR=0
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    // question name: host.example (4 host, 7 example, 0 root)
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, // qtype A, qclass IN
    0x00, 0x01, 0x00, 0x01, // answer 1: pointer to the question name, type A, class IN, ttl 60, rdlen 4
    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 192, 0, 2, 77,
    // answer 2: pointer, type AAAA, class IN, ttl 60, rdlen 16, 2001:db8::77
    0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x77,
];

/// Canned reverse-lookup (PTR) response served by the fixture at
/// `/dns-ptr-query`: answers the `192.0.2.77` reverse zone
/// (`77.2.0.192.in-addr.arpa`) with the pointer `host.example`.
const DOH_PTR_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8180, QD=1, AN=1, NS=0, AR=0
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    // question name: 77.2.0.192.in-addr.arpa
    0x02, b'7', b'7', 0x01, b'2', 0x01, b'0', 0x03, b'1', b'9', b'2', 0x07, b'i', b'n', b'-', b'a', b'd', b'd', b'r',
    0x04, b'a', b'r', b'p', b'a', 0x00, // qtype PTR, qclass IN
    0x00, 0x0C, 0x00, 0x01, // answer 1: pointer to the question name, type PTR, class IN, ttl 60, rdlen 14
    0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x0E, // rdata name: host.example
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
];

/// Canned NODATA (NOERROR, zero answers) DNS response served by the fixture
/// at `/dns-empty`: a valid answer meaning "the name exists, but has no
/// records of the queried type". The response parser skips the question
/// section before reading answers, so a static A question serves any queried
/// record type as a NODATA answer.
const DOH_EMPTY_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8180 (QR|RD|RA, NOERROR), QD=1, AN=0, NS=0, AR=0
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // question name: host.example (4 host, 7 example, 0 root)
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
    // qtype A (1), qclass IN (1)
    0x00, 0x01, 0x00, 0x01,
];

/// Canned CNAME-only DNS response served by the fixture at `/dns-cname`:
/// `host.example` `IN CNAME target.example` (NOERROR, one answer, no A/AAAA).
/// A responder may legitimately answer an A query this way when it does not
/// recurse; the tool must distinguish it from plain NODATA.
const DOH_CNAME_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8180 (QR|RD|RA, NOERROR), QD=1, AN=1, NS=0, AR=0
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    // question name: host.example (4 host, 7 example, 0 root), qtype A, qclass IN
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
    // answer 1: pointer to the question name, type CNAME, class IN, ttl 60,
    // rdlen 14, rdata name target.example (6 target, 7 example, 0 root)
    0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x0E, 0x06, b't', b'a', b'r', b'g', b'e', b't',
    0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
];

/// Canned DNS response whose CNAME target embeds a raw ANSI ESC byte, served
/// by the fixture at `/dns-escape`: `host.example` `IN CNAME <ESC>[31mEVIL`
/// (the label is the 9 bytes ESC `[3` `1m` `EVIL`, then root). The hand-rolled
/// wire decoder passes such a byte through unchanged; the report must present
/// it escaped (`\033[31mEVIL`), never as a live terminal sequence.
const DOH_ESCAPE_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8180 (QR|RD|RA, NOERROR), QD=1, AN=1, NS=0, AR=0
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    // question name: host.example (4 host, 7 example, 0 root), qtype A, qclass IN
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
    // answer 1: pointer to the question name, type CNAME, class IN, ttl 60,
    // rdlen 11, rdata name: label 9 = ESC [ 3 1 m E V I L, then root
    0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x0B, 0x09, 0x1B, b'[', b'3', b'1', b'm', b'E',
    b'V', b'I', b'L', 0x00,
];

/// Canned NXDOMAIN DNS response served by the fixture at `/dns-nxdomain`:
/// header flags 0x8183 (QR|RD|RA + rcode 3), QD=1, AN=0 — the wire form of
/// "the name does not exist". A `--doh` endpoint answering this must surface
/// a failure observation (`answered NXDomain`), never zero-records success.
const DOH_NXDOMAIN_RESPONSE: &[u8] = &[
    // header: id 0x1234, flags 0x8183 (NXDOMAIN), QD=1, AN=0, NS=0, AR=0
    0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // question name: host.example (4 host, 7 example, 0 root), qtype A, qclass IN
    0x04, b'h', b'o', b's', b't', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
];

/// Accept TLS connections and serve HTTP/1.1 or HTTP/2 chosen by negotiated
/// ALPN.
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
                    // Every branch boxes its body so one concrete type serves all
                    // routes (the custom `StalledBody` included).
                    use http_body_util::BodyExt as _;
                    if req.uri().path().starts_with("/dns-query") {
                        // Serve a DNS-over-HTTPS response (RFC 8484): echo the
                        // query's id + question (so wire-path response matching
                        // is exercised) around the canned A + AAAA answer section.
                        let sent = doh_body_for_request(&req, DOH_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-created") {
                        // RFC 8484 accepts any 2xx success status with a valid
                        // DNS message, not only 200.
                        let sent = doh_body_for_request(&req, DOH_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(203)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh 203 response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-wrong-id") {
                        // Deliberately return a mismatched transaction id to
                        // exercise wire response-to-query validation.
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(DOH_RESPONSE)).boxed())
                            .expect("doh wrong id response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-ptr-query") {
                        // Echo the reverse-zone question around the canned PTR answer.
                        let sent = doh_body_for_request(&req, DOH_PTR_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh ptr response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-empty") {
                        // Echo the question around an empty NODATA answer section.
                        let sent = doh_body_for_request(&req, DOH_EMPTY_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh empty response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-cname") {
                        // Echo the question around the canned CNAME-only answer.
                        let sent = doh_body_for_request(&req, DOH_CNAME_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh cname response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-escape") {
                        // Echo the question around the canned ESC-bearing CNAME.
                        let sent = doh_body_for_request(&req, DOH_ESCAPE_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh escape response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    if req.uri().path().starts_with("/dns-nxdomain") {
                        // Echo the question around the canned NXDOMAIN header/body.
                        let sent = doh_body_for_request(&req, DOH_NXDOMAIN_RESPONSE);
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(sent)).boxed())
                            .expect("doh nxdomain response");
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    match route_for(&req) {
                        FixtureRoute::Redirect => {
                            // A 302 must be *recorded* by the probes (status +
                            // `Location`), never followed.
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
                        // Over TCP the quiescent route behaves like a stalled body
                        // (headers, then the response never completes); the
                        // never-respond case itself is only exercised over h3.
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
                            // Alternate 200/503 per request so a repeated HTTP
                            // probe observes status flapping on a transport-healthy
                            // path. NOT shared with the QUIC server (that path has
                            // its own handler below and would skew the counter).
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
                            // Keep the status 200 with a fast-fast-slow (mod 3)
                            // pattern so ANY three consecutive requests (the
                            // `diagnose` HTTP repeat) yield two fast + one slow
                            // sample — a deterministic bimodal latency tail on an
                            // otherwise transport/status-healthy path. NOT shared
                            // with the QUIC server (see its own arm).
                            if counters.slow_flap.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 3 == 2 {
                                // Every third request waits ~120 ms before
                                // answering, creating a slow tail sample well
                                // above the fast median.
                                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"slow")).boxed())
                                        .expect("static slow response"),
                                )
                            } else {
                                // Immediately answer with a small body.
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"fast")).boxed())
                                        .expect("static fast response"),
                                )
                            }
                        }
                        FixtureRoute::BodyEcho => {
                            // Read the request body and echo it back, proving a
                            // `--body` actually reached the server on the wire.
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
                        FixtureRoute::Normal
                        | FixtureRoute::EarlyHints
                        | FixtureRoute::TruncatedLength
                        | FixtureRoute::OverlongLength
                        | FixtureRoute::EarlyResponse => {
                            // A `server` response header lets tests assert that
                            // response headers are recorded on the wire.
                            let response = hyper::Response::builder()
                                .status(200)
                                .header("server", "ip-tools-fixture")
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

/// Serve plaintext HTTP/1.1 (no TLS) with a small catalog of routes, for the
/// `--plain` cleartext probes: a normal `200 ok` host, `echo.invalid` echoing
/// the request body, `redirect.invalid` returning a 302, and the `big.invalid`
/// large-body route to exercise the body cap.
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
                    _ => {
                        // A `server` header lets tests assert headers are kept.
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .header("server", "ip-tools-plain")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")).boxed())
                                .expect("static plain response"),
                        )
                    }
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
    }
}

/// Return the end offset (past QTYPE/QCLASS) of the first question in a DNS
/// wire message, or `None` if the name/question is truncated or malformed.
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

/// Build a DNS response that echoes `query`'s transaction id and question
/// around `template`'s answer section (header flags and answer section).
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

/// Decode a base64url (unpadded, RFC 4648 §5) query parameter value.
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

/// Decode a `DoH` fixture GET's `dns=` query parameter and build the response
/// around `template`; the generic HTTP fixture test hitting `/dns-query`
/// without a DNS query gets the static template unchanged.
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

/// Accept TLS connections and speak raw DNS-over-TLS (RFC 7858): read a
/// 2-byte length-prefixed query and answer with a matching DNS response.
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
            // Require the standard DoT ALPN so a client that omits the `dot`
            // offer fails here instead of passing by accident.
            if tls.get_ref().1.alpn_protocol().is_none_or(|p| p != b"dot".as_slice()) {
                return;
            }
            let mut buf = [0u8; 2];
            // Read one query, echo its id + question around the canned answer
            // section, and reply; a client that leaks a query just causes this
            // task to stall harmlessly until the client times out.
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

/// Accept QUIC connections and serve HTTP/3 (`200 ok` per request).
async fn run_quic_server(endpoint: quinn::Endpoint, counters: Arc<FixtureCounters>) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(serve_quic_connection(incoming, Arc::clone(&counters)));
    }
}

/// A QUIC server that completes handshakes but never opens the h3 layer:
/// requests sit forever waiting for the server's SETTINGS, so a client
/// bounding its h3 setup observes a timeout, not a success.
async fn run_stalled_quic_server(endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let _conn = incoming.await.ok();
            // Hold the (never-driven) connection open: exactly one handshake
            // completed, then radio silence on the h3 control stream.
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
                // Accept the request (proving the QUIC + h3 control path
                // worked) and then never send a response: the client's
                // response wait must time out cleanly, not hang or succeed.
                std::future::pending::<()>().await;
            }
            FixtureRoute::Redirect => {
                // A 302 must be *recorded* by the probes (status + `Location`),
                // never followed.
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
                // Send `LARGE_BODY_BYTES` in 64 KiB chunks so the client's
                // read loop sees many DATA frames and stops at its body cap.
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
                // Headers + one partial chunk, then hold the stream open
                // forever: the client's bounded body read times out mid-body
                // instead of seeing an end-of-stream.
                let response = hyper::Response::builder().status(200).body(()).expect("status 200");
                if stream.send_response(response).await.is_err() {
                    return;
                }
                let _ = stream.send_data(bytes::Bytes::from_static(b"partial")).await;
                std::future::pending::<()>().await;
            }
            FixtureRoute::BodyEcho => {
                // Echo the request body back verbatim, proving a `--body`
                // reached the QUIC server on the wire.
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
                // A `server` response header lets tests assert that response
                // headers are recorded on the QUIC path too.
                let response = hyper::Response::builder()
                    .status(200)
                    .header("server", "ip-tools-fixture")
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
                // Answer 202 (distinct from the ordinary 200) once the custom
                // `--header` actually reached the server on the QUIC path.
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
                // Reply immediately without consuming the request body. A
                // client that serializes the whole upload before reading the
                // response would stall on QUIC flow control and time out.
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
                // fast-fast-slow (mod 3) for the same deterministic tail.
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
