use crate::common::*;

#[test]
fn http_cli_strict_counts_an_incomplete_body_as_failure() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let tcp = fixture.tcp_addr().to_string();
    let udp = fixture.udp_addr().to_string();

    for (cmd, addr) in [("http", &tcp), ("http2", &tcp), ("http3", &udp)] {
        let output = Command::cargo_bin("ip-x")
            .expect("ip-x binary")
            .args([
                cmd,
                addr,
                "--insecure",
                "--header",
                "host: stall.invalid",
                "--timeout",
                "500",
                "--strict",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run {cmd} --strict: {e}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !output.status.success(),
            "{cmd} --strict must fail when the body never completes: {stdout}"
        );
        assert!(
            stdout.contains("incomplete"),
            "{cmd} report should explain the incomplete body: {stdout}"
        );
    }

    let output = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &tcp,
            "--insecure",
            "--header",
            "host: stall.invalid",
            "--timeout",
            "500",
        ])
        .output()
        .expect("run http without --strict");
    assert!(
        output.status.success(),
        "an incomplete body is still an exit-0 observation without --strict"
    );

    let output = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "http",
            &tcp,
            "--insecure",
            "--header",
            "host: stall.invalid",
            "--timeout",
            "500",
            "--expect-status",
            "200",
        ])
        .output()
        .expect("run http --expect-status against stalled body");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "an incomplete body must violate --expect-status even when the head is 200"
    );
    assert!(
        stderr.contains("expectation violated") && stderr.contains("failed to complete"),
        "expectation violation must explain the incomplete probe: {stderr}"
    );
    assert!(
        !stderr.contains("no response to assert on"),
        "a headers-received stall must not claim there was no response: {stderr}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn slow_dripping_body_is_bounded_by_the_probe_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let dripper = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = ready_tx.send(());
        while let Ok((stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut stream = stream;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\n")
                    .await;
                let mut n: u64 = 0;
                loop {
                    let chunk = format!("{n:064}\n").into_bytes();
                    n += 1;
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            });
        }
    });
    let _ = ready_rx.await;

    let bound = Duration::from_secs(3);
    let start = std::time::Instant::now();
    let obs = http::probe_plain(addr, "localhost", "GET", "/", &[], None, bound).await;
    let elapsed = start.elapsed();

    assert_eq!(obs.status, Some(200), "headers received: {obs:?}");
    assert_eq!(obs.body_bytes, None, "an endless slow-drip body is incomplete: {obs:?}");
    assert!(
        elapsed < Duration::from_secs(6),
        "the probe must stop near --timeout, not track an endless stream (elapsed {elapsed:?})"
    );
    dripper.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_host_header_overrides_the_default_on_the_wire() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });

    let obs = http::probe_plain(
        addr,
        "default.example",
        "GET",
        "/",
        &[("host", "vhost.example"), ("x-custom", "1")],
        None,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(obs.status, Some(200), "probe should complete: {obs:?}");
    assert!(obs.failure.is_none(), "probe must not fail: {obs:?}");

    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report the request")
        .expect("channel open");
    let header_lines: Vec<&str> = request
        .lines()
        .filter(|l| l.contains(':') && !l.starts_with("GET "))
        .collect();
    let hosts: Vec<&str> = header_lines
        .iter()
        .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
        .copied()
        .collect();
    assert_eq!(
        hosts,
        vec![format!("host: vhost.example:{}", addr.port()).as_str()],
        "exactly one Host header, override carrying the non-default port: request was:\n{request}"
    );
    assert!(
        request.contains("x-custom: 1"),
        "non-host custom headers must still be sent:\n{request}"
    );
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_host_header_with_port_is_left_verbatim_on_the_wire() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });

    let obs = http::probe_plain(
        addr,
        "default.example",
        "GET",
        "/",
        &[("host", "vhost.example:8443")],
        None,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(obs.status, Some(200), "probe should complete: {obs:?}");

    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report the request")
        .expect("channel open");
    let host_line = request
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(
        host_line,
        vec!["host: vhost.example:8443".to_string()],
        "a port-carrying override must be used verbatim, not double-suffixed:\n{request}"
    );
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn content_length_header_is_deduped_when_a_body_is_sent() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });

    let obs = http::probe_plain(
        addr,
        "default.example",
        "POST",
        "/",
        &[("content-length", "99"), ("x-custom", "1")],
        Some(b"hello"),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(obs.status, Some(200), "probe should complete: {obs:?}");
    assert!(obs.failure.is_none(), "probe must not fail: {obs:?}");

    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report the request")
        .expect("channel open");
    let content_lengths: Vec<&str> = request
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .collect();
    assert_eq!(
        content_lengths,
        vec!["content-length: 5"],
        "exactly one Content-Length, the computed true length: request was:\n{request}"
    );
    assert!(
        request.contains("x-custom: 1"),
        "non-length custom headers must still be sent:\n{request}"
    );
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn content_length_header_is_dropped_without_a_body_and_defaults_are_overridable() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });

    let obs = http::probe_plain(
        addr,
        "default.example",
        "GET",
        "/",
        &[
            ("content-length", "9"),
            ("user-agent", "custom-agent"),
            ("accept", "text/plain"),
        ],
        None,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(obs.status, Some(200), "probe should complete: {obs:?}");
    assert!(obs.failure.is_none(), "probe must not fail: {obs:?}");

    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report the request")
        .expect("channel open");
    let lower = request.to_ascii_lowercase();
    assert!(
        !lower.contains("content-length:"),
        "no-body request must not carry content-length:\n{request}"
    );
    assert_eq!(
        lower.matches("user-agent:").count(),
        1,
        "custom user-agent must replace the default:\n{request}"
    );
    assert!(lower.contains("user-agent: custom-agent"), "{request}");
    assert_eq!(
        lower.matches("accept:").count(),
        1,
        "custom accept must replace the default:\n{request}"
    );
    assert!(lower.contains("accept: text/plain"), "{request}");
    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn default_host_header_carries_a_non_default_port_on_the_wire() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    assert_ne!(addr.port(), 443, "test precondition: non-default port");
    let (sent_tx, mut sent_rx) = tokio::sync::mpsc::channel(1);
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .map_or(0, |r| r.unwrap_or(0));
            let _ = sent_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });

    let obs = http::probe_plain(addr, "default.example", "GET", "/", &[], None, Duration::from_secs(2)).await;
    assert_eq!(obs.status, Some(200), "probe should complete: {obs:?}");
    let request = tokio::time::timeout(Duration::from_secs(3), sent_rx.recv())
        .await
        .expect("server should report the request")
        .expect("channel open");
    let host_line = request
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("host:"))
        .expect("a Host header must be present")
        .to_ascii_lowercase();
    assert_eq!(
        host_line,
        format!("host: default.example:{}", addr.port()),
        "the non-default port must be on the wire Host: request was:\n{request}"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_and_http_probe_time_out_when_server_never_responds() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let held = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            std::mem::forget(stream);
        }
    });

    let obs = tls::probe(addr, "localhost", Duration::from_millis(500)).await;
    assert!(!obs.success, "black-holed TLS must not succeed: {obs:?}");
    assert_eq!(
        obs.failure.as_ref().map(|f| f.kind),
        Some(ip_x::FailureKind::Timeout),
        "expected a TLS handshake timeout: {obs:?}"
    );
    assert!(
        obs.failure.as_ref().expect("failure").message.contains("timed out"),
        "the stall must be spelled out in the message: {obs:?}"
    );

    let obs = http::probe(addr, "localhost", "GET", "/", &[], None, Duration::from_millis(500)).await;
    assert_eq!(
        obs.failure.as_ref().map(|f| f.kind),
        Some(ip_x::FailureKind::Timeout),
        "an h1-over-TLS handshake stall is a Timeout attributable to the TLS stage: {obs:?}"
    );

    let obs = http2::probe(addr, "localhost", "GET", "/", &[], None, Duration::from_millis(500)).await;
    assert_eq!(
        obs.failure.as_ref().map(|f| f.kind),
        Some(ip_x::FailureKind::Timeout),
        "an h2-over-TLS handshake stall is a Timeout attributable to the TLS stage: {obs:?}"
    );
    assert!(
        obs.failure.as_ref().expect("failure").message.contains("timed out"),
        "the h2 stall must be spelled out: {obs:?}"
    );

    held.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnose_repeat_phase_honors_zero_body_cap_on_stalled_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let Ok(n) = stream.read(&mut request).await else {
                    return;
                };
                if n == 0 || !request[..n].starts_with(b"GET ") {
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\nabc")
                    .await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
        }
    });

    let out = Command::cargo_bin("ip-x")
        .expect("ip-x binary")
        .args([
            "diagnose",
            &addr.to_string(),
            "--plain",
            "--max-body-bytes",
            "0",
            "--count",
            "2",
            "--timeout",
            "300",
            "--json",
        ])
        .output()
        .expect("run diagnose");
    assert!(
        out.status.success(),
        "header-only diagnose should succeed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("diagnose JSON");
    let report = &parsed["targets"][0];
    assert!(report["error"].is_null(), "target must resolve: {report}");
    let http = report["http"].as_array().expect("http observations");
    assert_eq!(http.len(), 1, "plain diagnose probes HTTP/1.1 only: {http:?}");
    assert_eq!(http[0]["status"], 200);
    assert_eq!(http[0]["body_bytes"], 0);
    assert_eq!(
        http[0]["body_capped"], true,
        "header-only on a body-bearing response is capped at zero"
    );
    let probes = report["probes"].as_array().expect("repeat probes");
    assert_eq!(probes.len(), 2, "TCP and HTTP repeat probes: {probes:?}");
    for probe in probes {
        assert_eq!(probe["attempts"], 2, "{probe}");
        assert_eq!(
            probe["successes"], 2,
            "repeat phase must honor header-only cap: {probe}"
        );
        assert_eq!(probe["failures"], 0, "{probe}");
    }
    assert!(
        report["diagnoses"]
            .as_array()
            .is_some_and(|diagnoses| diagnoses.iter().all(|d| d["category"] == "healthy")),
        "no repeat anomaly should be fabricated: {}",
        report["diagnoses"]
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_probe_against_a_cleartext_http_port_names_the_plaintext_hint() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
            // Keep the socket open while the client reads the HTTP bytes;
            // closing with unread TLS data turns into an abort on Windows.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let obs = tls::probe(addr, "localhost", Duration::from_secs(2)).await;
    assert!(!obs.success, "a plaintext server cannot complete TLS: {obs:?}");
    let message = obs.failure.as_ref().map_or_default(|f| f.message.clone());
    assert!(
        message.contains("cleartext") && message.contains("--plain"),
        "the failure must say the server answered in cleartext and point at --plain: {message}"
    );
    assert_eq!(
        obs.failure.as_ref().map(|f| f.kind),
        Some(ip_x::FailureKind::TlsHandshake),
        "a cleartext peer is a TLS-layer failure: {obs:?}"
    );
    server.abort();
}
