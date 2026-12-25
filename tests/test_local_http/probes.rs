use crate::common::*;

#[tokio::test(flavor = "multi_thread")]
async fn tcp_probe_reaches_local_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = tcp::probe(fixture.tcp_addr(), timeout()).await;
    assert!(obs.success, "tcp probe to local fixture should succeed: {obs:?}");
    assert!(obs.latency_ms.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_probe_handshakes_local_fixture() {
    let fixture = FixtureServer::start().await;
    let obs = tls::probe_with_roots(fixture.tcp_addr(), "localhost", timeout(), &fixture.roots).await;
    assert!(obs.success, "tls probe to local fixture should succeed: {obs:?}");
    assert_eq!(obs.version.as_deref(), Some("TLSv1.3"));
    let cert = obs.certificate.as_ref().expect("fixture presents a certificate");
    assert!(
        cert.sans.iter().any(|s| s == "localhost"),
        "expected localhost SAN on fixture cert: {cert:?}"
    );
    assert!(
        cert.sans.iter().any(|s| s == "127.0.0.1"),
        "expected 127.0.0.1 SAN on fixture cert: {cert:?}"
    );
    assert!(
        ip_tools::report::render_tls(&ip_tools::style::Style::plain(), std::slice::from_ref(&obs))
            .contains("covers localhost: yes"),
        "fixture cert should be reported as covering the presented SNI"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_probe_forces_the_requested_protocol_version() {
    let fixture = FixtureServer::start().await;

    let v13 =
        tls::probe_insecure_with_version(fixture.tcp_addr(), "localhost", timeout(), tls::TlsProtocol::Tls13).await;
    assert!(v13.success, "forced TLS 1.3 handshake should succeed: {v13:?}");
    assert_eq!(v13.version.as_deref(), Some("TLSv1.3"));

    let v12 =
        tls::probe_insecure_with_version(fixture.tcp_addr(), "localhost", timeout(), tls::TlsProtocol::Tls12).await;
    assert!(v12.success, "forced TLS 1.2 handshake should succeed: {v12:?}");
    assert_eq!(v12.version.as_deref(), Some("TLSv1.2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_and_http2_probes_force_tls_version() {
    let fixture = FixtureServer::start().await;
    let h1 = http::probe_insecure_with_version(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Tls13,
    )
    .await;
    assert!(h1.failure.is_none(), "forced TLS 1.3 http1 probe failed: {h1:?}");
    assert_eq!(h1.status, Some(200));

    let h2 = http2::probe_insecure_with_version(
        fixture.tcp_addr(),
        "localhost",
        "GET",
        "/",
        &[],
        None,
        timeout(),
        tls::TlsProtocol::Tls13,
    )
    .await;
    assert!(h2.failure.is_none(), "forced TLS 1.3 http2 probe failed: {h2:?}");
    assert_eq!(h2.status, Some(200));
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_probes_force_tls_version() {
    let fixture = FixtureServer::start().await;
    let addr = fixture.tcp_addr();

    let tls_r = probe::tls_repeat_with_version(addr, "localhost", 3, timeout(), true, tls::TlsProtocol::Tls13).await;
    assert_eq!(tls_r.failures, 0, "forced TLS 1.3 repeated tls failed: {tls_r:?}");
    assert!(tls_r.success_rate > 0.0);

    let h1 = probe::http_repeat_with_version(
        addr,
        "localhost",
        "GET",
        "/",
        &[],
        None,
        3,
        timeout(),
        true,
        tls::TlsProtocol::Tls13,
    )
    .await;
    assert_eq!(h1.failures, 0, "forced TLS 1.3 repeated http failed: {h1:?}");

    let h2 = probe::http2_repeat_with_version(
        addr,
        "localhost",
        "GET",
        "/",
        &[],
        None,
        3,
        timeout(),
        true,
        tls::TlsProtocol::Tls13,
    )
    .await;
    assert_eq!(h2.failures, 0, "forced TLS 1.3 repeated http2 failed: {h2:?}");
}

#[test]
fn probe_cli_tls_version_forces_protocol() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    for protocol in ["tls", "http", "http2"] {
        let out = Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args([
                "probe",
                &addr,
                "--protocol",
                protocol,
                "--count",
                "2",
                "--insecure",
                "--tls-version",
                "1.3",
                "--timeout",
                "2000",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run probe --protocol {protocol} --tls-version 1.3: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "probe --protocol {protocol} --tls-version 1.3 should succeed: {stdout}
{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("success:  2"),
            "expected a 2/2 success row for {protocol}: {stdout}"
        );
    }
}

#[test]
fn http_cli_tls_version_forces_protocol() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    for cmd in ["http", "http2"] {
        let out = Command::cargo_bin("ip-tools")
            .expect("ip-tools binary")
            .args([cmd, &addr, "--insecure", "--tls-version", "1.3", "--timeout", "2000"])
            .output()
            .unwrap_or_else(|e| panic!("run {cmd} --tls-version 1.3: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{cmd} --tls-version 1.3 should succeed: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("200"), "{cmd} forced TLS 1.3: {stdout}");
    }
}

#[test]
fn tls_cli_tls_version_forces_protocol() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let fixture = rt.block_on(FixtureServer::start());
    let addr = fixture.tcp_addr().to_string();

    let out = Command::cargo_bin("ip-tools")
        .expect("ip-tools binary")
        .args(["tls", &addr, "--insecure", "--tls-version", "1.3", "--timeout", "2000"])
        .output()
        .expect("run tls --tls-version 1.3");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "tls --tls-version 1.3 should succeed: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("TLSv1.3"), "expected TLSv1.3: {stdout}");
}
