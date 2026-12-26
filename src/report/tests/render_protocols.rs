use super::*;

#[test]
fn render_tcp_covers_pass_fail_and_kinds() {
    let obs = [
        TcpObservation {
            destination: "1.1.1.1:443".parse().unwrap(),
            success: true,
            latency_ms: Some(12),
            failure: None,
        },
        TcpObservation {
            destination: "2.2.2.2:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::ConnectionRefused,
                message: "refused".into(),
                stage: None,
            }),
        },
        TcpObservation {
            destination: "3.3.3.3:443".parse().unwrap(),
            success: false,
            latency_ms: None,
            failure: Some(ProbeError {
                kind: FailureKind::Timeout,
                message: "timed out".into(),
                stage: None,
            }),
        },
    ];
    let out = render_tcp(&Style::plain(), &obs);
    assert!(out.contains("TCP connect"));
    assert!(out.contains("PASS"));
    assert!(out.contains("12 ms"));
    assert!(out.contains("connection refused"));
    assert!(out.contains("timeout"));
    let bare = [TcpObservation {
        destination: "4.4.4.4:443".parse().unwrap(),
        success: false,
        latency_ms: None,
        failure: None,
    }];
    assert!(render_tcp(&Style::plain(), &bare).contains("failed"));
}

#[test]
fn render_tls_covers_success_and_failure() {
    let out = render_tls(&Style::plain(), &[tls(true), tls(false)]);
    assert!(out.contains("TLS handshake"));
    assert!(out.contains("TLSv1.3"));
    assert!(out.contains("cipher: TLS_AES_128_GCM_SHA256"));
    assert!(out.contains("ALPN: h2"));
    assert!(out.contains("cert :"));
    assert!(out.contains("CN=example.com"));
    assert!(out.contains("issued by"));
    assert!(out.contains("handshake failed"));
    let no_validity = render_cert(
        Style::plain(),
        &CertificateSummary {
            subject: "CN=x".into(),
            issuer: "CN=y".into(),
            not_before_utc: None,
            not_after_utc: None,
            sans: Vec::new(),
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        },
    );
    assert_eq!(no_validity, "CN=x issued by CN=y");
    assert!(out.contains("latency: 42 ms"));
}

#[test]
fn render_http_covers_success_redirect_and_failure() {
    let ok = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: Some(tls(true)),
        protocol: Some("HTTP/2".into()),
        status: Some(200),
        location: Some("https://example.com/login".into()),
        headers: Vec::new(),
        body_bytes: Some(1234),
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: Some(30),
        failure: None,
    };
    let err = HttpObservation {
        destination: "2.2.2.2:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/2".into()),
        status: None,
        location: None,
        headers: Vec::new(),
        body_bytes: None,
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::Http,
            message: "request failed".into(),
            stage: None,
        }),
    };
    let no_status = HttpObservation {
        destination: "3.3.3.3:443".parse().unwrap(),
        host: "example.com".into(),
        method: "HEAD".into(),
        path: "/".into(),
        tls: None,
        protocol: None,
        status: None,
        location: None,
        headers: Vec::new(),
        body_bytes: None,
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: Some(1),
        failure: None,
    };
    let truncated = HttpObservation {
        destination: "4.4.4.4:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: None,
        status: Some(301),
        location: None,
        headers: Vec::new(),
        body_bytes: None,
        body_capped: false,
        body_snippet: None,
        ttfb_ms: None,
        latency_ms: None,
        failure: None,
    };
    let out = render_http(&Style::plain(), &[ok, err, no_status, truncated]);
    assert!(out.contains("example.com"));
    assert!(out.contains("HTTP/2"));
    assert!(out.contains("200"));
    assert!(out.contains("redirect: https://example.com/login"));
    assert!(out.contains("body: 1234 bytes"));
    assert!(
        out.contains("cert : CN=example.com"),
        "http report must show the cert: {out}"
    );
    assert!(
        out.contains("cipher: TLS_AES_128_GCM_SHA256"),
        "http report must show the negotiated cipher: {out}"
    );
    assert!(
        out.contains("covers example.com: yes"),
        "http report must show a covers verdict: {out}"
    );
    assert!(out.contains("request failed"));
    assert!(out.contains("HTTP/2 http"), "failure row must name the protocol: {out}");
    assert!(out.contains("no status"));
    assert!(out.contains("HTTP/1.1"));
    assert!(out.contains("301"));
    assert!(out.contains("body: incomplete"), "stalled body must be visible: {out}");
}

#[test]
fn render_http_labels_a_cleartext_block_http() {
    let plain = HttpObservation {
        destination: "192.0.2.1:80".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: None,
        headers: Vec::new(),
        body_bytes: Some(2),
        body_capped: false,
        body_snippet: Some("ok".into()),
        ttfb_ms: None,
        latency_ms: Some(10),
        failure: None,
    };
    let out = render_http_plain(&Style::plain(), std::slice::from_ref(&plain));
    assert!(
        out.starts_with("HTTP\n"),
        "a cleartext block must be labelled HTTP, not HTTPS: {out}"
    );
    let with_tls = HttpObservation {
        tls: Some(crate::model::TlsObservation {
            destination: "192.0.2.1:443".parse().unwrap(),
            sni: "example.com".into(),
            success: true,
            version: Some("TLSv1.3".into()),
            cipher: Some("AES_256_GCM".into()),
            alpn: Some("h2".into()),
            certificate: None,
            latency_ms: Some(5),
            failure: None,
        }),
        ..plain
    };
    assert!(
        render_http(&Style::plain(), std::slice::from_ref(&with_tls)).starts_with("HTTPS\n"),
        "a TLS block keeps the HTTPS label"
    );
    let failed_tls = HttpObservation {
        tls: None,
        failure: Some(crate::model::ProbeError {
            kind: crate::model::FailureKind::TlsHandshake,
            message: "tls handshake eof".into(),
            stage: None,
        }),
        ..with_tls
    };
    assert!(
        render_http(&Style::plain(), std::slice::from_ref(&failed_tls)).starts_with("HTTPS\n"),
        "a TLS run with a failed handshake must keep the HTTPS label"
    );
}

#[test]
fn render_http_keeps_retained_evidence_on_failed_observation() {
    let failed = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: Some(tls(true)),
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: Some("https://example.com/next".into()),
        headers: vec![("server".into(), "fixture".into())],
        body_bytes: None,
        body_capped: false,
        body_snippet: Some("abc…".into()),
        ttfb_ms: Some(12),
        latency_ms: None,
        failure: Some(ProbeError {
            kind: FailureKind::Http,
            message: "body reset".into(),
            stage: None,
        }),
    };
    let out = render_http(&Style::plain(), &[failed]);
    assert!(out.contains("HTTP/1.1 http (body reset)"), "{out}");
    assert!(out.contains("HTTP/1.1 200"), "retained status missing: {out}");
    assert!(out.contains("redirect: https://example.com/next"), "{out}");
    assert!(out.contains("TLS: TLSv1.3"), "retained TLS missing: {out}");
    assert!(out.contains("cert : CN=example.com"), "retained cert missing: {out}");
    assert!(
        out.contains("covers example.com: yes"),
        "retained coverage missing: {out}"
    );
    assert!(out.contains("server: fixture"), "retained headers missing: {out}");
    assert!(out.contains("body: incomplete"), "incomplete body missing: {out}");
    assert!(out.contains("body content: abc…"), "retained snippet missing: {out}");
    assert!(out.contains("ttfb:    12 ms"), "retained TTFB missing: {out}");
    assert!(
        !out.contains("latency:"),
        "absent success latency should not print a dash on a failed row: {out}"
    );
}

#[test]
fn render_http_shows_body_content_snippet() {
    let ok = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: None,
        headers: Vec::new(),
        body_bytes: Some(2),
        body_capped: false,
        body_snippet: Some("ok".into()),
        ttfb_ms: None,
        latency_ms: Some(10),
        failure: None,
    };
    let out = render_http(&Style::plain(), &[ok]);
    assert!(
        out.contains("body content: ok"),
        "small body snippet must be visible: {out}"
    );

    let truncated = HttpObservation {
        destination: "2.2.2.2:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: None,
        headers: Vec::new(),
        body_bytes: Some(2048),
        body_capped: false,
        body_snippet: Some("xxxx…".into()),
        ttfb_ms: None,
        latency_ms: Some(10),
        failure: None,
    };
    let out = render_http(&Style::plain(), &[truncated]);
    assert!(
        out.contains("body content: xxxx…"),
        "truncated snippet with … must be visible: {out}"
    );
}

#[test]
fn render_http_marks_a_capped_body_as_not_the_true_size() {
    let capped = HttpObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        host: "example.com".into(),
        method: "GET".into(),
        path: "/".into(),
        tls: None,
        protocol: Some("HTTP/1.1".into()),
        status: Some(200),
        location: None,
        headers: Vec::new(),
        body_bytes: Some(1024 * 1024),
        body_capped: true,
        body_snippet: Some("0000…".into()),
        ttfb_ms: None,
        latency_ms: Some(10),
        failure: None,
    };
    let out = render_http(&Style::plain(), std::slice::from_ref(&capped));
    assert!(
        out.contains("body (capped): 1048576 bytes"),
        "capped body must be marked, not presented as the true size: {out}"
    );
    assert!(
        !out.contains("\n    body: 1048576 bytes"),
        "a capped body must not read as `body: N bytes`: {out}"
    );
    let mut complete = capped;
    complete.body_capped = false;
    let out = render_http(&Style::plain(), &[complete]);
    assert!(
        out.contains("\n    body: 1048576 bytes"),
        "an uncapped body at the same count stays the true size: {out}"
    );
}
