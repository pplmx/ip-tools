use super::*;

#[test]
fn protocol_versions_select_the_requested_single_version() {
    let auto = protocol_versions(TlsProtocol::Auto);
    assert!(auto.iter().any(|v| v.version == rustls::ProtocolVersion::TLSv1_3));
    assert!(auto.iter().any(|v| v.version == rustls::ProtocolVersion::TLSv1_2));

    let v13 = protocol_versions(TlsProtocol::Tls13);
    assert_eq!(v13.len(), 1);
    assert_eq!(v13[0].version, rustls::ProtocolVersion::TLSv1_3);

    let v12 = protocol_versions(TlsProtocol::Tls12);
    assert_eq!(v12.len(), 1);
    assert_eq!(v12[0].version, rustls::ProtocolVersion::TLSv1_2);
}

#[test]
fn formats_epoch_as_utc() {
    assert_eq!(format_utc(946_782_245).as_deref(), Some("2000-01-02T03:04:05Z"));
    assert!(format_utc(1_785_500_000).is_some());
    assert_eq!(format_utc(-1), None);
}

#[tokio::test]
async fn invalid_sni_is_rejected_without_opening_a_tcp_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
    listener.set_nonblocking(true).expect("nonblocking listener");
    let addr = listener.local_addr().expect("listener addr");
    let options = TlsProbeOptions::new("not a host name", Duration::from_secs(2)).trust(TlsTrust::Insecure);
    let obs = probe_with_options(addr, options).await;
    assert!(!obs.success, "invalid SNI must fail: {obs:?}");
    assert_eq!(
        obs.failure.as_ref().map(|e| e.kind),
        Some(FailureKind::Protocol),
        "invalid SNI is a protocol/caller error: {obs:?}"
    );
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("invalid SNI must not open a TCP connection, got {other:?}"),
    }
}

#[test]
fn tls_server_certificate_alerts_are_classified_as_certificate_failures() {
    for alert in [
        rustls::AlertDescription::BadCertificate,
        rustls::AlertDescription::UnsupportedCertificate,
        rustls::AlertDescription::CertificateRevoked,
        rustls::AlertDescription::CertificateExpired,
        rustls::AlertDescription::CertificateUnknown,
        rustls::AlertDescription::UnknownCA,
        rustls::AlertDescription::BadCertificateStatusResponse,
        rustls::AlertDescription::BadCertificateHashValue,
        rustls::AlertDescription::CertificateRequired,
    ] {
        let err = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::AlertReceived(alert));
        assert_eq!(
            classify_tls_error(&err),
            FailureKind::Certificate,
            "certificate alert {alert:?} must classify as Certificate"
        );
    }
    for alert in [
        rustls::AlertDescription::HandshakeFailure,
        rustls::AlertDescription::NoCertificate,
        rustls::AlertDescription::ProtocolVersion,
    ] {
        let err = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::AlertReceived(alert));
        assert_eq!(
            classify_tls_error(&err),
            FailureKind::TlsHandshake,
            "non-certificate alert {alert:?} must classify as TlsHandshake"
        );
    }
}

#[test]
fn plaintext_hint_fires_only_on_a_non_tls_record_parse_failure() {
    assert!(plaintext_hint("received corrupt message of type InvalidContentType", "localhost").is_some());
    assert!(plaintext_hint("received corrupt message of type Unknown", "localhost").is_some());
    assert!(
        plaintext_hint("received fatal alert: UnknownCa", "localhost").is_none(),
        "a TLS alert is not a cleartext answer"
    );
    assert!(
        plaintext_hint("certificate verify failed", "localhost").is_none(),
        "a verification failure is a different mistake"
    );
    let hint = plaintext_hint("received corrupt message", "vhost.example").unwrap();
    assert!(hint.contains("cleartext") && hint.contains("--plain"), "{hint}");
    assert!(hint.contains("vhost.example"), "{hint}");
}

#[test]
fn certificate_san_extraction_only_keeps_dns_and_ip_names() {
    use x509_parser::extensions::GeneralName;
    assert_eq!(
        general_name_string(&GeneralName::DNSName("example.com")),
        Some("example.com".into())
    );
    assert_eq!(
        general_name_string(&GeneralName::IPAddress(&[127, 0, 0, 1])),
        Some("127.0.0.1".into())
    );
    assert_eq!(general_name_string(&GeneralName::URI("example.com")), None);
    assert_eq!(general_name_string(&GeneralName::RFC822Name("example.com")), None);
    assert_eq!(general_name_string(&GeneralName::IPAddress(&[127, 0, 0])), None);
}

#[test]
fn certificate_algorithm_names_cover_common_and_unknown_oids() {
    assert_eq!(
        signature_algorithm_name("1.2.840.113549.1.1.11"),
        "sha256WithRSAEncryption"
    );
    assert_eq!(signature_algorithm_name("1.2.840.10045.4.3.4"), "ecdsa-with-SHA512");
    assert_eq!(signature_algorithm_name("1.3.101.112"), "Ed25519");
    assert_eq!(signature_algorithm_name("1.2.3.4"), "1.2.3.4");
    assert_eq!(public_key_algorithm_name("1.2.840.113549.1.1.1"), "RSA");
    assert_eq!(public_key_algorithm_name("1.2.840.10045.2.1"), "ECDSA");
    assert_eq!(public_key_algorithm_name("1.3.101.112"), "Ed25519");
    assert_eq!(public_key_algorithm_name("1.2.3.4"), "1.2.3.4");
}

#[cfg(feature = "test-server")]
#[test]
fn cert_summary_extracts_serial_signature_and_key_metadata() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("generate certificate");
    let der = rustls_pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let summary = cert_summary(&der).expect("parse generated certificate");
    assert!(
        summary.serial_number.as_deref().is_some_and(|s| !s.is_empty()),
        "serial number missing: {summary:?}"
    );
    assert_eq!(summary.signature_algorithm.as_deref(), Some("ecdsa-with-SHA384"));
    assert_eq!(summary.public_key_algorithm.as_deref(), Some("ECDSA"));
    assert_eq!(summary.public_key_bits, Some(384));
    let json = serde_json::to_value(&summary).expect("serialize certificate summary");
    assert_eq!(json["signature_algorithm"], "ecdsa-with-SHA384");
    assert_eq!(json["public_key_algorithm"], "ECDSA");
    assert_eq!(json["public_key_bits"], 384);
    assert!(json["serial_number"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn default_verifier_and_insecure_configs_are_cached() {
    let (Some(a), Some(b)) = (default_server_verifier(), default_server_verifier()) else {
        panic!("system trust store must build a verifier in this environment");
    };
    assert!(Arc::ptr_eq(&a, &b));
    let plain = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
    let plain_again = insecure_client_config(ALPN_HTTP1, TlsProtocol::Auto);
    assert!(Arc::ptr_eq(&plain, &plain_again));
}
