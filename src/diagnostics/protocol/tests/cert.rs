use super::*;

fn tls_with_cert(not_after: &str) -> TlsObservation {
    TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: Some("AES_256_GCM".into()),
        alpn: Some("h2".into()),
        certificate: Some(crate::model::CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: Some(not_after.into()),
            sans: Vec::new(),
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: Some(7),
        failure: None,
    }
}

fn tls_with_bounds(not_before: &str, not_after: &str) -> TlsObservation {
    TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: Some("AES_256_GCM".into()),
        alpn: Some("h2".into()),
        certificate: Some(crate::model::CertificateSummary {
            subject: "CN=example.com".into(),
            issuer: "CN=CA".into(),
            not_before_utc: Some(not_before.into()),
            not_after_utc: Some(not_after.into()),
            sans: Vec::new(),
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: Some(7),
        failure: None,
    }
}

#[test]
fn certificate_lifetime_raises_expired_and_expiring() {
    let expired = [tls_with_cert(&crate::time::rfc3339_days_from_now(-5))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&expired, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("expired verdict");
    assert_eq!(d.severity, Severity::Medium);
    assert_eq!(d.confidence, Confidence::High);
    assert!(d.summary.contains("expired"), "summary names expiry: {}", d.summary);

    let near = [tls_with_cert(&crate::time::rfc3339_days_from_now(5))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&near, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("near verdict");
    assert_eq!(d.severity, Severity::Low);
    assert!(d.summary.contains("expires in"), "summary names expiry: {}", d.summary);

    let today = [tls_with_cert(&crate::time::rfc3339_days_from_now(0))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&today, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("today verdict");
    assert!(
        d.summary.contains("expires today"),
        "today phrased clearly: {}",
        d.summary
    );
    assert!(
        !d.summary.contains("0 day"),
        "no awkward '0 day(s)' phrasing: {}",
        d.summary
    );
    assert!(d.evidence.first().is_some_and(|e| e.detail.contains("today")));

    let far = [tls_with_cert(&crate::time::rfc3339_days_from_now(400))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&far, &[], &[]), &mut out);
    assert!(out.is_empty(), "far expiry must not raise a verdict: {out:?}");
}

#[test]
fn certificate_expired_earlier_today_reads_expired_not_expires_today() {
    let obs = [tls_with_cert(&crate::time::rfc3339_relative(-3600))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&obs, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("expired verdict");
    assert!(d.summary.contains("expired"), "summary reads expired: {}", d.summary);
    assert_eq!(d.severity, Severity::Medium);
    assert_eq!(d.confidence, Confidence::High);
    assert!(
        !d.summary.contains("expires today"),
        "an already-passed notAfter must not be phrased as future: {}",
        d.summary
    );
}

#[test]
fn certificate_lifetime_deduped_per_observation() {
    let mut a = tls_with_cert(&crate::time::rfc3339_days_from_now(5));
    let b = tls_with_cert(&crate::time::rfc3339_days_from_now(5));
    a.destination = "2.2.2.2:443".parse().unwrap();
    let obs = [a, b];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&obs, &[], &[]), &mut out);
    let n = out
        .iter()
        .filter(|d| d.category == DiagnosticCategory::Certificate)
        .count();
    assert_eq!(n, 1, "one expiring cert must yield one verdict: {out:?}");
}

#[test]
fn certificate_lifetime_raises_not_yet_valid() {
    let not_yet = [tls_with_bounds(
        &crate::time::rfc3339_days_from_now(10),
        &crate::time::rfc3339_days_from_now(400),
    )];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&not_yet, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("not-yet-valid verdict");
    assert_eq!(d.severity, Severity::Medium);
    assert_eq!(d.confidence, Confidence::Medium);
    assert!(
        d.summary.contains("not yet valid"),
        "summary names the not-yet-valid state: {}",
        d.summary
    );

    let started = [tls_with_bounds(
        &crate::time::rfc3339_days_from_now(-100),
        &crate::time::rfc3339_days_from_now(400),
    )];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&started, &[], &[]), &mut out);
    assert!(
        !out.iter().any(|d| d.summary.contains("not yet valid")),
        "past notBefore must not raise not-yet-valid: {out:?}"
    );
}

#[test]
fn certificate_not_yet_valid_catches_a_later_today_window() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs();
    let secs_today = now % 86_400;
    if secs_today >= 86_399 {
        return; // no later second remains in today's UTC day
    }
    let offset = i64::try_from(86_400 - secs_today - 1).expect("offset fits i64");
    let not_before = crate::time::rfc3339_relative(offset);
    let obs = [tls_with_bounds(&not_before, &crate::time::rfc3339_days_from_now(400))];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&obs, &[], &[]), &mut out);
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("later-today notBefore verdict");
    assert_eq!(d.rule, "certificate_not_yet_valid");
    assert!(d.summary.contains("later today"), "summary: {}", d.summary);
    assert!(
        d.evidence.iter().any(|e| e.detail.contains(&not_before)),
        "evidence must name notBefore {not_before}: {d:?}"
    );

    let past = [tls_with_bounds(
        &crate::time::rfc3339_relative(-3600),
        &crate::time::rfc3339_days_from_now(400),
    )];
    let mut out = Vec::new();
    certificate_lifetime_rules(&input(&past, &[], &[]), &mut out);
    assert!(
        !out.iter().any(|d| d.rule == "certificate_not_yet_valid"),
        "an already-past notBefore must not fire: {out:?}"
    );
}

#[test]
fn certificate_coverage_raises_wrong_host_wildcard_and_ip_mismatch() {
    let cert_with_sans = |sans: Vec<String>| TlsObservation {
        destination: "1.1.1.1:443".parse().unwrap(),
        sni: "example.com".into(),
        success: true,
        version: Some("TLSv1.3".into()),
        cipher: Some("AES_256_GCM".into()),
        alpn: Some("h2".into()),
        certificate: Some(crate::model::CertificateSummary {
            subject: "CN=other.invalid".into(),
            issuer: "CN=CA".into(),
            not_before_utc: None,
            not_after_utc: Some(crate::time::rfc3339_days_from_now(400)),
            sans,
            ip_sans: Vec::new(),
            serial_number: None,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_bits: None,
        }),
        latency_ms: Some(7),
        failure: None,
    };

    let mut out = Vec::new();
    certificate_coverage_rules(
        &input(&[cert_with_sans(vec!["other.invalid".into()])], &[], &[]),
        &mut out,
    );
    let d = out
        .iter()
        .find(|d| d.category == DiagnosticCategory::Certificate)
        .expect("wrong-host verdict");
    assert_eq!(d.severity, Severity::Medium);
    assert!(d.summary.contains("does not cover"), "summary: {}", d.summary);

    let mut out = Vec::new();
    certificate_coverage_rules(
        &input(&[cert_with_sans(vec!["*.other.invalid".into()])], &[], &[]),
        &mut out,
    );
    assert!(
        out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
        "wrong-apex wildcard mismatch must raise: {out:?}"
    );

    let mut out = Vec::new();
    certificate_coverage_rules(
        &input(
            &[cert_with_sans(vec!["example.com".into(), "*.example.com".into()])],
            &[],
            &[],
        ),
        &mut out,
    );
    assert!(
        out.iter().all(|d| d.category != DiagnosticCategory::Certificate),
        "covering cert must not raise: {out:?}"
    );

    let mut out = Vec::new();
    certificate_coverage_rules(&input(&[cert_with_sans(Vec::new())], &[], &[]), &mut out);
    assert!(
        out.iter().any(|d| d.category == DiagnosticCategory::Certificate),
        "cert with no SANs must be flagged: {out:?}"
    );
}
