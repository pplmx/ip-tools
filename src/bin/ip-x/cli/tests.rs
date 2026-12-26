use super::args::*;
use super::output::csv_field;
use super::parallel::parallel_map;
use super::resolve::*;
use super::*;
use std::net::IpAddr;

#[tokio::test]
#[should_panic(expected = "probe task panicked")]
async fn parallel_map_propagates_task_panics() {
    let _ = parallel_map(vec![1u8], 1, |_| async move { panic!("probe task panicked") }).await;
}

#[tokio::test]
async fn parallel_map_returns_all_values_in_any_order() {
    let mut results = parallel_map(vec![1u8, 2, 3], 2, |n| async move { n * 2 }).await;
    results.sort_unstable();
    assert_eq!(results, vec![2, 4, 6]);
}

#[test]
fn resolver_dedup_preserves_first_seen_order() {
    let values = [
        "https://b.example/dns-query",
        "https://a.example/dns-query",
        "https://b.example/dns-query",
    ]
    .into_iter()
    .map(str::to_string);
    assert_eq!(
        super::resolve::dedup_preserving_order(values),
        vec!["https://b.example/dns-query", "https://a.example/dns-query"]
    );
}

#[tokio::test]
async fn resolve_recognizes_ip_literals_bracketed_or_bare() {
    let short = Duration::from_millis(50);
    let want: Vec<IpAddr> = vec!["::1".parse().unwrap()];
    assert_eq!(
        resolve_target_addresses("[::1]", &[], &[], &[], false, short)
            .await
            .unwrap(),
        want
    );
    assert_eq!(
        resolve_target_addresses("::1", &[], &[], &[], false, short)
            .await
            .unwrap(),
        want
    );
    let v4: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
    assert_eq!(
        resolve_target_addresses("127.0.0.1", &[], &[], &[], false, short)
            .await
            .unwrap(),
        v4
    );
    assert_eq!(
        resolve_target_addresses("[127.0.0.1]", &[], &[], &[], false, short)
            .await
            .unwrap(),
        v4
    );
}

#[test]
fn parse_status_spec_accepts_exact_codes_and_classes() {
    assert_eq!(parse_status_spec("200").unwrap(), StatusSpec::Exact(200));
    assert_eq!(parse_status_spec(" 302 ").unwrap(), StatusSpec::Exact(302));
    assert_eq!(parse_status_spec("2xx").unwrap(), StatusSpec::Class(2));
    assert_eq!(parse_status_spec("5xx").unwrap(), StatusSpec::Class(5));
}

#[test]
fn parse_status_spec_rejects_malformed_specs() {
    for bad in [
        "",
        "20",
        "20x",
        "2X",
        "999",
        "0xx",
        "6xx",
        "two-hundred",
        "-200",
        "200xx",
    ] {
        assert!(parse_status_spec(bad).is_err(), "spec {bad:?} must be rejected");
    }
}

#[test]
fn status_spec_matches_exact_and_class() {
    let exact = StatusSpec::Exact(200);
    assert!(exact.matches(200));
    assert!(!exact.matches(201));
    let class = StatusSpec::Class(2);
    assert!(class.matches(200));
    assert!(class.matches(299));
    assert!(!class.matches(300));
    assert_eq!(exact.describes(), "200");
    assert_eq!(class.describes(), "2xx");
}

#[test]
fn expectation_violation_is_none_when_everything_satisfied() {
    let e = Expectation {
        status: Some(StatusSpec::Class(2)),
        contains: Some("ok".into()),
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    assert!(
        e.violation(&dest, Some(200), Some("ok"), None, false, false, false)
            .is_none()
    );
}

#[test]
fn expectation_violation_names_status_and_body_reasons() {
    let e = Expectation {
        status: Some(StatusSpec::Exact(200)),
        contains: Some("ready".into()),
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let reason = e
        .violation(&dest, Some(503), Some("ok"), None, false, false, false)
        .unwrap();
    assert!(
        reason.contains("status 503 (expected 200)") && reason.contains("body missing \"ready\""),
        "both reasons must be named: {reason}"
    );
    assert!(reason.starts_with("192.0.2.1:443:"));
}

#[test]
fn expectation_violation_treats_failed_probe_as_violation() {
    let e = Expectation {
        status: Some(StatusSpec::Class(2)),
        contains: None,
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let reason = e.violation(&dest, None, None, None, true, false, false).unwrap();
    assert!(reason.contains("failed to complete"), "{reason}");
    let reason = e
        .violation(&dest, Some(200), Some("ok"), Some(2), true, true, false)
        .unwrap();
    assert!(reason.contains("local I/O error"), "{reason}");
}

#[test]
fn expectation_violation_with_no_expected_status_only_checks_needle() {
    let e = Expectation {
        status: None,
        contains: Some("ok".into()),
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    assert!(
        e.violation(&dest, Some(503), Some("it is ok"), None, false, false, false)
            .is_none()
    );
    let reason = e
        .violation(&dest, Some(200), Some("nope"), None, false, false, false)
        .unwrap();
    assert!(reason.contains("body missing \"ok\""), "{reason}");
}

#[test]
fn expectation_violation_reports_no_status_observed() {
    let e = Expectation {
        status: Some(StatusSpec::Exact(200)),
        contains: None,
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let reason = e.violation(&dest, None, None, None, false, false, false).unwrap();
    assert!(reason.contains("no status observed (expected 200)"), "{reason}");
}

#[test]
fn expectation_missing_needle_names_when_the_body_was_larger_than_the_snippet() {
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let e = Expectation {
        status: None,
        contains: Some("needle".into()),
    };
    let reason = e
        .violation(&dest, Some(200), Some("small"), Some(5), false, false, false)
        .unwrap();
    assert!(reason.contains("body missing \"needle\""), "{reason}");
    assert!(!reason.contains("beyond the 1 KiB snippet"), "{reason}");

    let reason = e
        .violation(&dest, Some(200), Some("prefix"), Some(2048), false, false, false)
        .unwrap();
    assert!(
        reason.contains("the needle may lie beyond the captured body snippet"),
        "a body past the snippet cap must not claim the needle is truly absent: {reason}"
    );
    let reason = e
        .violation(&dest, Some(200), Some("prefix…"), Some(512), false, false, true)
        .unwrap();
    assert!(
        reason.contains("the needle may lie beyond the captured body snippet"),
        "a small capped snippet must carry the caveat: {reason}"
    );
    let reason = e.violation(&dest, Some(200), None, None, false, false, false).unwrap();
    assert!(!reason.contains("beyond the captured body snippet"), "{reason}");
}

#[test]
fn host_header_override_must_be_a_valid_authority() {
    for good in [
        "example.com",
        "example.com:8443",
        "1.2.3.4",
        "[::1]",
        "[::1]:8443",
        "::1",
    ] {
        let headers = vec![("host".to_string(), good.to_string())];
        assert!(
            validate_host_header(&headers).is_ok(),
            "{good:?} should be accepted as a host override"
        );
    }
    for bad in [
        "",
        "bad host",
        "example.com/path",
        "example.com:notaport",
        "example.com:+443",
        "example.com?x",
        "user@example.com",
        "[example.com]",
        "[::1]:+443",
    ] {
        let headers = vec![("host".to_string(), bad.to_string())];
        assert!(
            validate_host_header(&headers).is_err(),
            "{bad:?} should be rejected as a host override"
        );
    }
    assert!(validate_host_header(&[("accept".into(), "*/*".into())]).is_ok());
    let duplicate = vec![
        ("Host".to_string(), "good.example".to_string()),
        ("host".to_string(), "bad host".to_string()),
    ];
    let err = validate_host_header(&duplicate).expect_err("duplicate Host headers must be rejected");
    assert!(err.contains("multiple 'host' headers"), "{err}");
}

#[test]
fn endpoint_validation_rejects_empty_whitespace_and_control_input() {
    assert!(doh_arg_value("https://1.1.1.1/dns-query").is_ok());
    assert!(dot_arg_value("[::1]:853").is_ok());
    for bad in ["", "https://1.1.1.1/a b", "1.1.1.1\n:853", "https://1.1.1.1/\x1b[31m"] {
        assert!(doh_arg_value(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
        assert!(dot_arg_value(bad).is_err(), "DoT endpoint {bad:?} must be rejected");
    }
}

#[test]
fn resolver_option_parsers_reject_malformed_syntax() {
    assert!(doh_arg_value("https://1.1.1.1:+443/dns-query").is_err());
    assert!(dot_arg_value("1.1.1.1:+853").is_err());
    assert!(status_spec_arg("+200").is_err());
    assert!(nonzero_u64(&(MAX_TIMEOUT_MS + 1).to_string()).is_err());
    assert!(nonzero_u64(&MAX_TIMEOUT_MS.to_string()).is_ok());
    assert!(doh_arg_value("https://1.1.1.1/dns-query").is_ok());
    assert!(doh_arg_value("https://[::1]:8443/dns-query?x=1").is_ok());
    assert!(doh_arg_value("https://doh.example").is_ok());
    assert!(doh_arg_value("https://[doh.example]/dns-query").is_err());
    assert!(doh_arg_value("https://user@doh.example/dns-query").is_err());
    assert!(dot_arg_value("dns.example/path:853").is_err());
    assert!(dot_arg_value("user@dns.example").is_err());
    assert!(doh_arg_value("https://dns.example/dns-query").is_ok());
    assert!(server_arg_value("1.1.1.1:0").is_err());
    assert!(server_arg_value("[::1]:0").is_err());
    assert!(server_arg_value("1.1.1.1:53").is_ok());
    assert!(server_arg_value("1.1.1.1").is_ok());
    for bad in [
        "not-a-url",
        "http://doh.example/dns-query",
        "https://::1/dns-query",
        "https://host:bad/",
    ] {
        assert!(doh_arg_value(bad).is_err(), "DoH endpoint {bad:?} must be rejected");
    }
    assert!(dot_arg_value("1.1.1.1").is_ok());
    assert!(dot_arg_value("[::1]:853").is_ok());
    assert!(dot_arg_value("dns.example:853").is_ok());
    for bad in ["1.1.1.1:notaport", "::1", "[::1", "host:70000"] {
        assert!(dot_arg_value(bad).is_err(), "DoT endpoint {bad:?} must be rejected");
    }
    assert!(server_arg_value("1.1.1.1").is_ok());
    assert!(server_arg_value("[::1]:53").is_ok());
    assert!(server_arg_value("[::1]").is_ok());
    assert!(server_arg_value("not-a-server").is_err());
    assert!(status_spec_arg("2xx").is_ok());
    assert!(status_spec_arg("999").is_err());
    assert!(rate_spec_arg("97%").is_ok());
    assert!(rate_spec_arg("0").is_err());
    assert!(record_type_arg("ptr").is_ok());
    assert!(record_type_arg("BOGUS").is_err());
}

#[test]
fn header_line_validation_rejects_malformed_names_and_values() {
    assert_eq!(
        parse_header_line("authorization: Bearer abc").unwrap(),
        ("authorization".into(), "Bearer abc".into())
    );
    assert_eq!(
        parse_header_line("x-api-key:v").unwrap(),
        ("x-api-key".into(), "v".into())
    );
    assert!(parse_header_line("foo bar: baz").unwrap_err().contains("HTTP token"));
    assert!(parse_header_line(": v").unwrap_err().contains("HTTP token"));
    let name_control = parse_header_line("bad\nname: v").unwrap_err();
    assert!(
        name_control.contains("name contains a control character"),
        "the error must name the offending side: {name_control}"
    );
    let value_control = parse_header_line("x: a\nb").unwrap_err();
    assert!(
        value_control.contains("value contains a control character"),
        "the error must name the offending side: {value_control}"
    );
    assert!(parse_header_line("x: a\n").unwrap_err().contains("control character"));
    assert!(
        parse_header_line("x: a\x7fb")
            .unwrap_err()
            .contains("control character")
    );
    let err = parse_header_line("x: café").unwrap_err();
    assert!(err.contains("ASCII"), "non-ASCII header must fail clearly: {err}");
    assert_eq!(parse_header_line("x: a\tb").unwrap(), ("x".into(), "a\tb".into()));

    let mut headers = Vec::new();
    let err = push_header_lines(&mut headers, "x: a\x0b\n", "file").unwrap_err();
    assert!(
        err.contains("control character"),
        "file lines must reject trailing VT: {err}"
    );
}

#[test]
fn ipv6_port_hint_fires_only_on_the_bracket_mistake() {
    assert!(ipv6_port_hint("2001:db8::1:443").is_none());
    assert!(ipv6_port_hint("2001:db8::1:2").is_none());
    let h = ipv6_port_hint("2001:db8:1:2:3:4:5:6:443").expect("typo should get a hint");
    assert!(h.contains("[2001:db8:1:2:3:4:5:6]:443"), "{h}");
    assert!(ipv6_port_hint("2001:db8::1").is_none());
    assert!(ipv6_port_hint("::1").is_none());
    assert!(ipv6_port_hint("2001:db8::443").is_none());
    assert!(ipv6_port_hint("[2001:db8::1]:443").is_none());
    assert!(ipv6_port_hint("1.2.3.4:443").is_none());
    assert!(ipv6_port_hint("example.com:443").is_none());
}

#[test]
fn validate_sni_accepts_hostnames_and_ip_literals() {
    for good in ["example.com", "localhost", "127.0.0.1", "[::1]"] {
        assert!(validate_sni(good).is_ok(), "{good:?} should be accepted");
    }
    for bad in ["", "bad name", "https://example.com", "user@example.com", "[]"] {
        assert!(validate_sni(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn http_path_token_rejects_fragments_and_invalid_uri_characters() {
    assert_eq!(http_path_token("/healthz?probe=1").unwrap(), "/healthz?probe=1");
    let fragment = http_path_token("/page#section").unwrap_err();
    assert!(fragment.contains("fragment"), "{fragment}");
    assert!(
        http_path_token("/a<b>").is_err(),
        "invalid URI characters must fail at argument parse"
    );
}

#[test]
fn csv_field_quotes_and_doubles_embedded_quotes() {
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(csv_field("plain"), "plain");
}

#[test]
fn expectation_violation_escapes_hostile_body_snippet() {
    let expectation = Expectation {
        status: None,
        contains: Some("needle".into()),
    };
    let dest: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let reason = expectation
        .violation(
            &dest,
            Some(200),
            Some("\x1b[31mred\nline"),
            Some(16),
            false,
            false,
            false,
        )
        .expect("violation");
    assert!(reason.contains("\\x1b"), "ESC must be escaped: {reason:?}");
    assert!(reason.contains("\\n"), "newline must be escaped: {reason:?}");
    assert!(
        !reason.contains('\x1b') && !reason.contains('\n'),
        "raw controls leaked: {reason:?}"
    );
}

#[test]
fn csv_field_neutralizes_spreadsheet_formula_cells() {
    assert_eq!(csv_field("=SUM(A1)"), "'=SUM(A1)");
    assert_eq!(csv_field("+1+1"), "'+1+1");
    assert_eq!(csv_field("-2+3"), "'-2+3");
    assert_eq!(csv_field("@cmd"), "'@cmd");
    assert_eq!(csv_field("a-b"), "a-b");
}

#[test]
fn csv_field_escapes_non_line_control_characters() {
    assert_eq!(csv_field("before\x1b[31mred"), "before\\x1b[31mred");
    assert_eq!(csv_field("a\tb"), "a\\tb");
    assert_eq!(csv_field("nul\0byte"), "nul\\x00byte");
    assert_eq!(csv_field("c1\u{85}"), "c1\\x85");
}

#[test]
fn csv_field_quotes_a_bare_carriage_return() {
    assert_eq!(csv_field("only\rreturn"), "\"only\rreturn\"");
    assert_eq!(csv_field("line1\r\nline2"), "\"line1\r\nline2\"");
    assert_eq!(csv_field("no-cr"), "no-cr");
}
