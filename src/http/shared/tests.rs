use super::{
    BodyCollector, authority_has_explicit_port, collect_response_headers, parse_content_length, push_bounded_body,
    response_has_no_body, uri_authority, uri_authority_at, validate_h2_h3_request_headers, validate_probe_inputs,
    validate_request_authority, validate_request_target, validate_response_content_length, wire_authority, wire_host,
};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_TEST_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn response_body_absence_is_shared_across_protocols() {
    assert!(response_has_no_body("HEAD", 200));
    assert!(!response_has_no_body("head", 200));
    assert!(response_has_no_body("GET", 204));
    assert!(response_has_no_body("GET", 205));
    assert!(response_has_no_body("GET", 304));
    assert!(!response_has_no_body("GET", 200));
}

#[test]
fn wire_host_strips_brackets_only() {
    assert_eq!(wire_host("[::1]"), "::1");
    assert_eq!(wire_host("[2001:db8::1]"), "2001:db8::1");
    assert_eq!(wire_host("::1"), "::1");
    assert_eq!(wire_host("[::1"), "[::1");
    assert_eq!(wire_host("[[::1]]"), "[::1]");
    assert_eq!(wire_host("vhost.example"), "vhost.example");
    assert_eq!(wire_host("1.2.3.4"), "1.2.3.4");
}

#[test]
fn uri_authority_rebrackets_a_bare_ipv6_literal() {
    assert_eq!(uri_authority("[::1]"), "[::1]");
    assert_eq!(uri_authority("::1"), "[::1]");
    assert_eq!(uri_authority("vhost.example"), "vhost.example");
    assert_eq!(uri_authority("1.2.3.4"), "1.2.3.4");
}

#[test]
fn wire_authority_appends_only_a_non_default_port() {
    assert_eq!(wire_authority("example.com", 443, true), "example.com");
    assert_eq!(wire_authority("example.com", 80, false), "example.com");
    assert_eq!(wire_authority("example.com", 8080, true), "example.com:8080");
    assert_eq!(wire_authority("example.com", 8080, false), "example.com:8080");
    assert_eq!(wire_authority("example.com", 443, false), "example.com:443");
    assert_eq!(wire_authority("example.com", 80, true), "example.com:80");
    assert_eq!(wire_authority("1.2.3.4", 443, true), "1.2.3.4");
    assert_eq!(wire_authority("1.2.3.4", 8443, true), "1.2.3.4:8443");
    assert_eq!(wire_authority("[2001:db8::1]", 8443, true), "[2001:db8::1]:8443");
    assert_eq!(wire_authority("[::1]", 443, true), "[::1]");
    assert_eq!(wire_authority("[::1]", 8443, true), "[::1]:8443");
    assert_eq!(wire_authority("2001:db8::1", 443, true), "[2001:db8::1]");
    assert_eq!(wire_authority("vhost.example:8443", 8443, true), "vhost.example:8443");
    assert_eq!(wire_authority("vhost.example:8443", 80, false), "vhost.example:8443");
    assert_eq!(wire_authority("[::1]:8443", 443, true), "[::1]:8443");
    assert!(!authority_has_explicit_port("2001:db8::1"));
    assert!(authority_has_explicit_port("vhost.example:8443"));
    assert!(authority_has_explicit_port("[::1]:8443"));
    assert!(!authority_has_explicit_port("[::1]"));
    assert!(!authority_has_explicit_port("vhost.example:+8443"));
    assert!(!authority_has_explicit_port("[::1]:+8443"));
    assert_eq!(wire_authority("example.com", 0, true), "example.com");
}

#[test]
fn uri_authority_at_appends_only_a_non_443_port() {
    assert_eq!(uri_authority_at("example.com", 443), "example.com");
    assert_eq!(uri_authority_at("example.com", 8080), "example.com:8080");
    assert_eq!(uri_authority_at("::1", 443), "[::1]");
    assert_eq!(uri_authority_at("::1", 8443), "[::1]:8443");
    assert_eq!(uri_authority_at("[::1]", 8443), "[::1]:8443");
    assert_eq!(uri_authority_at("1.2.3.4", 8443), "1.2.3.4:8443");
    assert_eq!(uri_authority_at("vhost.example:8443", 8443), "vhost.example:8443");
    assert_eq!(uri_authority_at("vhost.example:8443", 80), "vhost.example:8443");
    assert_eq!(uri_authority_at("[2001:db8::1]:8443", 8080), "[2001:db8::1]:8443");
}

#[test]
fn cap_truncates_a_oversized_chunk_to_the_remaining_budget() {
    let mut snippet = Vec::new();
    let mut read = 0u64;
    let status = push_bounded_body(&mut snippet, None, &mut read, 5, b"abcdefghij");
    assert_eq!(read, 5, "only the cap budget is consumed");
    assert_eq!(snippet, b"abcde");
    assert!(status.cap_reached, "reaching the cap must flag the end");
    assert!(status.overflowed, "the chunk itself carried bytes beyond the cap");
}

#[test]
fn zero_cap_reads_nothing_but_is_immediately_capped() {
    let mut snippet = Vec::new();
    let mut read = 0u64;
    let status = push_bounded_body(&mut snippet, None, &mut read, 0, b"hello");
    assert_eq!(read, 0);
    assert_eq!(snippet, Vec::<u8>::new());
    assert!(status.cap_reached);
    assert!(status.overflowed, "any non-empty body exceeds a zero cap");
}

#[test]
fn accumulation_stops_exactly_at_the_cap_across_chunks() {
    let mut snippet = Vec::new();
    let mut read = 0u64;
    let first = push_bounded_body(&mut snippet, None, &mut read, 10, b"abcdef");
    assert!(!first.cap_reached && !first.overflowed);
    let second = push_bounded_body(&mut snippet, None, &mut read, 10, b"ghij");
    assert!(
        second.cap_reached && !second.overflowed,
        "a chunk landing exactly on the cap is not itself evidence of truncation"
    );
    assert_eq!(read, 10);
    assert_eq!(snippet, b"abcdefghij");

    let third = push_bounded_body(&mut snippet, None, &mut read, 10, b"xxxx");
    assert!(third.cap_reached && third.overflowed);
    assert_eq!(read, 10);
    assert_eq!(snippet, b"abcdefghij");
}

#[test]
fn header_cap_is_applied_after_filtering() {
    let mut map = hyper::HeaderMap::new();
    map.insert("location", hyper::header::HeaderValue::from_static("/moved"));
    for i in 0..24 {
        let name = hyper::header::HeaderName::from_bytes(format!("x-hdr-{i}").as_bytes()).expect("valid header name");
        map.append(name, hyper::header::HeaderValue::from_static("v"));
    }
    let collected = collect_response_headers(&map);
    assert_eq!(collected.len(), 24, "all 24 valid headers survive the filter-first cap");
    assert!(
        collected.iter().all(|(n, _)| !n.eq_ignore_ascii_case("location")),
        "Location must be excluded before the cap: {collected:?}"
    );
    assert_eq!(collected[0].0, "x-hdr-0", "iteration order preserved: {collected:?}");
}

#[test]
fn validate_probe_inputs_rejects_duplicate_host_headers() {
    let err = validate_probe_inputs(
        "GET",
        "/",
        &[("Host", "one.example"), ("host", "two.example")],
        None,
        1024,
    )
    .expect_err("duplicate Host headers must be rejected");
    assert!(err.contains("multiple 'host' headers"), "{err}");
    assert!(
        validate_probe_inputs("GET", "/", &[("host", "one.example")], None, 1024).is_ok(),
        "a single valid Host header must remain accepted"
    );
}

#[test]
fn h2_h3_request_header_validation_rejects_connection_specific_fields() {
    assert!(validate_h2_h3_request_headers::<&str, &str>(&[]).is_ok());
    assert!(validate_h2_h3_request_headers(&[("x-custom", "1")]).is_ok());
    assert!(validate_h2_h3_request_headers(&[("te", "trailers")]).is_ok());
    for (name, value) in [
        ("connection", "close"),
        ("proxy-connection", "keep-alive"),
        ("keep-alive", "timeout=5"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "websocket"),
    ] {
        assert!(
            validate_h2_h3_request_headers(&[(name, value)]).is_err(),
            "{name}: {value} must be rejected"
        );
    }
    assert!(validate_h2_h3_request_headers(&[("te", "gzip")]).is_err());
}

#[test]
fn response_headers_keep_valid_utf8_and_skip_invalid_bytes() {
    let mut map = hyper::HeaderMap::new();
    map.insert(
        "x-note",
        hyper::header::HeaderValue::from_bytes("café".as_bytes()).expect("valid UTF-8 header"),
    );
    map.insert(
        "x-bad",
        hyper::header::HeaderValue::from_bytes(&[0xff, 0xfe]).expect("obs-text header"),
    );
    map.insert("location", hyper::header::HeaderValue::from_static("/next"));
    let headers = collect_response_headers(&map);
    assert_eq!(headers, vec![("x-note".to_string(), "café".to_string())]);
}

#[test]
fn content_length_accepts_identical_duplicates_and_rejects_non_decimal_lists() {
    let mut headers = hyper::HeaderMap::new();
    assert_eq!(parse_content_length(&headers), Ok(None));
    headers.append(
        hyper::header::CONTENT_LENGTH,
        hyper::header::HeaderValue::from_static("10"),
    );
    assert_eq!(parse_content_length(&headers), Ok(Some(10)));
    headers.append(
        hyper::header::CONTENT_LENGTH,
        hyper::header::HeaderValue::from_static("10"),
    );
    assert_eq!(parse_content_length(&headers), Ok(Some(10)));
    headers.append(
        hyper::header::CONTENT_LENGTH,
        hyper::header::HeaderValue::from_static("11"),
    );
    assert!(parse_content_length(&headers).is_err());

    for bad in ["", " 10 ", "5, 5", "-1", "+1", "1x", "1 2", "5,,5"] {
        let mut map = hyper::HeaderMap::new();
        map.insert(
            hyper::header::CONTENT_LENGTH,
            hyper::header::HeaderValue::from_str(bad).expect("header value"),
        );
        assert!(parse_content_length(&map).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn response_content_length_validation_rejects_nonzero_bodyless_responses() {
    assert!(validate_response_content_length(200, Some(10)).is_ok());
    assert!(validate_response_content_length(204, None).is_ok());
    assert!(validate_response_content_length(204, Some(0)).is_ok());
    assert!(validate_response_content_length(205, Some(0)).is_ok());
    assert!(validate_response_content_length(304, Some(10)).is_ok());
    assert!(validate_response_content_length(204, Some(1)).is_err());
    assert!(validate_response_content_length(205, Some(1)).is_err());
}

#[test]
fn body_output_rejects_existing_directories_and_special_files() {
    let dir = std::env::temp_dir().join(format!(
        "ip-x-output-safety-{}-{}",
        std::process::id(),
        TEMP_TEST_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    assert!(super::preflight_body_output(&dir).is_err());
    assert!(super::write_body_to_file(&dir, b"x").is_err());
    let regular = dir.join("result.bin");
    super::preflight_body_output(&regular).expect("missing regular path is allowed");
    super::write_body_to_file(&regular, b"ok").expect("new regular file write");
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"untouched").expect("seed victim");
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&victim, &link).expect("create symlink");
        assert!(super::preflight_body_output(&link).is_err(), "symlink must be rejected");
        assert!(super::write_body_to_file(&link, b"overwrite").is_err());
        assert_eq!(std::fs::read(&victim).expect("read victim"), b"untouched");
        assert!(
            super::preflight_body_output(std::path::Path::new("/dev/null")).is_err(),
            "character devices must be rejected"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn request_target_validation_rejects_authority_rewriting_paths() {
    assert!(validate_request_target("GET", "/").is_ok());
    assert!(validate_request_target("CUSTOM", "/a?b=c").is_ok());
    for (method, path) in [
        ("GET", "healthz"),
        ("GET", "@evil/x"),
        ("GET", ""),
        ("GET", "/a b"),
        ("GET", "/a#frag"),
        ("BAD METHOD", "/"),
        ("", "/"),
    ] {
        assert!(
            validate_request_target(method, path).is_err(),
            "{method:?} {path:?} must be rejected"
        );
    }
    assert!(validate_request_authority("example.com", 443).is_ok());
    assert!(validate_request_authority("example.com.", 443).is_ok());
    assert!(validate_request_authority("my_service.internal", 443).is_ok());
    assert!(validate_request_authority("EXAMPLE.COM", 443).is_ok());
    assert!(validate_request_authority("[::1]", 8443).is_ok());
    assert!(validate_request_authority("::1", 443).is_ok());
    assert!(validate_request_authority("example.com:8443", 443).is_ok());
    assert!(validate_request_authority("evil@example.com", 443).is_err());
    assert!(validate_request_authority("example.com/path", 443).is_err());
    assert!(validate_request_authority("example.com:notaport", 443).is_err());
    assert!(validate_request_authority("example.com:+443", 443).is_err());
    assert!(validate_request_authority("example.com:99999", 443).is_err());
    assert!(validate_request_authority("example.com:0", 443).is_err());
    assert!(validate_request_authority("[::1]:+443", 443).is_err());
    assert!(validate_request_authority("[::1]extra", 443).is_err());
    assert!(validate_request_authority("", 443).is_err());
}

#[test]
fn body_write_replaces_atomically_and_cleans_up_on_failure() {
    let dir = std::env::temp_dir().join(format!(
        "ip-x-atomic-write-{}-{}",
        std::process::id(),
        TEMP_TEST_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("capture.bin");
    std::fs::write(&path, b"old").expect("seed file");
    super::write_body_to_file(&path, b"new body").expect("atomic write");
    assert_eq!(std::fs::read(&path).expect("read capture"), b"new body");
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .expect("read temp dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name() != "capture.bin")
        .collect();
    assert!(leftovers.is_empty(), "no temp files may remain: {leftovers:?}");
    let bad = dir.join("subdir");
    std::fs::create_dir(&bad).expect("create subdir");
    assert!(super::write_body_to_file(&bad, b"x").is_err());
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .expect("read temp dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| name != "capture.bin" && name != "subdir")
        .collect();
    assert!(
        leftovers.is_empty(),
        "failed write must remove its temp file: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retained_output_body_obeys_the_same_cap() {
    let mut full = Vec::new();
    let mut snippet = Vec::new();
    let mut read = 0u64;
    push_bounded_body(&mut snippet, Some(&mut full), &mut read, 4, b"abcdefgh");
    assert_eq!(full, b"abcd", "the --output-body copy must not exceed the cap");
    assert_eq!(read, 4);
}

#[test]
fn request_validators_survive_arbitrary_fuzz_inputs() {
    let mut state = 0x8EBC_6AF0_9C88_C6E3u64;
    for _ in 0..3000 {
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 32
        };
        let len = (next() % 24) as usize;
        let value: String = (0..len).map(|_| char::from((next() % 0x80) as u8)).collect();
        let path: String = format!("/{value}");
        if validate_request_target("GET", &path).is_ok() {
            assert!(
                !path.chars().any(char::is_control),
                "accepted control in path: {path:?}"
            );
        }
        let _ = validate_request_authority(&value, 443);
        let _ = wire_host(&value);
        let _ = wire_authority(&value, 443, true);
    }
}

#[test]
fn body_collector_distinguishes_an_exact_cap_from_body_overflow() {
    let mut collector = BodyCollector::new(4, true, false);
    assert!(!collector.accept(b"abcd"), "landing exactly on the cap is not overflow");
    assert!(!collector.ended());
    assert!(!collector.body_capped());
    assert!(!collector.accept(b""), "an empty chunk does not prove more body bytes");
    assert!(!collector.ended() && !collector.body_capped());
    assert!(collector.accept(b"x"), "a further non-empty chunk proves truncation");
    assert!(collector.ended());
    assert!(collector.body_capped());
    assert_eq!(collector.bytes_read(), 4);
    assert_eq!(collector.snippet_string().as_deref(), Some("abcd…"));
    assert_eq!(collector.into_full_body(), b"abcd");
}

#[test]
fn body_collector_stream_end_and_skipped_body_states() {
    let mut collector = BodyCollector::new(16, false, false);
    assert!(!collector.accept(b"abc"));
    assert!(!collector.ended());
    collector.mark_stream_ended();
    assert!(collector.ended());
    assert_eq!(collector.bytes_read(), 3);
    assert_eq!(collector.snippet_string().as_deref(), Some("abc"));

    let skipped = BodyCollector::new(16, true, true);
    assert!(skipped.ended());
    assert_eq!(skipped.bytes_read(), 0);
    assert!(skipped.snippet_string().is_none());
}
