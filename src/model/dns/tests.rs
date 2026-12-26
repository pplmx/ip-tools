use super::*;

#[test]
fn resolver_label_is_the_single_spelling_across_variants() {
    assert_eq!(ResolverKind::System.label(), "system");
    assert_eq!(
        ResolverKind::Custom("127.0.0.1:5399".parse().unwrap()).label(),
        "127.0.0.1:5399"
    );
    assert_eq!(
        ResolverKind::Doh("https://1.1.1.1/dns-query".to_string()).label(),
        "https://1.1.1.1/dns-query"
    );
    assert_eq!(ResolverKind::Dot("1.1.1.1".to_string()).label(), "1.1.1.1 (DoT)");
}

#[test]
fn resolver_json_is_a_stable_string_not_a_type_swapping_tagged_object() {
    assert_eq!(serde_json::to_string(&ResolverKind::System).unwrap(), "\"system\"");
    assert_eq!(
        serde_json::to_string(&ResolverKind::Custom("127.0.0.1:5399".parse().unwrap())).unwrap(),
        "\"127.0.0.1:5399\""
    );
    assert_eq!(
        serde_json::to_string(&ResolverKind::Doh("https://1.1.1.1/dns-query".to_string())).unwrap(),
        "\"https://1.1.1.1/dns-query\""
    );
    assert_eq!(
        serde_json::to_string(&ResolverKind::Dot("1.1.1.1".to_string())).unwrap(),
        "\"1.1.1.1 (DoT)\""
    );
}

#[test]
fn dns_record_display_escapes_bidi_format_characters() {
    let evil = DnsRecord::Cname("safe\u{202e}txt.example".into());
    assert_eq!(evil.to_string(), "safe\\u{202e}txt.example");
    assert!(!evil.to_string().contains('\u{202e}'));
}

#[test]
fn dns_record_display_escapes_control_bytes_like_hickory() {
    let evil = DnsRecord::Cname("\u{1b}[31mEVIL.example".to_string());
    assert_eq!(evil.to_string(), "\\033[31mEVIL.example");
    let idn = DnsRecord::Ns("例子.测试".to_string());
    assert_eq!(idn.to_string(), "例子.测试");
    assert_eq!(DnsRecord::Ptr("a\r\nb".to_string()).to_string(), "a\\015\\012b");
    assert_eq!(DnsRecord::Txt("x\u{1b}y".to_string()).to_string(), "\"x\\u{1b}y\"");
    let json = serde_json::to_string(&DnsRecord::Cname("\u{1b}red".to_string())).unwrap();
    assert!(!json.contains('\u{1b}'), "JSON must not carry a raw 0x1b: {json}");
    assert_eq!(
        serde_json::to_string(&DnsRecord::Txt("v=spf1".to_string())).unwrap(),
        "\"v=spf1\"",
        "TXT JSON values must not inherit Display's surrounding quotes"
    );
}
