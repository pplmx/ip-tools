//! Integration tests for the local-IP helpers.

use ip_x::{get_local_ip, list_net_ifs};

#[test]
fn test_get_local_ip() {
    let result = get_local_ip();
    assert!(
        result.is_ok(),
        "get_local_ip() should succeed when a network interface is available"
    );
    let ip = result.unwrap();
    // A valid local IP should not be an unspecified or loopback address
    // (loopback is possible on some systems, so we only check unspecified).
    assert!(!ip.is_unspecified(), "local IP should not be unspecified (0.0.0.0)");
}

#[test]
fn test_list_net_ifs() {
    let result = list_net_ifs();
    assert!(
        result.is_ok(),
        "list_net_ifs() should succeed when network interfaces are available"
    );
    let interfaces = result.unwrap();
    assert!(
        !interfaces.is_empty(),
        "at least one network interface should be listed"
    );
    // Each entry should have a non-empty name and a valid IP address.
    for (name, ip) in &interfaces {
        assert!(!name.is_empty(), "interface name should not be empty");
        assert!(!ip.is_unspecified(), "interface {name:?} IP should not be unspecified");
    }
    let mut sorted = interfaces.clone();
    sorted.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    assert_eq!(
        interfaces, sorted,
        "list_net_ifs must return deterministic sorted results"
    );
}
