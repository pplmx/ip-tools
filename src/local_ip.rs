//! Local IP address and interface helpers.
//!
//! Kept in a dedicated module and re-exported from the crate root so the
//! historical [`crate::get_local_ip`] / [`crate::list_net_ifs`] surface stays
//! intact without cluttering the library root.

use local_ip_address::{list_afinet_netifas, local_ip};
use std::net::IpAddr;

/// Error type for the legacy local-IP helpers.
#[derive(Debug, thiserror::Error)]
pub enum IpToolsError {
    /// Failed to determine the local IP address.
    #[error("failed to get local IP address: {0}")]
    LocalIp(#[from] local_ip_address::Error),
    /// Failed to list network interfaces.
    #[error("failed to list network interfaces: {0}")]
    ListInterfaces(#[source] local_ip_address::Error),
}

/// Retrieves the local IP address.
///
/// # Errors
///
/// Returns [`Err`] containing an [`IpToolsError`] if the local IP cannot be
/// determined, e.g. when no network interface is configured.
///
/// # Examples
///
/// Requires a local network interface at runtime; compile-tested only.
///
/// ```no_run
/// # use ip_tools::get_local_ip;
/// let ip = get_local_ip().expect("a network interface should exist");
/// println!("local IP: {ip}");
/// ```
pub fn get_local_ip() -> Result<IpAddr, IpToolsError> {
    Ok(local_ip()?)
}

/// Lists all network interfaces and their IP addresses.
///
/// # Errors
///
/// Returns [`Err`] containing an [`IpToolsError`] if the interface list
/// cannot be retrieved.
///
/// # Examples
///
/// Requires local network interfaces at runtime; compile-tested only.
///
/// ```no_run
/// # use ip_tools::list_net_ifs;
/// for (name, ip) in list_net_ifs().expect("interfaces should be listable") {
///     println!("{name}: {ip}");
/// }
/// ```
pub fn list_net_ifs() -> Result<Vec<(String, IpAddr)>, IpToolsError> {
    list_afinet_netifas().map_err(IpToolsError::ListInterfaces)
}
