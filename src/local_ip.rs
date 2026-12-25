//! Local IP address and interface helpers.
//!
//! Kept in a dedicated module and re-exported from the crate root so the
//! historical [`crate::get_local_ip`] / [`crate::list_net_ifs`] surface stays
//! intact without cluttering the library root.

use local_ip_address::{list_afinet_netifas, local_ip};
use std::net::IpAddr;

/// Error type for the legacy local-IP helpers.
#[derive(Debug, thiserror::Error)]
pub enum IpXError {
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
/// Returns an [`IpXError`] when no interface provides an IP.
pub fn get_local_ip() -> Result<IpAddr, IpXError> {
    Ok(local_ip()?)
}

/// Lists all network interfaces and their IP addresses.
///
/// # Errors
///
/// Returns an [`IpXError`] when the interface list cannot be read.
pub fn list_net_ifs() -> Result<Vec<(String, IpAddr)>, IpXError> {
    list_afinet_netifas().map_err(IpXError::ListInterfaces)
}
