//! Local IP address and interface helpers, re-exported from the crate root.

use local_ip_address::{list_afinet_netifas, local_ip};
use std::net::IpAddr;

/// Error type for local IP and interface queries.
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
    let mut interfaces = list_afinet_netifas().map_err(IpXError::ListInterfaces)?;
    interfaces.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    Ok(interfaces)
}
