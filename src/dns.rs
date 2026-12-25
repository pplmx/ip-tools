//! DNS resolution probes.

mod client;
mod wire;

pub use client::{DnsClient, aggregate_repeat};
pub use wire::{doh_query, dot_query, parse_server_addr, validate_doh_endpoint, validate_dot_endpoint};

#[cfg(test)]
mod tests;
#[cfg(test)]
use client::*;
#[cfg(test)]
use wire::*;
