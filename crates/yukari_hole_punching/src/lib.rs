//! Hole punching over multipath QUIC.
//!
//! The host drives candidate publication, address selection and active
//! probes alongside the connection. The connection checks each request
//! against the current candidate addresses, paths and available quota.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod external_driver;
pub mod orchestrator;
pub mod policy;

mod no_address_link;
pub use no_address_link::NoAddressLink;

#[cfg(test)]
mod test_support;
