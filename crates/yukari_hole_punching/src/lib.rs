//! Hole punching over multipath QUIC.
//!
//! The host drives candidate publication, address selection and active
//! probes alongside the connection. The connection checks each request
//! against the current candidate addresses, paths and available quota.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod external_driver;
