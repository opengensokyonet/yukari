//! Pure protocol and orchestration core for the Yukari QUIC NAT traversal
//! extension.
//!
//! This crate keeps every protocol state machine and client orchestrator purely
//! synchronous and deterministic over a generic monotonic instant compatible with
//! [`MonotonicClock::Instant`](nitori_clock::MonotonicClock::Instant), without
//! binding to any driver tree or async runtime.
//!
//! Modules:
//!
//! - [`path_limit`]: multipath path-ID limit policy ([`CeilingPathLimitPolicy`](path_limit::CeilingPathLimitPolicy));
//! - [`negotiation`]: handshake parameter negotiation and role validation;
//! - [`quota`]: per-connection probe token bucket and client reachability reserves;
//! - [`candidate_table`]: client-side sparse candidate slot table with generation ordering;
//! - [`publish_table`]: entity-side sparse publish table and per-slot retransmission tracking;
//! - [`pairing`]: `REQUEST_PAIRING` upgrade-only state and entity/client pairing cores;
//! - [`policy`]: address filtering, client external address selection, and configuration;
//! - [`orchestrator`]: client-side pairing, debounce, backoff, keepalive, and consent state machine.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod candidate_table;
pub mod negotiation;
pub mod orchestrator;
pub mod pairing;
pub mod path_limit;
pub mod policy;
pub mod publish_table;
pub mod quota;

#[cfg(test)]
mod test_support;
