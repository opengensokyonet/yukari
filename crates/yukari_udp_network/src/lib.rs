//! Tools for testing hole punching on real UDP sockets, for tests: it is not
//! for production use.
//!
//! An in-memory network, as `yukari_memory_network` provides, cannot show what
//! a kernel and real sockets do. This package holds the programs that the tests
//! on real sockets run.
//!
//! `yukari_udp_forwarder` passes datagrams between two sides, the accepting
//! side (the entity) and the connecting side (the client), over one ordinary
//! UDP socket and without reading them. It is not a relay design and not a
//! QUIC endpoint, and it observes no external addresses. It follows the rules
//! of the forwarder of the in-memory network, with two differences: a
//! registration carries a token, and a client that registers as the entity
//! stops being the client. The [`forwarder`] module states the rules and the
//! [`registration`] module the datagram that registers the entity.
//!
//! `yukari_qad_provider` offers observations on a separate QUIC connection.
//! Both `yukari_udp_entity` and `yukari_udp_client` use the same UDP binding
//! for discovery and traversal. Run each with `--help` for its arguments.
//! The test certificates and keys are public. Restrict the programs to a
//! controlled test with no sensitive data.
//!
//! ```text
//! YUKARI_FORWARDER_TOKEN=... yukari_udp_forwarder 0.0.0.0:4433
//! ```

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod forwarder;
pub mod registration;

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod cli;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod field;
#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub use cli::{run_client, run_entity, run_qad_provider};
