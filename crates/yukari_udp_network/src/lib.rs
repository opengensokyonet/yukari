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
//! ```text
//! YUKARI_FORWARDER_TOKEN=... yukari_udp_forwarder 0.0.0.0:4433
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod forwarder;
pub mod registration;
