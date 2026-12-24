//! What the integration tests of yukari share, for tests only.
//!
//! [`host`] runs endpoints and their handshakes. [`composition`] is a client
//! and a server with the multipath and Yukari parts over one network in
//! memory. The code of their connections is compiled here, so that the test
//! targets link to it.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

pub mod composition;
pub mod host;
pub mod instances;
