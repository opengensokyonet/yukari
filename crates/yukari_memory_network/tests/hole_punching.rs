//! End-to-end cross-NAT hole-punching and lifecycle tests on
//! `yukari_memory_network`.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod common;

mod hole_punching {
    #[macro_use]
    mod endpoint;
    #[macro_use]
    mod harness;
    mod ceiling_policy;
    mod lifecycle;
    mod nat_matrix;
    mod rigs;
}

#[path = "../../yukari_connection/tests/support/host.rs"]
mod host;
