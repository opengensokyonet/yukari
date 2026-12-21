//! End-to-end tests for externally driven Yukari orchestration.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod orchestrators {
    #[macro_use]
    pub mod fixtures;
    pub mod scenarios;
}

#[path = "../../yukari_connection/tests/support/host.rs"]
mod host;
