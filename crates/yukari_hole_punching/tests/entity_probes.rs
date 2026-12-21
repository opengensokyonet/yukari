//! Entity probe tests use a separate gated server composition. Compile them
//! separately from the client scenarios to bound peak compiler memory.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

pub mod orchestrators {
    #[macro_use]
    pub mod fixtures;
    mod probe_cancellation;
}

#[path = "../../yukari_connection/tests/support/host.rs"]
mod host;
