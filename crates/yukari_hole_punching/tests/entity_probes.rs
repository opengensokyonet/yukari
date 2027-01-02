//! Entity probe tests use a separate gated server composition. Compile them
//! separately from the client scenarios to bound peak compiler memory.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

/// Shared fixtures and cancellation tests for probes sent by the entity.
pub mod orchestrators {
    #[macro_use]
    pub mod fixtures;
    mod probe_cancellation;
}

use yukari_test_support::host;
