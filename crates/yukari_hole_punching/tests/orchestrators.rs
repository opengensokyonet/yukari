//! End-to-end tests for externally driven Yukari orchestration.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod orchestrators {
    #[macro_use]
    pub mod fixtures;
    pub mod client_prepayment;
    pub mod client_prepayment_orchestrator;
    pub mod scenarios;
}

use yukari_test_support::host;
