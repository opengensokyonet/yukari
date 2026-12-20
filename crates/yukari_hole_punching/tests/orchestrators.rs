//! End-to-end integration tests for both Yukari orchestration modes:
//! built-in `OrchestratorPart` and external `external_driver` futures.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod orchestrators {
    #[macro_use]
    pub mod fixtures;
    pub mod scenarios;
}
