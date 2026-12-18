//! Yukari NAT traversal protocol, connection driver part, and client
//! orchestration core.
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
//! - [`orchestrator`]: client-side pairing, debounce, backoff, keepalive, and consent state machine;
//! - [`capabilities`]: symmetric atomic capabilities for inspecting and driving Yukari state;
//! - [`external_driver`]: optional external async drivers for client orchestration and entity publishing;
//! - [`error`]: connection-level protocol errors for the Yukari extension.

#![feature(associated_type_defaults, impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate self as yukari_connection;

pub mod candidate_table;
pub mod capabilities;
mod dispatch;
mod driver_part;
pub(crate) mod driver_state;
mod entity_probe_call;
pub mod error;
pub mod external_driver;
mod feedback;
mod local_addr;
pub mod negotiation;
mod negotiation_driver;
pub mod orchestrator;
mod orchestrator_bridge;
mod orchestrator_part;
pub mod pairing;
mod part;
pub mod path_limit;
pub mod policy;
pub mod publish_table;
pub mod quota;
mod retention_driver;
mod sending;

#[cfg(test)]
mod test_support;

pub use driver_state::YukariMechanismEvent;
pub use orchestrator_part::{
    AddressLinkOf, ExternalAddressLookupOf, LocalNetworkChangesOf, NoAddressLink, OrchestratorPart,
    PublishedCandidateAddressesOf, YukariOrchestratorArgs, YukariOrchestratorChoices,
};
pub(crate) use part::YUKARI_AUTH;
pub use part::{Part, YukariArgs, YukariAuth};

#[doc(hidden)]
pub use crate::__yukari_orchestrator_part_entry as OrchestratorPart;
#[doc(hidden)]
pub use crate::__yukari_part_entry as Part;

/// Native declarations contributed by the Yukari extension.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::dispatch::ReceiveYukariFrames;
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_part::YukariDriverPart;
    pub use crate::driver_state::YukariState;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::driver_state::YukariStateOf;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::entity_probe_call::EntityActiveProbeCallWithNeeds;
    #[nitori_driver::reexport_declarations(Capability)]
    pub use crate::feedback::RetainedYukariControl;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::feedback::ReturnYukariControl;
    pub use crate::negotiation_driver::YukariNegotiationCheck;
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::negotiation_driver::{
        NegotiateYukari, ScheduleYukariNegotiation, ValidateLocalYukariOffer,
    };
    #[nitori_driver::reexport_declarations(Reaction)]
    pub use crate::retention_driver::{
        KeepYukariActorWaker, ObserveDestinationIdsChanged, ObserveLinkEntryEnding,
        ObserveLinkEntryStarted, ObserveLinkPathEnding, ObserveLinkPathStarted,
        ObserveLocalAbandon, ObserveLogicalPathEnding, ObserveLogicalPathStarted,
        ObservePathEntryEnding, ObserveRetentionAbandon, ObserveValidationFailed,
        ObserveValidationOutcome, WakeYukariOnClose,
    };
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::retention_driver::{RetentionAbandonError, YukariCloseActor};
    pub use crate::sending::YukariControlPending;
    #[nitori_driver::reexport_declarations(Contribute)]
    pub use crate::sending::{GatherYukariControl, WriteYukariControl};
    pub use sakuya_connection::v1::parameters::UseConfiguredParameters;
}

/// Native declarations contributed by the optional [`OrchestratorPart`].
#[doc(hidden)]
pub mod orchestrator_declarations {
    pub use crate::orchestrator_part::OrchestratorSources;
    #[nitori_driver::reexport_declarations(Build, Component)]
    pub use crate::orchestrator_part::OrchestratorSourcesOf;
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::orchestrator_part::YukariOrchestratorDriverPart;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::orchestrator_part::{
        ClientOrchestratorCallWithNeeds, EntityPublisherCallWithNeeds,
    };
}
