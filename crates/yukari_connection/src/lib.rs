//! Yukari NAT traversal protocol, connection driver part and atomic operations.
//!
//! Run the default policies in `yukari_hole_punching` alongside the
//! connection or use [`capabilities`] directly. Inspect state and subscribe
//! to the next change in the same borrow, then wait outside it. Keep a
//! [`PairedPath`](capabilities::PairedPath) to read validation, abandonment
//! and retirement or closure independently of other observers.
//!
//! Modules:
//!
//! - [`path_limit`]: multipath path-ID limit policy ([`CeilingPathLimitPolicy`](path_limit::CeilingPathLimitPolicy));
//! - [`negotiation`]: handshake parameter negotiation and role validation;
//! - [`quota`]: per-connection probe token bucket and client reachability reserves;
//! - [`candidate_table`]: client-side sparse candidate slot table with generation ordering;
//! - [`publish_table`]: entity-side sparse publish table and per-slot retransmission tracking;
//! - [`pairing`]: `REQUEST_PAIRING` upgrade-only state and entity/client pairing cores;
//! - [`policy`]: address filtering;
//! - [`capabilities`]: symmetric atomic capabilities for inspecting and driving Yukari state;
//! - [`error`]: connection-level protocol errors for the Yukari extension.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate self as yukari_connection;

pub mod candidate_table;
pub mod capabilities;
mod dispatch;
mod driver_part;
pub(crate) mod driver_state;
pub mod error;
mod feedback;
mod local_addr;
pub mod negotiation;
mod negotiation_driver;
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

pub(crate) use part::YUKARI_AUTH;
pub use part::{Part, YukariArgs, YukariAuth};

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
        AttachObserverDelivery, ObserveDestinationIdsChanged, ObserveLinkEntryEnding,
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
