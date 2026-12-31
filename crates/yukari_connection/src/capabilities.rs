//! Symmetric atomic capabilities for inspecting and driving Yukari state.
//!
//! All capabilities in this module implement [`Capability`](nitori_driver::capability::Capability)
//! and [`AuthorizedCapability`](nitori_driver::driver::AuthorizedCapability), making them
//! [`PublicNeed`](nitori_driver::driver::PublicNeed)s that can be borrowed identically from
//! inside the connection tree and from outside via
//! [`ConnectionHandle::lend_connection`](sakuya_connection::v1::application_handles::connection::ConnectionHandle::lend_connection).
//!
//! Use [`YukariConnectionExt::lend_yukari`] for application mutations to
//! deliver observer notifications after the connection loan.
//!
//! External callers cannot bypass [`YukariAuth`](crate::YukariAuth) by lending
//! `Mut<YukariStateOf<T>>` directly:
//!
//! ```compile_fail,E0277
//! use nitori_driver::{call::RootOf, driver::Lend, need::Mut};
//! use sakuya_connection::{
//!     connection_driver::ConnectionComposition,
//!     shared::{ConnectionState, SharedState},
//!     v1::application_handles::connection::{ConnectionAccess, ConnectionHandle},
//! };
//! use yukari_connection::driver_declarations::YukariState;
//!
//! fn bypass_yukari_auth<S>(handle: &ConnectionHandle<S>)
//! where
//!     S: SharedState + ConnectionState<Composition: ConnectionAccess>,
//!     <S::Composition as ConnectionComposition>::Driver: Lend<
//!             RootOf<<S::Composition as ConnectionComposition>::Driver>,
//!             Mut<YukariState<()>>,
//!         >,
//! {
//!     handle.lend_connection::<Mut<YukariState<()>>, (), _>(|_| ());
//! }
//! ```
//!
//! Nor can an external crate supply a dummy proof to
//! [`ConnectionHandle::lend_connection_with`](sakuya_connection::v1::application_handles::connection::ConnectionHandle::lend_connection_with):
//!
//! ```compile_fail,E0308
//! use nitori_driver::{call::RootOf, driver::Lend, need::Mut};
//! use sakuya_connection::{
//!     connection_driver::ConnectionComposition,
//!     shared::{ConnectionState, SharedState},
//!     v1::application_handles::connection::{ConnectionAccess, ConnectionHandle},
//! };
//! use yukari_connection::driver_declarations::YukariState;
//!
//! fn forge_yukari_auth<S>(handle: &ConnectionHandle<S>)
//! where
//!     S: SharedState + ConnectionState<Composition: ConnectionAccess>,
//!     <S::Composition as ConnectionComposition>::Driver: Lend<
//!             RootOf<<S::Composition as ConnectionComposition>::Driver>,
//!             Mut<YukariState<()>>,
//!         >,
//! {
//!     handle.lend_connection_with::<Mut<YukariState<()>>, (), _>((), (), |_| ());
//! }
//! ```

mod client;
mod entity;
mod loan;
pub(crate) mod operations;
mod probe;

pub use crate::driver_state::{
    EntityProbe, EntityProbeObservation, EntityProbeOutcome, ObserverChanged, PairedPath,
    PairedPathEnd, PairedPathObservation, PairedPathSnapshot, PathAbandonment, ProbeFailure,
};
pub use crate::local_addr::LocalSocketAddr;
pub(crate) use client::begin_pair_and_probe_error;
pub use client::{
    BeginPairAndProbeError, ProbeQuotaSnapshot, YukariClientCap, YukariClientCapNeeds,
    YukariClientGuard, YukariClientPairCap, YukariClientPairCapNeeds, YukariClientPairGuard,
    YukariClientPosition,
};
pub use entity::{EntityMutationError, YukariEntityCap, YukariEntityGuard};

pub use loan::YukariConnectionExt;
pub use probe::{
    StartEntityProbeError, YukariEntityProbeCap, YukariEntityProbeGuard, YukariEntityProbeNeeds,
};
