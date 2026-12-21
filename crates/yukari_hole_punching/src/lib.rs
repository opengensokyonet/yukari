//! Hole punching over multipath QUIC.
//!
//! The host drives candidate publication, address selection and active
//! probes alongside the connection. The connection checks each request
//! against the current candidate addresses, paths and available quota.
//!
//! - On the client, [`external_driver::drive_client_beside`] obtains links
//!   from the connection's existing links. Use
//!   [`external_driver::drive_client_orchestrator`] with your own connector,
//!   or [`external_driver::drive_client_with_locals`] to supply local addresses too.
//! - On the entity, run [`external_driver::drive_entity_publisher`] and
//!   [`external_driver::drive_entity_probes`] concurrently. Each pending
//!   probe has its own link attempt. [`external_driver::drive_entity_probes_with`]
//!   accepts a host connector for new bindings.
//!
//! The default flows use [`yukari_connection::capabilities`]. A host can
//! also use [`orchestrator::ClientOrchestrator`] for synchronous decisions
//! and perform the resulting operations itself.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod external_driver;
pub mod orchestrator;
pub mod policy;

mod no_address_link;
pub use no_address_link::NoAddressLink;

#[cfg(test)]
mod test_support;
