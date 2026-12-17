//! Where the local end of a link is seen from outside, and the shared
//! address state built from those observations.
//!
//! A host behind a NAT does not know the address its datagrams have once
//! they have crossed it: that is the address a peer, or a server somewhere
//! on the way, sees. An [`ExternalAddressSource`] tells it. It reports, for
//! each local end of the links it serves, the external address seen from
//! the observation point it watches, and when that address no longer holds,
//! as [`ExternalAddressChange`]s.
//!
//! Beyond the source trait itself, this crate provides three decoupled query
//! and notification layers plus a shared implementation and driver:
//!
//! - [`network_change`]: Layer 1 ([`network_change::LocalNetworkChanges`]) for
//!   host-local network changes, isolated from remote external observations;
//! - [`external_lookup`]: Layer 2 ([`external_lookup::ExternalAddressLookup`])
//!   for per-local-end external address queries and targeted wakeups;
//! - [`published`]: Layer 3 ([`published::PublishedCandidateAddresses`]) for
//!   the acceptor's deduplicated set of publishable candidate addresses;
//! - [`shared`]: a reader/writer-separated table isolating multiple
//!   observation sources with cancel-safe wait futures;
//! - [`driver`]: a host-spawned driver future feeding an
//!   [`ExternalAddressSource`] into a [`shared::SourceRegistration`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::{fmt, future::Future};

use sakuya_link::Link;

pub mod driver;
pub mod external_lookup;
pub mod network_change;
pub mod published;
pub mod shared;
#[cfg(test)]
mod test_support;

/// A change of the external address of one local end of the links of type
/// `L`, as an [`ExternalAddressSource`] reports it.
pub enum ExternalAddressChange<L: Link> {
    /// The observation point sees datagrams from `local` as coming from
    /// `external`: the address is new, or it differs from the one reported
    /// before for `local`.
    Observed {
        /// The local end.
        local: L::Local,
        /// The address seen from outside.
        external: L::Peer,
    },
    /// The address reported last for `local` no longer holds: nothing is
    /// seen from it any more, for example because the mapping that gave it
    /// expired or was cleared. Datagrams sent from `local` later may be
    /// seen from the same address or another one, which is reported as an
    /// [`Observed`](Self::Observed) again.
    Lost {
        /// The local end.
        local: L::Local,
    },
}

impl<L: Link> Clone for ExternalAddressChange<L> {
    fn clone(&self) -> Self {
        match self {
            Self::Observed { local, external } => Self::Observed {
                local: local.clone(),
                external: external.clone(),
            },
            Self::Lost { local } => Self::Lost {
                local: local.clone(),
            },
        }
    }
}

impl<L: Link> PartialEq for ExternalAddressChange<L> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Observed { local, external },
                Self::Observed {
                    local: other_local,
                    external: other_external,
                },
            ) => local == other_local && external == other_external,
            (Self::Lost { local }, Self::Lost { local: other }) => local == other,
            _ => false,
        }
    }
}

impl<L: Link> Eq for ExternalAddressChange<L> {}

impl<L: Link> fmt::Debug for ExternalAddressChange<L>
where
    L::Local: fmt::Debug,
    L::Peer: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observed { local, external } => f
                .debug_struct("Observed")
                .field("local", local)
                .field("external", external)
                .finish(),
            Self::Lost { local } => f.debug_struct("Lost").field("local", local).finish(),
        }
    }
}

/// A source of the external addresses of the local ends of links of type
/// `L`, as one observation point sees them.
///
/// A source reports what one observation point sees of the local end or
/// ends it serves: a server that tells what address a datagram came from,
/// or the mappings of the gateways on the way to a point. It says nothing
/// of what other points see, which can differ when a gateway maps by
/// destination.
///
/// The source keeps what it reported last for each local end. A change is
/// reported once, and only when it is a change of that: an address seen
/// again unchanged is not reported again. When the source ends, with an
/// `Err` of [`next_change`](Self::next_change), what it reported last no
/// longer counts for any local end.
pub trait ExternalAddressSource<L: Link> {
    /// Why the source reports no more changes.
    type Error: core::error::Error;

    /// The future of one [`next_change`](Self::next_change): it borrows the
    /// source.
    type NextChange<'a>: Future<Output = Result<ExternalAddressChange<L>, Self::Error>>
    where
        Self: 'a;

    /// Wait for the next change of an external address.
    ///
    /// - `Ok` gives the change; the source takes it as reported.
    /// - `Err` means the source can report nothing more. It does not
    ///   report a [`Lost`](ExternalAddressChange::Lost) first: once it
    ///   returns `Err`, every external address it reported before counts as
    ///   no longer valid, and whoever used them stops using them.
    ///
    /// # Cancellation
    ///
    /// Dropping the future before it returns loses no change: the source
    /// has taken a change as reported only when the future gave it, so a
    /// later call gives a change that the dropped future did not.
    fn next_change(&mut self) -> Self::NextChange<'_>;
}
