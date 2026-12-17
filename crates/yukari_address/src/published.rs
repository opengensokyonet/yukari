//! Layer 3: the entity's publishable set of candidate addresses.

use core::{
    fmt,
    future::{Future, Ready, ready},
};
use std::sync::Arc;

use sakuya_link::Link;

/// How a published candidate address can be reached, ordered from highest to
/// lowest deduplication priority (`Relay < Open < Punch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateKind {
    /// A relay address (highest priority when deduplicating).
    Relay,
    /// A directly reachable open address.
    Open,
    /// A hole-punching candidate address (lowest priority when deduplicating).
    Punch,
}

/// A borrowed view of one entry in a published candidate address set.
pub struct CandidateAddressRef<'a, L: Link> {
    address: &'a L::Peer,
    local: Option<&'a L::Local>,
    kind: CandidateKind,
}

impl<'a, L: Link> CandidateAddressRef<'a, L> {
    /// Creates a new borrowed candidate address entry.
    pub fn new(address: &'a L::Peer, local: Option<&'a L::Local>, kind: CandidateKind) -> Self {
        Self {
            address,
            local,
            kind,
        }
    }

    /// Returns the candidate address as peers see it.
    pub fn address(&self) -> &'a L::Peer {
        self.address
    }

    /// Returns the associated local link end, if known.
    pub fn local(&self) -> Option<&'a L::Local> {
        self.local
    }

    /// Returns the candidate's reachability kind.
    pub fn kind(&self) -> CandidateKind {
        self.kind
    }
}

impl<L: Link> Clone for CandidateAddressRef<'_, L> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<L: Link> Copy for CandidateAddressRef<'_, L> {}

impl<L: Link> PartialEq for CandidateAddressRef<'_, L> {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.local == other.local && self.kind == other.kind
    }
}

impl<L: Link> Eq for CandidateAddressRef<'_, L> {}

impl<L: Link> fmt::Debug for CandidateAddressRef<'_, L>
where
    L::Peer: fmt::Debug,
    L::Local: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateAddressRef")
            .field("address", &self.address)
            .field("local", &self.local)
            .field("kind", &self.kind)
            .finish()
    }
}

/// Access to the entity's current set of publishable candidate addresses for
/// links of type `L`, and notifications when that set changes.
pub trait PublishedCandidateAddresses<L: Link> {
    /// The future returned by
    /// [`wait_published_change`](Self::wait_published_change).
    type WaitChange<'a>: Future<Output = Option<u64>> + 'a
    where
        Self: 'a;

    /// Returns the current version of the published candidate address set.
    fn published_version(&self) -> u64;

    /// Visits every candidate address in the current published set, returning
    /// the version corresponding to the visited snapshot.
    fn visit_published_candidates(&self, visit: impl FnMut(CandidateAddressRef<'_, L>)) -> u64;

    /// Waits until [`published_version`](Self::published_version) advances
    /// past `seen`.
    ///
    /// Returns `Some(new_version)` with `new_version > seen` once the published
    /// set changes (or immediately if the current version already exceeds
    /// `seen`), or `None` if no further updates can ever occur.
    fn wait_published_change(&self, seen: u64) -> Self::WaitChange<'_>;
}

impl<L: Link> PublishedCandidateAddresses<L> for () {
    type WaitChange<'a> = Ready<Option<u64>>;

    fn published_version(&self) -> u64 {
        0
    }

    fn visit_published_candidates(&self, _visit: impl FnMut(CandidateAddressRef<'_, L>)) -> u64 {
        0
    }

    fn wait_published_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        ready(None)
    }
}

impl<L: Link, T: PublishedCandidateAddresses<L> + ?Sized> PublishedCandidateAddresses<L> for &T {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn published_version(&self) -> u64 {
        (**self).published_version()
    }

    fn visit_published_candidates(&self, visit: impl FnMut(CandidateAddressRef<'_, L>)) -> u64 {
        (**self).visit_published_candidates(visit)
    }

    fn wait_published_change(&self, seen: u64) -> Self::WaitChange<'_> {
        (**self).wait_published_change(seen)
    }
}

impl<L: Link, T: PublishedCandidateAddresses<L> + ?Sized> PublishedCandidateAddresses<L>
    for Arc<T>
{
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn published_version(&self) -> u64 {
        (**self).published_version()
    }

    fn visit_published_candidates(&self, visit: impl FnMut(CandidateAddressRef<'_, L>)) -> u64 {
        (**self).visit_published_candidates(visit)
    }

    fn wait_published_change(&self, seen: u64) -> Self::WaitChange<'_> {
        (**self).wait_published_change(seen)
    }
}
