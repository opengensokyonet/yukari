//! Layer 2: querying and waiting on the observed external addresses of a
//! single local link end.

use core::future::{Future, Ready, ready};
use std::sync::Arc;

use sakuya_link::Link;

/// Identity of an external address snapshot. Compare versions only for the
/// same local end and lookup. Empty snapshots all have the same identity.
///
/// ```compile_fail,E0369
/// use yukari_address::external_lookup::ObservationVersion;
/// let _ = ObservationVersion::EMPTY < ObservationVersion::EMPTY;
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservationVersion(u64);

impl ObservationVersion {
    /// The local end has no observed addresses.
    pub const EMPTY: Self = Self(0);
}

impl From<core::num::NonZeroU64> for ObservationVersion {
    fn from(id: core::num::NonZeroU64) -> Self {
        Self(id.get())
    }
}

/// Per-local-end lookup and change notification for externally observed
/// addresses of links of type `L`.
///
/// Queries and waits are scoped to a specific `local: &L::Local` so callers
/// avoid copying whole address tables and are not woken by observations for
/// unrelated local ends. Use [`ObservationVersion::EMPTY`] for absent or empty
/// sets. Give each effective change to a nonempty set a fresh nonzero identity
/// from a checked table-wide counter, even when a local end reappears.
pub trait ExternalAddressLookup<L: Link> {
    /// The future returned by
    /// [`wait_external_change`](Self::wait_external_change).
    type WaitChange<'a>: Future<Output = Option<ObservationVersion>> + 'a
    where
        Self: 'a;

    /// Returns the current observation version for `local`.
    fn observation_version(&self, local: &L::Local) -> ObservationVersion;

    /// Visits every currently observed external address for `local`, returning
    /// the observation version corresponding to the visited snapshot.
    fn visit_external_addresses(
        &self,
        local: &L::Local,
        visit: impl FnMut(&L::Peer),
    ) -> ObservationVersion;

    /// Waits until [`observation_version`](Self::observation_version) for
    /// `local` differs from `seen`.
    ///
    /// Returns `Some(current)` immediately on a difference, including a final
    /// clearing before closure. Returns `None` when caught up and closed.
    /// An empty set that briefly changed and became empty again still matches
    /// [`ObservationVersion::EMPTY`].
    fn wait_external_change<'a>(
        &'a self,
        local: &'a L::Local,
        seen: ObservationVersion,
    ) -> Self::WaitChange<'a>;
}

impl<L: Link> ExternalAddressLookup<L> for () {
    type WaitChange<'a> = Ready<Option<ObservationVersion>>;

    fn observation_version(&self, _local: &L::Local) -> ObservationVersion {
        ObservationVersion::EMPTY
    }

    fn visit_external_addresses(
        &self,
        _local: &L::Local,
        _visit: impl FnMut(&L::Peer),
    ) -> ObservationVersion {
        ObservationVersion::EMPTY
    }

    fn wait_external_change<'a>(
        &'a self,
        _local: &'a L::Local,
        seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        ready((seen != ObservationVersion::EMPTY).then_some(ObservationVersion::EMPTY))
    }
}

impl<L: Link, T: ExternalAddressLookup<L> + ?Sized> ExternalAddressLookup<L> for &T {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn observation_version(&self, local: &L::Local) -> ObservationVersion {
        (**self).observation_version(local)
    }

    fn visit_external_addresses(
        &self,
        local: &L::Local,
        visit: impl FnMut(&L::Peer),
    ) -> ObservationVersion {
        (**self).visit_external_addresses(local, visit)
    }

    fn wait_external_change<'a>(
        &'a self,
        local: &'a L::Local,
        seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        (**self).wait_external_change(local, seen)
    }
}

impl<L: Link, T: ExternalAddressLookup<L> + ?Sized> ExternalAddressLookup<L> for Arc<T> {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn observation_version(&self, local: &L::Local) -> ObservationVersion {
        (**self).observation_version(local)
    }

    fn visit_external_addresses(
        &self,
        local: &L::Local,
        visit: impl FnMut(&L::Peer),
    ) -> ObservationVersion {
        (**self).visit_external_addresses(local, visit)
    }

    fn wait_external_change<'a>(
        &'a self,
        local: &'a L::Local,
        seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        (**self).wait_external_change(local, seen)
    }
}
