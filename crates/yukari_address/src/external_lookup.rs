//! Layer 2: querying and waiting on the observed external addresses of a
//! single local link end.

use core::future::{Future, Ready, ready};
use std::sync::Arc;

use sakuya_link::Link;

/// Per-local-end lookup and change notification for externally observed
/// addresses of links of type `L`.
///
/// Queries and waits are scoped to a specific `local: &L::Local` so callers
/// avoid copying whole address tables and are not woken by observations for
/// unrelated local ends.
pub trait ExternalAddressLookup<L: Link> {
    /// The future returned by
    /// [`wait_external_change`](Self::wait_external_change).
    type WaitChange<'a>: Future<Output = Option<u64>> + 'a
    where
        Self: 'a;

    /// Returns the current observation version for `local`.
    fn observation_version(&self, local: &L::Local) -> u64;

    /// Visits every currently observed external address for `local`, returning
    /// the observation version corresponding to the visited snapshot.
    fn visit_external_addresses(&self, local: &L::Local, visit: impl FnMut(&L::Peer)) -> u64;

    /// Waits until [`observation_version`](Self::observation_version) for
    /// `local` advances past `seen`.
    ///
    /// Returns `Some(new_version)` with `new_version > seen` once an effective
    /// change for `local` occurs (or immediately if the current version already
    /// exceeds `seen`), or `None` if no further updates can ever occur.
    fn wait_external_change<'a>(&'a self, local: &'a L::Local, seen: u64) -> Self::WaitChange<'a>;
}

impl<L: Link> ExternalAddressLookup<L> for () {
    type WaitChange<'a> = Ready<Option<u64>>;

    fn observation_version(&self, _local: &L::Local) -> u64 {
        0
    }

    fn visit_external_addresses(&self, _local: &L::Local, _visit: impl FnMut(&L::Peer)) -> u64 {
        0
    }

    fn wait_external_change<'a>(
        &'a self,
        _local: &'a L::Local,
        _seen: u64,
    ) -> Self::WaitChange<'a> {
        ready(None)
    }
}

impl<L: Link, T: ExternalAddressLookup<L> + ?Sized> ExternalAddressLookup<L> for &T {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn observation_version(&self, local: &L::Local) -> u64 {
        (**self).observation_version(local)
    }

    fn visit_external_addresses(&self, local: &L::Local, visit: impl FnMut(&L::Peer)) -> u64 {
        (**self).visit_external_addresses(local, visit)
    }

    fn wait_external_change<'a>(&'a self, local: &'a L::Local, seen: u64) -> Self::WaitChange<'a> {
        (**self).wait_external_change(local, seen)
    }
}

impl<L: Link, T: ExternalAddressLookup<L> + ?Sized> ExternalAddressLookup<L> for Arc<T> {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn observation_version(&self, local: &L::Local) -> u64 {
        (**self).observation_version(local)
    }

    fn visit_external_addresses(&self, local: &L::Local, visit: impl FnMut(&L::Peer)) -> u64 {
        (**self).visit_external_addresses(local, visit)
    }

    fn wait_external_change<'a>(&'a self, local: &'a L::Local, seen: u64) -> Self::WaitChange<'a> {
        (**self).wait_external_change(local, seen)
    }
}
