//! Layer 1: notifications when the host's local network configuration may have
//! changed.
//!
//! Local network changes are tracked separately from external address
//! observations so remote observations cannot induce local probe or token
//! bucket refills.

use core::future::{Future, Ready, ready};
use std::sync::Arc;

/// A source of monotonic epochs indicating when the host's local network may
/// have changed.
///
/// The epoch starts at some initial value (typically `0`) and increases
/// strictly monotonically whenever a local network change is signaled. It is
/// strictly isolated from external address observations and published candidate
/// updates.
pub trait LocalNetworkChanges {
    /// The future returned by [`wait_network_change`](Self::wait_network_change).
    type WaitChange<'a>: Future<Output = Option<u64>> + 'a
    where
        Self: 'a;

    /// Returns the current local network change epoch.
    fn network_epoch(&self) -> u64;

    /// Waits until [`network_epoch`](Self::network_epoch) advances past
    /// `seen`.
    ///
    /// Returns `Some(new_epoch)` with `new_epoch > seen` once a change occurs
    /// (or immediately if `network_epoch() > seen` already holds), or `None` if
    /// no further network changes can ever occur.
    fn wait_network_change(&self, seen: u64) -> Self::WaitChange<'_>;
}

impl LocalNetworkChanges for () {
    type WaitChange<'a> = Ready<Option<u64>>;

    fn network_epoch(&self) -> u64 {
        0
    }

    fn wait_network_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        ready(None)
    }
}

impl<T: LocalNetworkChanges + ?Sized> LocalNetworkChanges for &T {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn network_epoch(&self) -> u64 {
        (**self).network_epoch()
    }

    fn wait_network_change(&self, seen: u64) -> Self::WaitChange<'_> {
        (**self).wait_network_change(seen)
    }
}

impl<T: LocalNetworkChanges + ?Sized> LocalNetworkChanges for Arc<T> {
    type WaitChange<'a>
        = T::WaitChange<'a>
    where
        Self: 'a;

    fn network_epoch(&self) -> u64 {
        (**self).network_epoch()
    }

    fn wait_network_change(&self, seen: u64) -> Self::WaitChange<'_> {
        (**self).wait_network_change(seen)
    }
}
