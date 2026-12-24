//! Waits of candidates that the mechanism refused for their target's own limit.

use core::net::SocketAddr;
use core::ops::Sub;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

/// Candidates refused while the connection bucket could pay for them.
///
/// Selection drops the entries of addresses that left the candidate table,
/// so the client's `max_candidate_addresses` limit bounds this map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetWaits<I> {
    // `None` is a deadline the clock cannot represent. It never arrives.
    retry_after: BTreeMap<SocketAddr, Option<I>>,
}

impl<I> TargetWaits<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    pub(super) const fn new() -> Self {
        Self {
            retry_after: BTreeMap::new(),
        }
    }

    pub(super) fn insert(&mut self, address: SocketAddr, retry_after: Option<I>) {
        self.retry_after.insert(address, retry_after);
    }

    pub(super) fn clear(&mut self) {
        self.retry_after.clear();
    }

    /// Drops the waits that are over at `now` or whose address is no longer
    /// a candidate.
    pub(super) fn retain_waiting(&mut self, now: I, candidates: &BTreeSet<SocketAddr>) {
        self.retry_after.retain(|address, retry_after| {
            candidates.contains(address) && retry_after.is_none_or(|at| now < at)
        });
    }

    pub(super) fn contains(&self, address: &SocketAddr) -> bool {
        self.retry_after.contains_key(address)
    }

    /// Time left for a refused `address`, if its deadline is representable.
    pub(super) fn remaining(&self, address: &SocketAddr, now: I) -> Option<Duration> {
        self.retry_after
            .get(address)
            .copied()
            .flatten()
            .map(|at| at - now)
    }
}
