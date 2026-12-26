//! Addresses to which the connection refuses to start another path.

use core::{net::SocketAddr, time::Duration};
use std::collections::{BTreeMap, BTreeSet};

use super::{LocalSocketInfo, backoff::BackoffState};
use crate::policy::{OrchestratorConfig, same_wire_address};

/// A candidate and the local end to reach it from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AddressPair {
    pub(crate) entity: SocketAddr,
    pub(crate) local: SocketAddr,
}

/// What RFC 10069 §2.2 made the connection refuse, before it claimed a path
/// or charged the probe quota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Refusals<I> {
    // A connection has one handshake address and never lifts this refusal.
    // The address filter rejects IPv4-mapped and link-local candidates, so
    // no other candidate names the same endpoint.
    handshake_address: Option<SocketAddr>,
    // After `retain_current`, at most one entry for each current candidate
    // and each current local end.
    pairs: BTreeMap<AddressPair, BackoffState<I>>,
    // The link request under way.
    connecting: Option<AddressPair>,
}

impl<I: Ord + Copy> Refusals<I> {
    pub(super) const fn new() -> Self {
        Self {
            handshake_address: None,
            pairs: BTreeMap::new(),
            connecting: None,
        }
    }

    pub(super) fn forbid_handshake_address(&mut self, entity: SocketAddr) {
        self.handshake_address = Some(entity);
    }

    pub(super) fn is_forbidden(&self, entity: SocketAddr) -> bool {
        self.handshake_address
            .is_some_and(|forbidden| same_wire_address(forbidden, entity))
    }

    pub(super) fn refuse_pair(
        &mut self,
        local: SocketAddr,
        entity: SocketAddr,
        config: &OrchestratorConfig,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        let pair = AddressPair { entity, local };
        let state = BackoffState::after_failure(self.pairs.get(&pair), config, now, checked_add);
        self.pairs.insert(pair, state);
    }

    pub(super) fn set_connecting(&mut self, connecting: Option<AddressPair>) {
        self.connecting = connecting;
    }

    /// Whether the link request under way is for this pair.
    pub(super) fn is_connecting(&self, local: SocketAddr, entity: SocketAddr) -> bool {
        self.connecting == Some(AddressPair { entity, local })
    }

    /// The first usable choice of `locals` whose pair with `entity` does not
    /// have to wait. The search starts after `failed_local`, from where the last
    /// attempt failed, and comes back to it last.
    pub(super) fn choose_local<T>(
        &self,
        entity: SocketAddr,
        now: I,
        locals: &[LocalSocketInfo],
        failed_local: Option<SocketAddr>,
        mut usable: impl FnMut(&LocalSocketInfo) -> Option<T>,
    ) -> Option<T> {
        let refusal = |local| self.pairs.get(&AddressPair { entity, local });
        let start = locals
            .iter()
            .position(|info| Some(info.local) == failed_local)
            .map_or(0, |index| index + 1);
        let (tried, next) = locals.split_at(start);
        let mut choices = next
            .iter()
            .chain(tried)
            .filter(|info| refusal(info.local).is_none_or(|state| !state.is_waiting(now)))
            .filter_map(|info| Some((info.local, usable(info)?)));
        let (local, first) = choices.next()?;
        // The first choice after a failure depends on the list, and a pair
        // refused before is a choice again once its wait is over. Neither
        // cancels the request under way from another local end.
        let connecting = self.connecting.filter(|pair| {
            pair.entity == entity && (failed_local.is_some() || refusal(local).is_some())
        });
        let under_way = connecting
            .and_then(|pair| choices.find(|(local, _)| *local == pair.local))
            .map(|(_, choice)| choice);
        Some(under_way.unwrap_or(first))
    }

    pub(super) fn pair_started(&mut self, local: SocketAddr, entity: SocketAddr) {
        self.pairs.remove(&AddressPair { entity, local });
    }

    pub(super) fn disarm_due(&mut self, now: I) {
        for state in self.pairs.values_mut() {
            state.disarm_if_due(now);
        }
    }

    /// Forgets the pairs whose candidate or local end is gone.
    pub(super) fn retain_current(
        &mut self,
        candidates: &BTreeSet<SocketAddr>,
        locals: &[LocalSocketInfo],
    ) {
        self.pairs.retain(|pair, _| {
            candidates.contains(&pair.entity) && locals.iter().any(|info| info.local == pair.local)
        });
    }

    /// The refused pairs depend on the local ends, the handshake address does
    /// not.
    pub(super) fn on_network_change(&mut self) {
        self.pairs.clear();
    }

    /// The candidate and the deadline of each pair that has to wake the
    /// driver.
    pub(super) fn armed_deadlines(&self) -> impl Iterator<Item = (SocketAddr, I)> {
        self.pairs
            .iter()
            .filter_map(|(pair, state)| Some((pair.entity, state.armed_deadline()?)))
    }

    #[cfg(test)]
    pub(super) fn pair_count(&self) -> usize {
        self.pairs.len()
    }
}
