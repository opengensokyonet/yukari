//! An active probe request stays in the connection until one decision wins.

use core::{mem, ops::Sub, time::Duration};
use std::sync::{Arc, Mutex, PoisonError};

use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::{
    frame::pair_path::{PairAddresses, PairPathFrame},
    reachability::Reachability,
};

use super::{
    DeferredWakes, EntityMechanismState, MAX_PENDING_PROBES, MAX_PENDING_READY_PAIRS,
    ObserverChanged, ObserverWakes, PairedPath, PairedPathEnd, YukariState,
    observation::Observations,
};
use crate::{
    pairing::{EntityPairAction, EntityPathStatus, PairPathProtocolError},
    quota::QuotaExhaustedError,
};

/// Why an active probe was given up. No link is added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeFailure {
    /// No matching link was available or the link declined the attempt.
    Unavailable,
    /// The attempt to get a link failed.
    ConnectFailed,
    /// The returned link could not be submitted, or the connection refuses
    /// every link to the requested address.
    SubmissionFailed,
}

/// What happened to the entity's request to start an active probe.
#[derive(Clone, Debug)]
pub enum EntityProbeOutcome<I> {
    /// A candidate was queued. Follow the path for validation and abandonment.
    Started {
        /// When the connection accepted the link.
        at: I,
        /// The accepted logical path.
        path: PairedPath<I>,
    },
    /// The host gave up the active probe, or its submission found that the
    /// client forbids additional paths to the address. The path stays
    /// available passively.
    Skipped {
        /// Time of the decision.
        at: I,
        /// Why no link was added.
        reason: ProbeFailure,
    },
    /// Another probe consumed the available quota before submission.
    QuotaExhausted {
        /// Time of the failed submission.
        at: I,
        /// Probe budget at submission.
        source: QuotaExhaustedError,
    },
    /// The selected candidate ceased to match the publication.
    PublicationChanged,
    /// A link path started before the active probe was submitted.
    PathOpened,
    /// The logical path was abandoned or retired before submission.
    PathEnded,
    /// The connection closed or its driver was dropped.
    ConnectionClosed,
}

/// An atomic observation of one probe request.
pub enum EntityProbeObservation<I> {
    /// Await the decision without consuming anyone else's notification.
    Waiting(ObserverChanged),
    /// The decision is final and may be read repeatedly.
    Decided(EntityProbeOutcome<I>),
}

enum Decision<I> {
    Waiting(Observations),
    Decided(EntityProbeOutcome<I>),
}

/// A read-only observation of one PAIR_PATH that requires an active probe.
/// Holding or dropping it does not claim, cancel or repeat the probe.
#[derive(Clone)]
pub struct EntityProbe<I> {
    path_id: PathId,
    addresses: PairAddresses,
    decision: Arc<Mutex<Decision<I>>>,
    delivery: DeferredWakes,
}

impl<I> core::fmt::Debug for EntityProbe<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntityProbe")
            .field("path_id", &self.path_id)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl<I> EntityProbe<I> {
    /// The prepared logical path named by PAIR_PATH.
    pub fn path_id(&self) -> PathId {
        self.path_id
    }

    /// The paired entity and client addresses.
    pub fn addresses(&self) -> PairAddresses {
        self.addresses
    }

    /// Whether both views describe the very same request on the same connection.
    pub fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.decision, &other.decision)
    }

    /// Read the decision, or subscribe independently if it is still pending.
    pub fn observe(&self) -> EntityProbeObservation<I>
    where
        I: Copy,
    {
        let mut decision = self.decision.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut *decision {
            Decision::Waiting(observers) => {
                EntityProbeObservation::Waiting(observers.subscribe(&self.delivery))
            }
            Decision::Decided(result) => EntityProbeObservation::Decided(result.clone()),
        }
    }

    pub(crate) fn paired_path(&self) -> PairedPath<I> {
        PairedPath::new(self.path_id, self.addresses.entity(), &self.delivery)
    }

    fn finish(&self, result: EntityProbeOutcome<I>, wakes: &mut ObserverWakes) {
        let mut observers = {
            let mut decision = self.decision.lock().unwrap_or_else(PoisonError::into_inner);
            let Decision::Waiting(observers) = &mut *decision else {
                return;
            };
            let observers = mem::take(observers);
            *decision = Decision::Decided(result);
            observers
        };
        observers.finish_into(wakes);
    }
}

/// The connection owns the pending decision and resolves it on drop.
#[derive(Debug)]
pub(crate) struct PendingProbe<I> {
    pub(crate) request: EntityProbe<I>,
}

impl<I> PendingProbe<I> {
    pub(crate) fn new(path_id: PathId, addresses: PairAddresses, delivery: &DeferredWakes) -> Self {
        Self {
            request: EntityProbe {
                path_id,
                addresses,
                delivery: delivery.clone(),
                decision: Arc::new(Mutex::new(Decision::Waiting(Observations::default()))),
            },
        }
    }

    pub(super) fn cancel(&self, result: EntityProbeOutcome<I>, wakes: &mut ObserverWakes) {
        self.request.finish(result, wakes);
    }
}

impl<I> Drop for PendingProbe<I> {
    fn drop(&mut self) {
        self.cancel(
            EntityProbeOutcome::ConnectionClosed,
            &mut ObserverWakes::teardown(),
        );
    }
}

impl<I> Drop for EntityMechanismState<I> {
    fn drop(&mut self) {
        self.close_probes(|| None, &mut ObserverWakes::teardown());
    }
}

impl<I> EntityMechanismState<I> {
    pub(super) fn close_probes(&mut self, at: impl Fn() -> Option<I>, wakes: &mut ObserverWakes) {
        for probe in self.pending_probes.drain(..) {
            probe.cancel(EntityProbeOutcome::ConnectionClosed, wakes);
        }
        self.prepayments.clear_all();
        for path in self.probe_paths.values() {
            path.end(PairedPathEnd::ConnectionClosed { at: at() }, wakes);
        }
    }

    // Decide eligibility at receipt. Only the path ID needs to wait: the
    // pairing core already holds the addresses and rejects conflicting frames.
    pub(crate) fn defer_pair(
        &mut self,
        frame: &PairPathFrame,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Result<(), PairPathProtocolError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        let status = EntityPathStatus::UnusedOrPrepared;
        let action = if self.pending_ready_pairs.len() >= MAX_PENDING_READY_PAIRS {
            self.pairing
                .record_pair_without_active_probe(frame, status, &self.publish_table)?
        } else {
            self.receive_pair(frame, status, now, checked_add)?
        };
        match action {
            EntityPairAction::ActiveProbe { path_id, .. } => {
                self.pending_ready_pairs.insert(path_id);
            }
            EntityPairAction::AbandonPath { path_id, error } => {
                self.insert_pending_abandon(path_id, error)
            }
            EntityPairAction::Ignore | EntityPairAction::AcceptWithoutActiveProbe { .. } => {}
        }
        Ok(())
    }

    fn receive_pair(
        &mut self,
        frame: &PairPathFrame,
        status: EntityPathStatus,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Result<EntityPairAction, PairPathProtocolError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        if self.pending_probes.len() >= MAX_PENDING_PROBES {
            return self.pairing.record_pair_without_active_probe(
                frame,
                status,
                &self.publish_table,
            );
        }
        let action = self.pairing.on_pair_path_with(
            frame,
            status,
            &self.publish_table,
            &mut self.quota,
            &self.address_filter,
            now,
            &mut checked_add,
        )?;
        let req = self.quota.config().prepaid_per_probe();
        match action {
            EntityPairAction::ActiveProbe { path_id, addresses }
                if !self
                    .prepayments
                    .can_queue_probe(addresses, req, now, checked_add) =>
            {
                Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id })
            }
            other => Ok(other),
        }
    }

    pub(crate) fn pair_on_ready_path(
        &mut self,
        frame: &PairPathFrame,
        status: EntityPathStatus,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Result<EntityPairAction, PairPathProtocolError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        let action = self.receive_pair(frame, status, now, checked_add)?;
        if let EntityPairAction::ActiveProbe { path_id, addresses } = action {
            self.pending_probes
                .push_back(PendingProbe::new(path_id, addresses, &self.delivery));
        }
        Ok(action)
    }

    pub(super) fn cancel_probe(
        &mut self,
        path_id: PathId,
        reason: EntityProbeOutcome<I>,
        wakes: &mut ObserverWakes,
    ) -> bool {
        let Some(index) = self
            .pending_probes
            .iter()
            .position(|p| p.request.path_id == path_id)
        else {
            return false;
        };
        if let Some(probe) = self.pending_probes.remove(index) {
            probe.cancel(reason, wakes);
        }
        true
    }

    fn matches_publication(&self, probe: &EntityProbe<I>) -> bool {
        self.publish_table
            .lookup_current(probe.addresses.entity())
            .is_some_and(|candidate| candidate.reachability == Reachability::Punch)
    }

    pub(crate) fn is_pending(&self, probe: &EntityProbe<I>) -> bool {
        self.pending_probes
            .iter()
            .any(|p| p.request.same_request(probe))
            && self.started_paths.contains(&probe.path_id)
            && self.pairing.seen_addresses(probe.path_id) == Some(probe.addresses)
            && self.matches_publication(probe)
            && self.address_filter.is_allowed(probe.addresses.client())
    }
}

impl<I> YukariState<I> {
    // Collect only after the decision and its associated queues are committed.
    // Duplicate frames still pass through the protocol conflict check.
    pub(crate) fn receive_entity_pair(
        &mut self,
        frame: &PairPathFrame,
        status: EntityPathStatus,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
        wakes: &mut ObserverWakes,
    ) -> Result<EntityPairAction, PairPathProtocolError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        let id = frame.path_id().get();
        let entity = self
            .entity_mut()
            .expect("entity frame role already checked");
        if id == PathId::ZERO || status == EntityPathStatus::ExceedsLocalLimit {
            return entity.pairing.record_pair_without_active_probe(
                frame,
                status,
                &entity.publish_table,
            );
        }
        if let Some(seen) = entity.pairing.seen_addresses(id) {
            if seen != frame.addresses() {
                return Err(PairPathProtocolError::ConflictingPairPath { path_id: id });
            }
            return Ok(EntityPairAction::Ignore);
        }
        let action = if status == EntityPathStatus::UnusedOrPrepared
            && !entity.started_paths.contains(&id)
        {
            entity.defer_pair(frame, now, checked_add)?;
            EntityPairAction::Ignore
        } else {
            entity.pair_on_ready_path(frame, status, now, checked_add)?
        };
        if entity.pairing.seen_addresses(id).is_some() {
            self.collect_observers(wakes);
        }
        Ok(action)
    }

    pub(crate) fn publication_changed(&mut self) -> ObserverWakes {
        let mut wakes = ObserverWakes::default();
        let Some(entity) = self.entity_mut() else {
            return wakes;
        };
        // Re-publishing an address cannot revive a previously withdrawn
        // pairing, including one whose logical path has not started yet.
        entity.pending_ready_pairs.retain(|id| {
            entity
                .pairing
                .seen_addresses(*id)
                .and_then(|pair| entity.publish_table.lookup_current(pair.entity()))
                .is_some_and(|candidate| candidate.reachability == Reachability::Punch)
        });
        for i in (0..entity.pending_probes.len()).rev() {
            if !entity.matches_publication(&entity.pending_probes[i].request)
                && let Some(probe) = entity.pending_probes.remove(i)
            {
                probe
                    .request
                    .finish(EntityProbeOutcome::PublicationChanged, &mut wakes);
            }
        }
        self.collect_observers(&mut wakes);
        wakes
    }

    pub(crate) fn finish_probe(
        &mut self,
        probe: &EntityProbe<I>,
        outcome: EntityProbeOutcome<I>,
    ) -> bool
    where
        I: Copy,
    {
        let Some(entity) = self.entity_mut() else {
            return false;
        };
        let Some(index) = entity
            .pending_probes
            .iter()
            .position(|p| p.request.same_request(probe))
        else {
            return false;
        };
        let Some(pending) = entity.pending_probes.remove(index) else {
            return false;
        };
        if let EntityProbeOutcome::Started { path, .. } = &outcome {
            entity.probe_paths.insert(probe.path_id, path.clone());
        }
        let mut wakes = ObserverWakes::default();
        pending.request.finish(outcome, &mut wakes);
        self.collect_observers(&mut wakes);
        true
    }
}

#[cfg(test)]
mod tests;
