//! A prepaid request stays in the connection until one decision wins.

use core::mem;
use std::sync::{Arc, Mutex, PoisonError};

use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use super::{
    EntityMechanismState, ObserverChanged, PairedPath, PairedPathEnd, YukariState,
    observation::Observations,
};
use crate::quota::ProbePrepayment;

/// Why the host stopped trying to start an active probe. No link is added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeFailure {
    /// No matching link was available or the link declined the attempt.
    Unavailable,
    /// The attempt to get a link failed.
    ConnectFailed,
    /// The returned link could not be submitted.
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
    /// The host gave up the active probe, leaving the path available passively.
    Skipped {
        /// Time of the decision.
        at: I,
        /// Failure reported by the host.
        reason: ProbeFailure,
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
pub struct EntityProbe<I, Local> {
    path_id: PathId,
    addresses: PairAddresses,
    local: Local,
    decision: Arc<Mutex<Decision<I>>>,
}

impl<I, Local> core::fmt::Debug for EntityProbe<I, Local> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntityProbe")
            .field("path_id", &self.path_id)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl<I, Local> EntityProbe<I, Local> {
    /// The prepared logical path named by PAIR_PATH.
    pub fn path_id(&self) -> PathId {
        self.path_id
    }

    /// The paired entity and client addresses.
    pub fn addresses(&self) -> PairAddresses {
        self.addresses
    }

    /// The published candidate's local link end.
    pub fn local(&self) -> &Local {
        &self.local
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
            Decision::Waiting(observers) => EntityProbeObservation::Waiting(observers.subscribe()),
            Decision::Decided(result) => EntityProbeObservation::Decided(result.clone()),
        }
    }

    fn finish(&self, result: EntityProbeOutcome<I>) {
        let mut observers = {
            let mut decision = self.decision.lock().unwrap_or_else(PoisonError::into_inner);
            let Decision::Waiting(observers) = &mut *decision else {
                return;
            };
            let observers = mem::take(observers);
            *decision = Decision::Decided(result);
            observers
        };
        observers.notify();
    }
}

/// Only the connection holds the prepaid bytes, never the external snapshots.
#[derive(Debug)]
pub(crate) struct PendingProbe<I, Local> {
    pub(crate) request: EntityProbe<I, Local>,
    pub(crate) prepayment: ProbePrepayment,
}

impl<I, Local> PendingProbe<I, Local> {
    pub(crate) fn new(
        path_id: PathId,
        addresses: PairAddresses,
        local: Local,
        prepayment: ProbePrepayment,
    ) -> Self {
        Self {
            request: EntityProbe {
                path_id,
                addresses,
                local,
                decision: Arc::new(Mutex::new(Decision::Waiting(Observations::default()))),
            },
            prepayment,
        }
    }

    pub(super) fn cancel(&self, result: EntityProbeOutcome<I>) {
        self.request.finish(result);
    }
}

impl<I, Local> Drop for PendingProbe<I, Local> {
    fn drop(&mut self) {
        self.request.finish(EntityProbeOutcome::ConnectionClosed);
    }
}

impl<I, Local> Drop for EntityMechanismState<I, Local> {
    fn drop(&mut self) {
        for path in self.probe_paths.values() {
            path.end(PairedPathEnd::ConnectionClosed { at: None });
        }
    }
}

impl<I, Local> EntityMechanismState<I, Local> {
    pub(super) fn cancel_probe(&mut self, path_id: PathId, reason: EntityProbeOutcome<I>) -> bool {
        let Some(index) = self
            .pending_probes
            .iter()
            .position(|p| p.request.path_id == path_id)
        else {
            return false;
        };
        if let Some(probe) = self.pending_probes.remove(index) {
            probe.cancel(reason);
        }
        true
    }

    fn matches_publication(&self, probe: &EntityProbe<I, Local>) -> bool
    where
        Local: PartialEq,
    {
        self.publish_table
            .lookup_current(probe.addresses.entity())
            .is_some_and(|candidate| {
                candidate.reachability == Reachability::Punch
                    && candidate.local.as_ref() == Some(&probe.local)
            })
    }

    pub(crate) fn prepaid_bytes(&self, probe: &EntityProbe<I, Local>) -> Option<u64>
    where
        I: Ord + Copy + core::ops::Sub<Output = core::time::Duration>,
        Local: PartialEq,
    {
        let pending = self
            .pending_probes
            .iter()
            .find(|p| p.request.same_request(probe))?;
        let bytes = pending.prepayment.bytes();
        (self.started_paths.contains(&probe.path_id)
            && self.pairing.seen_addresses(probe.path_id) == Some(probe.addresses)
            && self.matches_publication(probe)
            && self.address_filter.is_allowed(probe.addresses.client())
            && bytes == self.quota.config().prepaid_per_probe())
        .then_some(bytes)
    }
}

impl<I, Local> YukariState<I, Local> {
    pub(crate) fn publication_changed(&mut self)
    where
        Local: PartialEq,
    {
        let Some(entity) = self.entity_mut() else {
            return;
        };
        let mut removed = false;
        for i in (0..entity.pending_probes.len()).rev() {
            if !entity.matches_publication(&entity.pending_probes[i].request)
                && let Some(probe) = entity.pending_probes.remove(i)
            {
                probe.cancel(EntityProbeOutcome::PublicationChanged);
                removed = true;
            }
        }
        if removed {
            self.wake_observers();
        }
    }

    pub(crate) fn finish_probe(
        &mut self,
        probe: &EntityProbe<I, Local>,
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
        pending.request.finish(outcome);
        self.wake_observers();
        true
    }

    pub(crate) fn close_entity_probes(&mut self, at: I)
    where
        I: Copy,
    {
        if let Some(entity) = self.entity_mut() {
            entity.pending_probes.clear();
            for path in entity.probe_paths.values() {
                path.end(PairedPathEnd::ConnectionClosed { at: Some(at) });
            }
        }
    }
}

#[cfg(test)]
mod tests;
