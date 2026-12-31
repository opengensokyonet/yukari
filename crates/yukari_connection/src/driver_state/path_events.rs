//! What the connection reports about its paths and links.

use core::{net::IpAddr, ops::Sub, time::Duration};

use sakuya_link::LinkId;
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_wire::{error::CANDIDATE_ADDRESS_WITHDRAWN, reachability::Reachability};

use super::{
    EntityProbeOutcome, MAX_PENDING_PROBES, MechanismPhase, ObserverWakes, PairedPathEnd,
    PathAbandonment, PendingProbe, YukariState,
};
use crate::pairing::EntityPathStatus;

impl<I> YukariState<I> {
    pub(crate) fn on_path_abandoned(&mut self, path_id: PathId, error: TransportErrorCode, at: I) {
        let mut wakes = ObserverWakes::default();
        if let Some(entity) = self.entity_mut() {
            entity.clear_path(path_id, &mut wakes);
            if let Some(path) = entity.probe_paths.get(&path_id) {
                path.abandon(PathAbandonment::Peer { at, error }, &mut wakes);
            }
            self.collect_observers(&mut wakes);
            return;
        }
        let Some(client) = self.client_mut() else {
            return;
        };
        let Some(path) = client.paths.get(&path_id) else {
            return;
        };
        client.pairing.on_path_abandoned(path_id, error);
        let tracked = client.tracked_paths.remove(&path_id);
        if tracked {
            path.abandon(PathAbandonment::Peer { at, error }, &mut wakes);
        }
        // A peer withdrawal can cross our own abandonment. The first path
        // result stays final, but selection must recheck retry eligibility.
        if tracked || error == CANDIDATE_ADDRESS_WITHDRAWN {
            self.collect_observers(&mut wakes);
        }
    }

    pub(crate) fn on_local_path_abandoned(
        &mut self,
        path_id: PathId,
        error: TransportErrorCode,
        at: I,
    ) {
        let mut wakes = ObserverWakes::default();
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if !client.pairing.is_abandoned(path_id) {
                    client
                        .pairing
                        .on_path_abandoned(path_id, PATH_UNSTABLE_OR_POOR);
                }
                if client.tracked_paths.remove(&path_id) {
                    client.paths[&path_id]
                        .abandon(PathAbandonment::Local { at, error }, &mut wakes);
                    self.collect_observers(&mut wakes);
                }
            }
            MechanismPhase::Entity(entity) => {
                entity.clear_path(path_id, &mut wakes);
                if let Some(path) = entity.probe_paths.get(&path_id) {
                    path.abandon(PathAbandonment::Local { at, error }, &mut wakes);
                }
                self.collect_observers(&mut wakes);
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn on_path_validated(&mut self, path_id: PathId, at: I) {
        self.on_link_path_validated(path_id, None, None, at);
    }

    pub(crate) fn on_link_path_validated(
        &mut self,
        path_id: PathId,
        link: Option<&LinkId<(), ()>>,
        peer_ip: Option<IpAddr>,
        at: I,
    ) {
        let mut wakes = ObserverWakes::default();
        let mut client_target_lifted = false;
        if let Some(validated_link) = link {
            match &mut self.phase {
                MechanismPhase::Entity(entity) => {
                    entity
                        .prepayments
                        .on_link_validated(validated_link, peer_ip);
                }
                MechanismPhase::Client(client) => {
                    client_target_lifted = client
                        .prepayments
                        .on_link_validated(validated_link, peer_ip);
                }
                MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
            }
        }
        if path_id == PathId::ZERO {
            if client_target_lifted {
                self.collect_observers(&mut wakes);
            }
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                let validated = client.tracked_paths.contains(&path_id)
                    && client.paths[&path_id].validate(at, &mut wakes);
                if validated || client_target_lifted {
                    self.collect_observers(&mut wakes);
                }
            }
            MechanismPhase::Entity(entity) => {
                if let Some(path) = entity.probe_paths.get(&path_id) {
                    path.validate(at, &mut wakes);
                }
                self.collect_observers(&mut wakes);
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_link_path_ended(&mut self, path_id: PathId, link: &LinkId<(), ()>) {
        match &mut self.phase {
            MechanismPhase::Entity(entity) => {
                entity.prepayments.on_link_path_ended(path_id, link);
            }
            MechanismPhase::Client(client) => {
                client.prepayments.on_link_path_ended(path_id, link);
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_link_entry_ended(&mut self, link: &LinkId<(), ()>) {
        match &mut self.phase {
            MechanismPhase::Entity(entity) => {
                entity.prepayments.on_link_entry_ended(link);
            }
            MechanismPhase::Client(client) => {
                client.prepayments.on_link_entry_ended(link);
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_link_path_started(&mut self, path_id: PathId) {
        let mut wakes = ObserverWakes::default();
        if let Some(entity) = self.entity_mut()
            && entity.cancel_probe(path_id, EntityProbeOutcome::PathOpened, &mut wakes)
        {
            self.collect_observers(&mut wakes);
        }
    }

    pub(crate) fn on_path_validation_failed(
        &mut self,
        path_id: PathId,
        reason: PathAbandonment<I>,
    ) -> ObserverWakes {
        let mut wakes = ObserverWakes::default();
        if path_id == PathId::ZERO {
            return wakes;
        }
        if let Some(entity) = self.entity() {
            if let Some(path) = entity.probe_paths.get(&path_id) {
                path.abandon(reason, &mut wakes);
                self.collect_observers(&mut wakes);
            }
            return wakes;
        }
        let Some(client) = self.client_mut() else {
            return wakes;
        };
        if !client.pairing.is_abandoned(path_id) {
            client
                .pairing
                .on_path_abandoned(path_id, PATH_UNSTABLE_OR_POOR);
            if client.tracked_paths.remove(&path_id) {
                client.paths[&path_id].abandon(reason, &mut wakes);
            }
            self.collect_observers(&mut wakes);
        }
        wakes
    }

    pub(crate) fn on_opening_candidates_exhausted(
        &mut self,
        path_id: PathId,
        at: I,
    ) -> Option<ObserverWakes>
    where
        I: Copy,
    {
        if path_id == PathId::ZERO {
            return None;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if !client.tracked_paths.contains(&path_id)
                    || client.paths[&path_id].snapshot().validated_at.is_some()
                {
                    return None;
                }
                Some(self.on_path_validation_failed(
                    path_id,
                    PathAbandonment::CandidatesExhausted { at },
                ))
            }
            MechanismPhase::Entity(entity) => {
                let path = entity.probe_paths.get(&path_id)?;
                let facts = path.snapshot();
                if facts.validated_at.is_some() || facts.abandoned.is_some() || facts.end.is_some()
                {
                    return None;
                }
                let mut wakes = ObserverWakes::default();
                path.abandon(PathAbandonment::CandidatesExhausted { at }, &mut wakes);
                self.collect_observers(&mut wakes);
                Some(wakes)
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => None,
        }
    }

    pub(crate) fn on_logical_path_started(
        &mut self,
        path_id: PathId,
        current_status: EntityPathStatus,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Option<TransportErrorCode>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        if path_id == PathId::ZERO {
            return None;
        }
        let entity = self.entity_mut()?;
        entity.started_paths.insert(path_id);
        if let Some(error) = entity.pending_abandons.remove(&path_id) {
            entity.pending_ready_pairs.remove(&path_id);
            return Some(error);
        }
        let deferred = entity.pending_ready_pairs.remove(&path_id);
        let addresses = entity.pairing.seen_addresses(path_id)?;
        let Some(candidate) = entity.publish_table.lookup_current(addresses.entity()) else {
            return Some(CANDIDATE_ADDRESS_WITHDRAWN);
        };
        let req = entity.quota.config().prepaid_per_probe();
        if deferred
            && current_status == EntityPathStatus::UnusedOrPrepared
            && candidate.reachability == Reachability::Punch
            && entity.pending_probes.len() < MAX_PENDING_PROBES
            && entity
                .quota
                .check_charge_entity_with(now, &mut checked_add)
                .is_ok()
            && entity
                .prepayments
                .can_queue_probe(addresses, req, now, checked_add)
        {
            entity.pending_probes.push_back(PendingProbe::new(
                path_id,
                addresses,
                &entity.delivery,
            ));
            self.wake_observers();
        }
        None
    }

    pub(crate) fn on_path_retired(&mut self, path_id: PathId, at: I) {
        let mut wakes = ObserverWakes::default();
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                client.pairing.on_path_retired(path_id);
                client.tracked_paths.remove(&path_id);
                client.prepayments.on_path_ended(path_id);
                if let Some(path) = client.paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at }, &mut wakes);
                }
                self.collect_observers(&mut wakes);
            }
            MechanismPhase::Entity(entity) => {
                // Keep `entity.pairing` seen_pairs until the PathEntry itself
                // ends (`on_path_entry_ended` / `prune_ended_entity_paths`) so
                // conflicting PAIR_PATH frames arriving during PathIdStatus::Held
                // are still rejected with PROTOCOL_VIOLATION.
                let mut changed = entity.clear_path(path_id, &mut wakes);
                entity.prepayments.on_path_ended(path_id);
                if let Some(path) = entity.probe_paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at }, &mut wakes);
                    changed = true;
                }
                if changed {
                    self.collect_observers(&mut wakes);
                }
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_path_entry_ended(&mut self, path_id: PathId, at: I) {
        let mut wakes = ObserverWakes::default();
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if client.paths.contains_key(&path_id) {
                    self.on_path_retired(path_id, at);
                } else {
                    client.prepayments.on_path_ended(path_id);
                }
            }
            MechanismPhase::Entity(entity) => {
                let removed_pair = entity.pairing.seen_addresses(path_id).is_some();
                entity.pairing.on_path_retired(path_id);
                let changed = entity.clear_path(path_id, &mut wakes)
                    || removed_pair
                    || entity.probe_paths.contains_key(&path_id);
                entity.prepayments.on_path_ended(path_id);
                if let Some(path) = entity.probe_paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at }, &mut wakes);
                }
                if changed {
                    self.collect_observers(&mut wakes);
                }
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }
}
