//! Connection-tree driver state for the Yukari extension.

use core::{ops::Sub, task::Waker, time::Duration};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::ExternalAuthority,
    id::Numbered,
    need::{ComponentWaker, Pos, View},
};
use nitori_hetero::list::List0;
use sakuya_connection::{
    clock::InstantOf,
    kind,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::Choices,
};
use sakuya_connection_multipath::paths::{PathIdStatus, Paths, State as PathState};
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode};
use yukari_wire::{
    error::CANDIDATE_ADDRESS_WITHDRAWN,
    frame::{pair_path::PairPathFrame, request_pairing::RequestPairingFrame},
    reachability::Reachability,
    transport_parameter::MaxCandidateAddresses,
};

use crate::{
    YukariArgs, YukariAuth,
    candidate_table::CandidateTable,
    negotiation::NegotiationState,
    pairing::{
        ClientPairingCore, EntityPairAction, EntityPairingCore, EntityPathStatus,
        PairPathProtocolError, RequestPairingReceiver, RequestPairingSender,
    },
    policy::AddressFilterPolicy,
    publish_table::{OutboundCandidateFrame, PublishTable},
    quota::ProbeTokenBucket,
    sending::{YukariControlIntent, YukariControlSummary},
};

pub(crate) const MAX_PENDING_READY_PAIRS: usize = 64;
pub(crate) const MAX_PENDING_PROBES: usize = 16;

pub(crate) fn entity_path_status<F>(paths: &Paths<F>, path_id: PathId) -> EntityPathStatus {
    if path_id > paths.local_limit() {
        EntityPathStatus::ExceedsLocalLimit
    } else {
        match paths.target(path_id) {
            PathIdStatus::Held | PathIdStatus::Ended => EntityPathStatus::Abandoned,
            PathIdStatus::Unused | PathIdStatus::Live(PathState::Prepared) => {
                EntityPathStatus::UnusedOrPrepared
            }
            PathIdStatus::Live(PathState::Claimed | PathState::Open) => {
                EntityPathStatus::OpenedByClientPacket
            }
        }
    }
}

/// Connection-tree [`YukariState`] specialized for choices `T`.
pub type YukariStateOf<T> = YukariState<InstantOf<T>>;

/// Client-side protocol state active once Yukari is negotiated on a client.
#[derive(Debug)]
pub(crate) struct ClientMechanismState<I> {
    pub(crate) candidates: CandidateTable,
    pub(crate) pairing: ClientPairingCore,
    pub(crate) request_pairing: RequestPairingReceiver,
    pub(crate) quota: ProbeTokenBucket<I>,
    pub(crate) address_filter: AddressFilterPolicy,
    // Keep every committed pairing until retirement. Only paths that
    // have not yet been abandoned remain eligible for pings and ACKs.
    paths: BTreeMap<PathId, PairedPath<I>>,
    pub(crate) tracked_paths: BTreeSet<PathId>,
}

/// Entity-side protocol state active once Yukari is negotiated on a server.
#[derive(Debug)]
pub(crate) struct EntityMechanismState<I> {
    pub(crate) max_candidate_addresses: MaxCandidateAddresses,
    pub(crate) publish_table: PublishTable,
    pub(crate) pairing: EntityPairingCore,
    pub(crate) request_pairing: RequestPairingSender,
    pub(crate) quota: ProbeTokenBucket<I>,
    pub(crate) address_filter: AddressFilterPolicy,
    pub(crate) quota_epoch: u64,
    pub(crate) pending_abandons: BTreeMap<PathId, TransportErrorCode>,
    pending_ready_pairs: BTreeSet<PathId>,
    pub(crate) pending_probes: VecDeque<PendingProbe<I>>,
    pub(crate) probe_paths: BTreeMap<PathId, PairedPath<I>>,
    pub(crate) started_paths: BTreeSet<PathId>,
    pub(crate) prepayments: EntityPrepaymentTracker,
}

impl<I> EntityMechanismState<I> {
    // Decide eligibility at receipt. Only the path ID needs to wait: the
    // pairing core already holds the addresses and rejects conflicting frames.
    pub(crate) fn defer_pair(
        &mut self,
        frame: &PairPathFrame,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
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
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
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
        self.pairing.on_pair_path_with(
            frame,
            status,
            &self.publish_table,
            &mut self.quota,
            &self.address_filter,
            now,
            checked_add,
        )
    }

    pub(crate) fn pair_on_ready_path(
        &mut self,
        frame: &PairPathFrame,
        status: EntityPathStatus,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<EntityPairAction, PairPathProtocolError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        let action = self.receive_pair(frame, status, now, checked_add)?;
        if let EntityPairAction::ActiveProbe { path_id, addresses } = action {
            self.pending_probes
                .push_back(PendingProbe::new(path_id, addresses));
        }
        Ok(action)
    }

    pub(crate) fn insert_pending_abandon(&mut self, path_id: PathId, error: TransportErrorCode) {
        self.pending_abandons.insert(path_id, error);
    }

    fn clear_path(&mut self, path_id: PathId) {
        self.started_paths.remove(&path_id);
        self.pending_abandons.remove(&path_id);
        self.pending_ready_pairs.remove(&path_id);
        self.cancel_probe(path_id, EntityProbeOutcome::PathEnded);
    }
}

pub(crate) enum MechanismPhase<I> {
    Negotiating { args: YukariArgs },
    Disabled,
    Client(ClientMechanismState<I>),
    Entity(EntityMechanismState<I>),
}

/// Connection-node component holding the live Yukari protocol state,
/// signaling queues, and internal wakeups.
pub struct YukariState<I> {
    pub(crate) phase: MechanismPhase<I>,
    pub(crate) actor_waker: Option<ComponentWaker>,
    pub(crate) control_pending: bool,
    pub(crate) pairing_required_close: bool,
    observations: observation::Observations,
    pub(crate) observer_wakers: Vec<Waker>,
    pub(crate) observer_epoch: u64,
}

mod entity_probe;
mod paired_path;
mod prepayment;
use entity_probe::PendingProbe;
pub use entity_probe::{EntityProbe, EntityProbeObservation, EntityProbeOutcome, ProbeFailure};
mod observation;
pub use observation::ObserverChanged;
pub use paired_path::{
    PairedPath, PairedPathEnd, PairedPathObservation, PairedPathSnapshot, PathAbandonment,
};
use prepayment::EntityPrepaymentTracker;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct YukariState;
}

impl<I> Numbered for YukariState<I> {
    type Number = <number::YukariState as Numbered>::Number;
}

impl<I> ExternalAuthority for YukariState<I> {
    type Authority = YukariAuth;
}

impl<I> Drop for YukariState<I> {
    fn drop(&mut self) {
        self.wake_observers();
    }
}

impl<I> YukariState<I> {
    pub(crate) fn new(args: YukariArgs) -> Self {
        Self {
            phase: MechanismPhase::Negotiating { args },
            actor_waker: None,
            control_pending: false,
            pairing_required_close: false,
            observations: observation::Observations::default(),
            observer_wakers: Vec::new(),
            observer_epoch: 0,
        }
    }

    pub(crate) fn is_negotiating(&self) -> bool {
        matches!(self.phase, MechanismPhase::Negotiating { .. })
    }

    pub(crate) fn is_enabled(&self) -> bool {
        matches!(
            self.phase,
            MechanismPhase::Client(_) | MechanismPhase::Entity(_)
        )
    }

    pub(crate) fn negotiation_state(&self) -> Option<NegotiationState> {
        match &self.phase {
            MechanismPhase::Negotiating { .. } => None,
            MechanismPhase::Disabled => Some(NegotiationState::Disabled),
            MechanismPhase::Client(client) => Some(NegotiationState::Enabled {
                max_candidate_addresses: client.candidates.limit(),
            }),
            MechanismPhase::Entity(entity) => Some(NegotiationState::Enabled {
                max_candidate_addresses: entity.max_candidate_addresses,
            }),
        }
    }

    pub(crate) fn client(&self) -> Option<&ClientMechanismState<I>> {
        match &self.phase {
            MechanismPhase::Client(client) => Some(client),
            _ => None,
        }
    }

    pub(crate) fn client_mut(&mut self) -> Option<&mut ClientMechanismState<I>> {
        match &mut self.phase {
            MechanismPhase::Client(client) => Some(client),
            _ => None,
        }
    }

    pub(crate) fn entity(&self) -> Option<&EntityMechanismState<I>> {
        match &self.phase {
            MechanismPhase::Entity(entity) => Some(entity),
            _ => None,
        }
    }

    pub(crate) fn entity_mut(&mut self) -> Option<&mut EntityMechanismState<I>> {
        match &mut self.phase {
            MechanismPhase::Entity(entity) => Some(entity),
            _ => None,
        }
    }

    pub(crate) fn finish_negotiation(&mut self, role: Role, outcome: NegotiationState, now: I)
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        if !self.is_negotiating() {
            return;
        }
        let MechanismPhase::Negotiating { args } =
            core::mem::replace(&mut self.phase, MechanismPhase::Disabled)
        else {
            unreachable!("checked is_negotiating");
        };
        match outcome {
            NegotiationState::Disabled => {
                self.phase = MechanismPhase::Disabled;
                self.wake_observers();
            }
            NegotiationState::Enabled {
                max_candidate_addresses,
            } => {
                match role {
                    Role::Client => {
                        self.phase = MechanismPhase::Client(ClientMechanismState {
                            candidates: CandidateTable::new(max_candidate_addresses),
                            pairing: ClientPairingCore::with_max_withdrawn_blocks(
                                args.max_withdrawn_blocks(),
                            ),
                            request_pairing: RequestPairingReceiver::new(),
                            quota: ProbeTokenBucket::new(args.quota(), now),
                            address_filter: args.address_filter(),
                            paths: BTreeMap::new(),
                            tracked_paths: BTreeSet::new(),
                        });
                    }
                    Role::Server => {
                        self.phase = MechanismPhase::Entity(EntityMechanismState {
                            max_candidate_addresses,
                            publish_table: PublishTable::new(max_candidate_addresses),
                            pairing: EntityPairingCore::new(),
                            request_pairing: RequestPairingSender::new(),
                            quota: ProbeTokenBucket::new(args.quota(), now),
                            address_filter: args.address_filter(),
                            quota_epoch: 0,
                            pending_abandons: BTreeMap::new(),
                            pending_ready_pairs: BTreeSet::new(),
                            pending_probes: VecDeque::new(),
                            probe_paths: BTreeMap::new(),
                            started_paths: BTreeSet::new(),
                            prepayments: EntityPrepaymentTracker::new(),
                        });
                    }
                }
                self.wake_observers();
            }
        }
    }

    pub(crate) fn set_actor_waker(&mut self, waker: ComponentWaker) {
        self.actor_waker = Some(waker);
    }

    pub(crate) fn register_observer_waker(&mut self, waker: &Waker) {
        if !self.has_observer_waker(waker) {
            self.observer_wakers.push(waker.clone());
        }
    }

    pub(crate) fn has_observer_waker(&self, waker: &Waker) -> bool {
        self.observer_wakers
            .iter()
            .any(|existing| existing.will_wake(waker))
    }

    pub(crate) fn fail_local_configuration(&mut self) {
        self.phase = MechanismPhase::Disabled;
        self.wake_observers();
    }

    pub(crate) const fn observer_epoch(&self) -> u64 {
        self.observer_epoch
    }

    pub(crate) fn wake_observers(&mut self) {
        self.observer_epoch = self.observer_epoch.wrapping_add(1);
        self.observations.notify();
        for waker in self.observer_wakers.drain(..) {
            waker.wake();
        }
    }

    pub(crate) fn prune_ended_entity_paths(
        &mut self,
        at: I,
        mut status_of: impl FnMut(PathId) -> PathIdStatus,
    ) where
        I: Copy,
    {
        let Some(entity) = self.entity_mut() else {
            return;
        };
        entity
            .pairing
            .retain_paths(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        entity
            .started_paths
            .retain(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        entity
            .prepayments
            .retain_paths(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        entity.probe_paths.retain(|&path_id, path| {
            if status_of(path_id) == PathIdStatus::Ended {
                path.end(PairedPathEnd::Retired { at });
                return false;
            }
            true
        });
        entity.pending_abandons.retain(|&path_id, _| {
            !matches!(status_of(path_id), PathIdStatus::Held | PathIdStatus::Ended)
        });
        entity.pending_ready_pairs.retain(|&path_id| {
            !matches!(status_of(path_id), PathIdStatus::Held | PathIdStatus::Ended)
        });
        let before = entity.pending_probes.len();
        entity.pending_probes.retain(|probe| {
            if matches!(
                status_of(probe.request.path_id()),
                PathIdStatus::Held | PathIdStatus::Ended
            ) {
                probe.cancel(EntityProbeOutcome::PathEnded);
                return false;
            }
            true
        });
        if entity.pending_probes.len() != before {
            self.wake_observers();
        }
    }

    pub(crate) fn mark_control_pending(&mut self) -> Option<ComponentWaker> {
        self.control_pending = true;
        self.actor_waker
    }

    pub(crate) fn take_control_pending(&mut self) -> bool {
        core::mem::take(&mut self.control_pending)
    }

    pub(crate) fn request_pairing_required_close(&mut self) -> Option<ComponentWaker> {
        self.pairing_required_close = true;
        self.actor_waker
    }

    pub(crate) fn take_pairing_required_close(&mut self) -> bool {
        core::mem::take(&mut self.pairing_required_close)
    }

    pub(crate) fn peek_pending_intents(&self) -> Vec<YukariControlIntent> {
        let mut intents = Vec::new();
        match &self.phase {
            MechanismPhase::Client(client) => {
                for frame in client.pairing.peek_all_pending_frames() {
                    intents.push(YukariControlIntent::PairPath(frame));
                }
            }
            MechanismPhase::Entity(entity) => {
                if let Some(frame) = entity.request_pairing.peek_pending_frame() {
                    intents.push(YukariControlIntent::RequestPairing(frame));
                }
                for outbound in entity.publish_table.peek_all_pending_frames() {
                    intents.push(match outbound {
                        OutboundCandidateFrame::Candidate(frame) => {
                            YukariControlIntent::CandidateAddress(frame)
                        }
                        OutboundCandidateFrame::Withdraw(frame) => {
                            YukariControlIntent::WithdrawCandidateAddress(frame)
                        }
                    });
                }
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
        intents
    }

    pub(crate) fn has_pending_control(&self) -> bool {
        match &self.phase {
            MechanismPhase::Client(client) => client.pairing.has_pending_frames(),
            MechanismPhase::Entity(entity) => {
                entity.request_pairing.peek_pending_frame().is_some()
                    || entity.publish_table.has_pending_frames()
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => false,
        }
    }

    pub(crate) fn on_control_delivered(&mut self, summary: YukariControlSummary) {
        match (&mut self.phase, summary) {
            (MechanismPhase::Client(client), YukariControlSummary::PairPath { path_id }) => {
                client.pairing.on_frame_acked(path_id);
            }
            (
                MechanismPhase::Entity(entity),
                YukariControlSummary::CandidateOrWithdraw { index, generation },
            ) => {
                entity.publish_table.on_frame_acked(index, generation);
            }
            (MechanismPhase::Entity(entity), YukariControlSummary::RequestPairing { required }) => {
                entity
                    .request_pairing
                    .on_frame_acked(RequestPairingFrame::new(required));
            }
            _ => {}
        }
    }

    pub(crate) fn on_control_lost(&mut self, summary: YukariControlSummary) -> bool {
        match (&mut self.phase, summary) {
            (MechanismPhase::Client(client), YukariControlSummary::PairPath { path_id }) => {
                client.pairing.on_frame_lost(path_id);
            }
            (
                MechanismPhase::Entity(entity),
                YukariControlSummary::CandidateOrWithdraw { index, generation },
            ) => {
                entity.publish_table.on_frame_lost(index, generation);
            }
            (MechanismPhase::Entity(entity), YukariControlSummary::RequestPairing { required }) => {
                entity
                    .request_pairing
                    .on_frame_lost(RequestPairingFrame::new(required));
            }
            _ => {}
        }
        self.has_pending_control()
    }

    pub(crate) fn on_path_abandoned(&mut self, path_id: PathId, error: TransportErrorCode, at: I) {
        if let Some(entity) = self.entity_mut() {
            entity.clear_path(path_id);
            if let Some(path) = entity.probe_paths.get(&path_id) {
                path.abandon(PathAbandonment::Peer { at, error });
            }
            self.wake_observers();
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
            path.abandon(PathAbandonment::Peer { at, error });
        }
        // A peer withdrawal can cross our own abandonment. The first path
        // result stays final, but selection must recheck retry eligibility.
        if tracked || error == CANDIDATE_ADDRESS_WITHDRAWN {
            self.wake_observers();
        }
    }

    pub(crate) fn on_local_path_abandoned(
        &mut self,
        path_id: PathId,
        error: TransportErrorCode,
        at: I,
    ) {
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
                    client.paths[&path_id].abandon(PathAbandonment::Local { at, error });
                    self.wake_observers();
                }
            }
            MechanismPhase::Entity(entity) => {
                entity.clear_path(path_id);
                if let Some(path) = entity.probe_paths.get(&path_id) {
                    path.abandon(PathAbandonment::Local { at, error });
                }
                self.wake_observers();
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_path_validated(&mut self, path_id: PathId, at: I) {
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if client.tracked_paths.contains(&path_id) && client.paths[&path_id].validate(at) {
                    self.wake_observers();
                }
            }
            MechanismPhase::Entity(entity) => {
                entity
                    .prepayments
                    .on_path_validated(path_id, entity.pairing.seen_addresses(path_id));
                if let Some(path) = entity.probe_paths.get(&path_id) {
                    path.validate(at);
                }
                self.wake_observers();
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_link_path_started(&mut self, path_id: PathId) {
        if let Some(entity) = self.entity_mut()
            && entity.cancel_probe(path_id, EntityProbeOutcome::PathOpened)
        {
            self.wake_observers();
        }
    }

    pub(crate) fn on_path_validation_failed(
        &mut self,
        path_id: PathId,
        reason: PathAbandonment<I>,
    ) {
        if path_id == PathId::ZERO {
            return;
        }
        if let Some(entity) = self.entity() {
            if let Some(path) = entity.probe_paths.get(&path_id) {
                path.abandon(reason);
                self.wake_observers();
            }
            return;
        }
        let Some(client) = self.client_mut() else {
            return;
        };
        if !client.pairing.is_abandoned(path_id) {
            client
                .pairing
                .on_path_abandoned(path_id, PATH_UNSTABLE_OR_POOR);
            if client.tracked_paths.remove(&path_id) {
                client.paths[&path_id].abandon(reason);
            }
            self.wake_observers();
        }
    }

    pub(crate) fn on_opening_candidates_exhausted(&mut self, path_id: PathId, at: I) -> bool
    where
        I: Copy,
    {
        if path_id == PathId::ZERO {
            return false;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if !client.tracked_paths.contains(&path_id)
                    || client.paths[&path_id].snapshot().validated_at.is_some()
                {
                    return false;
                }
                self.on_path_validation_failed(
                    path_id,
                    PathAbandonment::CandidatesExhausted { at },
                );
                true
            }
            MechanismPhase::Entity(entity) => {
                let Some(path) = entity.probe_paths.get(&path_id) else {
                    return false;
                };
                let facts = path.snapshot();
                if facts.validated_at.is_some() || facts.abandoned.is_some() || facts.end.is_some()
                {
                    return false;
                }
                path.abandon(PathAbandonment::CandidatesExhausted { at });
                self.wake_observers();
                true
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => false,
        }
    }

    pub(crate) fn on_logical_path_started(
        &mut self,
        path_id: PathId,
        current_status: EntityPathStatus,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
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
        if deferred
            && current_status == EntityPathStatus::UnusedOrPrepared
            && candidate.reachability == Reachability::Punch
            && entity.pending_probes.len() < MAX_PENDING_PROBES
            && entity
                .quota
                .check_charge_entity_with(now, checked_add)
                .is_ok()
        {
            entity
                .pending_probes
                .push_back(PendingProbe::new(path_id, addresses));
            self.wake_observers();
        }
        None
    }

    pub(crate) fn on_path_retired(&mut self, path_id: PathId, at: I) {
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                client.pairing.on_path_retired(path_id);
                client.tracked_paths.remove(&path_id);
                if let Some(path) = client.paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at });
                }
                self.wake_observers();
            }
            MechanismPhase::Entity(entity) => {
                // Keep `entity.pairing` seen_pairs until the PathEntry itself
                // ends (`on_path_entry_ended` / `prune_ended_entity_paths`) so
                // conflicting PAIR_PATH frames arriving during PathIdStatus::Held
                // are still rejected with PROTOCOL_VIOLATION.
                entity.clear_path(path_id);
                entity.prepayments.on_path_ended(path_id);
                if let Some(path) = entity.probe_paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at });
                }
                self.wake_observers();
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }

    pub(crate) fn on_path_entry_ended(&mut self, path_id: PathId, at: I) {
        if path_id == PathId::ZERO {
            return;
        }
        match &mut self.phase {
            MechanismPhase::Client(client) => {
                if client.paths.contains_key(&path_id) {
                    self.on_path_retired(path_id, at);
                }
            }
            MechanismPhase::Entity(entity) => {
                entity.pairing.on_path_retired(path_id);
                entity.clear_path(path_id);
                entity.prepayments.on_path_ended(path_id);
                if let Some(path) = entity.probe_paths.remove(&path_id) {
                    path.end(PairedPathEnd::Retired { at });
                }
                self.wake_observers();
            }
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
    }
}

impl<I: core::fmt::Debug> core::fmt::Debug for YukariState<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("YukariState")
            .field("is_negotiating", &self.is_negotiating())
            .field("is_enabled", &self.is_enabled())
            .field("control_pending", &self.control_pending)
            .field("pairing_required_close", &self.pairing_required_close)
            .finish_non_exhaustive()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for YukariStateOf<T>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L, Args = YukariArgs>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &YukariArgs,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(own.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for YukariStateOf<T>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L, Args = YukariArgs>,
    L: PartList<L>,
{
}

#[cfg(test)]
mod tests;
