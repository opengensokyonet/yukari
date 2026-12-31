//! Connection-tree driver state for the Yukari extension.

use core::{ops::Sub, time::Duration};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::ExternalAuthority,
    id::Numbered,
    need::{Pos, View},
};
use nitori_hetero::list::List0;
use sakuya_connection::{
    clock::InstantOf,
    kind,
    share::LogicalPathKeys,
    shared::DeferredWakes,
    start::{ConnectionStartOf, PartStarts},
    v1::Choices,
};
use sakuya_connection_multipath::paths::{PathIdStatus, Paths, State as PathState};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode};
use yukari_wire::{
    frame::request_pairing::RequestPairingFrame, transport_parameter::MaxCandidateAddresses,
};

use crate::{
    YukariArgs, YukariAuth,
    candidate_table::CandidateTable,
    negotiation::NegotiationState,
    pairing::{
        ClientPairingCore, EntityPairingCore, EntityPathStatus, RequestPairingReceiver,
        RequestPairingSender,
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
    pub(crate) prepayments: UnvalidatedPrepaymentTracker<I>,
}

/// Entity-side protocol state active once Yukari is negotiated on a server.
#[derive(Debug)]
pub(crate) struct EntityMechanismState<I> {
    delivery: DeferredWakes,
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
    pub(crate) prepayments: UnvalidatedPrepaymentTracker<I>,
}

impl<I> EntityMechanismState<I> {
    pub(crate) fn insert_pending_abandon(&mut self, path_id: PathId, error: TransportErrorCode) {
        self.pending_abandons.insert(path_id, error);
    }

    fn clear_path(&mut self, path_id: PathId, wakes: &mut ObserverWakes) -> bool {
        let started = self.started_paths.remove(&path_id);
        let abandoned = self.pending_abandons.remove(&path_id).is_some();
        let deferred = self.pending_ready_pairs.remove(&path_id);
        let cancelled = self.cancel_probe(path_id, EntityProbeOutcome::PathEnded, wakes);
        started || abandoned || deferred || cancelled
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
#[must_use = "dropping the state completes outstanding observations"]
pub struct YukariState<I> {
    pub(crate) phase: MechanismPhase<I>,
    delivery: Option<DeferredWakes>,
    control_pending: bool,
    local_config_failed: bool,
    pairing_required_close: bool,
    observations: observation::Observations,
    pub(crate) observer_epoch: u64,
}

mod entity_probe;
mod paired_path;
mod path_events;
pub(crate) mod prepayment;
use entity_probe::PendingProbe;
pub use entity_probe::{EntityProbe, EntityProbeObservation, EntityProbeOutcome, ProbeFailure};
mod observation;
pub use observation::ObserverChanged;
pub(crate) use observation::ObserverWakes;
pub use paired_path::{
    PairedPath, PairedPathEnd, PairedPathObservation, PairedPathSnapshot, PathAbandonment,
};
use prepayment::UnvalidatedPrepaymentTracker;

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
        self.collect_close(|| None, &mut ObserverWakes::teardown());
    }
}

impl<I> YukariState<I> {
    #[cfg(test)]
    pub(crate) fn new(args: YukariArgs) -> Self {
        use sakuya_connection::v1::application_handles::connection::ConnectionHandleState;
        let mut state = Self::unstarted(args);
        state.delivery = Some(ConnectionHandleState::<(), (), (), ()>::new().deferred_wakes());
        state
    }

    fn unstarted(args: YukariArgs) -> Self {
        Self {
            phase: MechanismPhase::Negotiating { args },
            delivery: None,
            control_pending: false,
            local_config_failed: false,
            pairing_required_close: false,
            observations: observation::Observations::default(),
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
                            prepayments: UnvalidatedPrepaymentTracker::for_client(),
                        });
                    }
                    Role::Server => {
                        self.phase = MechanismPhase::Entity(EntityMechanismState {
                            delivery: self.delivery().clone(),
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
                            prepayments: UnvalidatedPrepaymentTracker::for_entity(),
                        });
                    }
                }
                self.wake_observers();
            }
        }
    }

    pub(crate) fn attach_delivery(&mut self, delivery: DeferredWakes) {
        self.delivery = Some(delivery);
    }

    fn delivery(&self) -> &DeferredWakes {
        // Root constructors cannot borrow siblings. NodeStarted binds the
        // handle queue before negotiation or any application subscription.
        self.delivery.as_ref().expect("connection node started")
    }

    pub(crate) fn fail_local_configuration(&mut self) {
        self.phase = MechanismPhase::Disabled;
        self.local_config_failed = true;
        self.wake_observers();
    }

    pub(crate) fn take_local_config_failed(&mut self) -> bool {
        core::mem::replace(&mut self.local_config_failed, false)
    }

    pub(crate) const fn observer_epoch(&self) -> u64 {
        self.observer_epoch
    }

    pub(crate) fn wake_observers(&mut self) {
        self.collect_observers(&mut ObserverWakes::default());
    }

    // The timestamp is absent on driver drop, including for clocks whose
    // instant need not be Copy when the state is destroyed.
    pub(crate) fn close_observers(&mut self, at: impl Fn() -> Option<I>) {
        self.collect_close(at, &mut ObserverWakes::default());
    }

    fn collect_close(&mut self, at: impl Fn() -> Option<I>, wakes: &mut ObserverWakes) {
        match &mut self.phase {
            MechanismPhase::Client(client) => client.close_paths(at, wakes),
            MechanismPhase::Entity(entity) => entity.close_probes(at, wakes),
            MechanismPhase::Negotiating { .. } | MechanismPhase::Disabled => {}
        }
        self.collect_observers(wakes);
    }

    pub(crate) fn collect_observers(&mut self, wakes: &mut ObserverWakes) {
        self.observer_epoch = self.observer_epoch.wrapping_add(1);
        self.observations.finish_into(wakes);
    }

    pub(crate) fn prune_ended_entity_paths(
        &mut self,
        at: I,
        mut status_of: impl FnMut(PathId) -> PathIdStatus,
    ) -> ObserverWakes
    where
        I: Copy,
    {
        let mut wakes = ObserverWakes::default();
        let Some(entity) = self.entity_mut() else {
            return wakes;
        };
        let removed_pair = entity
            .pairing
            .retain_paths(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        entity
            .started_paths
            .retain(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        entity
            .prepayments
            .retain_paths(|&path_id| status_of(path_id) != PathIdStatus::Ended);
        let probes = entity.probe_paths.len();
        entity.probe_paths.retain(|&path_id, path| {
            if status_of(path_id) == PathIdStatus::Ended {
                path.end(PairedPathEnd::Retired { at }, &mut wakes);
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
                probe.cancel(EntityProbeOutcome::PathEnded, &mut wakes);
                return false;
            }
            true
        });
        if removed_pair
            || entity.probe_paths.len() != probes
            || entity.pending_probes.len() != before
        {
            self.collect_observers(&mut wakes);
        }
        wakes
    }

    pub(crate) fn mark_control_pending(&mut self) {
        self.control_pending = true;
    }

    pub(crate) fn take_control_pending(&mut self) -> bool {
        core::mem::take(&mut self.control_pending)
    }

    pub(crate) fn request_pairing_required_close(&mut self) {
        self.pairing_required_close = true;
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
        Self::unstarted(own.clone())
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
