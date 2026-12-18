//! `REQUEST_PAIRING` upgrade-only state and entity/client pairing cores.

use core::net::SocketAddr;
use core::ops::Sub;
use core::time::Duration;
use std::collections::BTreeMap;

use nitori_clock::MonotonicClock;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::{ResultExt, Snafu};
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::pair_path::{PairAddresses, PairPathFrame};
use yukari_wire::frame::request_pairing::RequestPairingFrame;
use yukari_wire::reachability::Reachability;

use crate::policy::AddressFilterPolicy;
use crate::publish_table::{PublishTable, PublishedCandidate};
use crate::quota::{ProbePrepayment, ProbeTokenBucket, QuotaExhaustedError};

/// Default upper bound on per-address `CANDIDATE_ADDRESS_WITHDRAWN` block
/// entries retained by [`ClientPairingCore`].
pub const DEFAULT_MAX_WITHDRAWN_BLOCKS: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum PairingRequestLevel {
    #[default]
    None,
    Optional,
    Required,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RequestTransmission {
    #[default]
    Idle,
    PendingSend,
    InFlight {
        required: bool,
    },
}

/// Entity-side `REQUEST_PAIRING` state machine.
///
/// Pairing requests only escalate (`None -> Optional/Required`,
/// `Optional -> Required`) and are never downgraded or revoked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestPairingSender {
    level: PairingRequestLevel,
    transmission: RequestTransmission,
}

impl RequestPairingSender {
    /// Creates an idle sender with no pairing request queued.
    pub const fn new() -> Self {
        Self {
            level: PairingRequestLevel::None,
            transmission: RequestTransmission::Idle,
        }
    }

    /// Requests pairing (`required = false` for `Optional`, `true` for
    /// `Required`).
    ///
    /// Escalating from `None` or `Optional` queues a new frame; calling
    /// `request(false)` once `Required` is a no-op and never downgrades.
    pub fn request(&mut self, required: bool) {
        let desired = if required {
            PairingRequestLevel::Required
        } else {
            PairingRequestLevel::Optional
        };
        if desired > self.level {
            self.level = desired;
            self.transmission = RequestTransmission::PendingSend;
        }
    }

    /// Peeks at a pending `REQUEST_PAIRING` frame without marking it in flight.
    pub const fn peek_pending_frame(&self) -> Option<RequestPairingFrame> {
        if !matches!(self.transmission, RequestTransmission::PendingSend) {
            return None;
        }
        Some(RequestPairingFrame::new(matches!(
            self.level,
            PairingRequestLevel::Required
        )))
    }

    /// Takes a pending `REQUEST_PAIRING` frame to transmit and marks it in
    /// flight.
    pub fn take_pending_frame(&mut self) -> Option<RequestPairingFrame> {
        let frame = self.peek_pending_frame()?;
        self.transmission = RequestTransmission::InFlight {
            required: frame.is_required(),
        };
        Some(frame)
    }

    /// Marks `frame` acknowledged if it matches the currently in-flight or
    /// re-queued pending level (tolerating spurious loss reordering).
    pub fn on_frame_acked(&mut self, frame: RequestPairingFrame) {
        let current_required = self.level == PairingRequestLevel::Required;
        if frame.is_required() == current_required
            && (self.transmission
                == RequestTransmission::InFlight {
                    required: frame.is_required(),
                }
                || self.transmission == RequestTransmission::PendingSend)
        {
            self.transmission = RequestTransmission::Idle;
        }
    }

    /// Re-queues `frame` on packet loss only if it has not been superseded by
    /// an escalation to `Required`.
    pub fn on_frame_lost(&mut self, frame: RequestPairingFrame) {
        let current_required = self.level == PairingRequestLevel::Required;
        if self.transmission
            == (RequestTransmission::InFlight {
                required: frame.is_required(),
            })
            && frame.is_required() == current_required
        {
            self.transmission = RequestTransmission::PendingSend;
        }
    }

    /// Returns `true` if `Required` pairing has been requested.
    pub const fn is_required(&self) -> bool {
        matches!(self.level, PairingRequestLevel::Required)
    }

    /// Returns `true` if any pairing request (`Optional` or `Required`) has been
    /// issued.
    pub const fn has_requested(&self) -> bool {
        !matches!(self.level, PairingRequestLevel::None)
    }
}

/// Client-side receiver for `REQUEST_PAIRING` frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestPairingReceiver {
    level: PairingRequestLevel,
}

impl RequestPairingReceiver {
    /// Creates a receiver in the unrequested state.
    pub const fn new() -> Self {
        Self {
            level: PairingRequestLevel::None,
        }
    }

    /// Applies an incoming `REQUEST_PAIRING` frame, returning `true` if it
    /// raised the recorded request level.
    ///
    /// Receiving `Optional` after `Required` never downgrades the state.
    pub fn on_frame(&mut self, frame: RequestPairingFrame) -> bool {
        let incoming = if frame.is_required() {
            PairingRequestLevel::Required
        } else {
            PairingRequestLevel::Optional
        };
        if incoming > self.level {
            self.level = incoming;
            true
        } else {
            false
        }
    }

    /// Returns `true` if any `REQUEST_PAIRING` frame has been received.
    pub const fn has_requested(&self) -> bool {
        !matches!(self.level, PairingRequestLevel::None)
    }

    /// Returns `true` if `REQUEST_PAIRING` with `required = true` has been
    /// received.
    pub const fn is_required(&self) -> bool {
        matches!(self.level, PairingRequestLevel::Required)
    }
}

/// Multipath path status observed by the entity when processing a `PAIR_PATH`
/// frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntityPathStatus {
    /// `path_id` exceeds the entity's advertised `MAX_PATH_ID` limit.
    ExceedsLocalLimit,
    /// `path_id` is within limit and either unused or prepared without prior
    /// client packet arrival.
    UnusedOrPrepared,
    /// `path_id` was already opened by a packet arriving directly from the
    /// client.
    OpenedByClientPacket,
    /// `path_id` has already been abandoned by either endpoint.
    Abandoned,
}

/// Action required on the entity side after validating a `PAIR_PATH` frame.
#[derive(Debug, PartialEq, Eq)]
pub enum EntityPairAction<Local = SocketAddr> {
    /// Duplicate or abandoned path pairing; ignore without error.
    Ignore,
    /// Candidate address is absent from the entity's current publish table;
    /// abandon `path_id` with `error` without closing the connection.
    AbandonPath {
        /// Path identifier from the `PAIR_PATH` frame.
        path_id: PathId,
        /// Abandon error code (e.g. `CANDIDATE_ADDRESS_WITHDRAWN`).
        error: TransportErrorCode,
    },
    /// Accept the pairing without sending an active entity-initiated probe,
    /// responding only to received client packets.
    AcceptWithoutActiveProbe {
        /// Path identifier from the `PAIR_PATH` frame.
        path_id: PathId,
    },
    /// Send an active probe from `local` toward `client` using the debited
    /// [`ProbePrepayment`] voucher.
    ActiveProbe {
        /// Path identifier from the `PAIR_PATH` frame.
        path_id: PathId,
        /// Entity local socket associated with the candidate address.
        local: Local,
        /// Target client socket address from `PAIR_PATH`.
        client: SocketAddr,
        /// Capability voucher proving probe quota was debited.
        prepayment: ProbePrepayment,
    },
}

/// Attempted to target initial path `0` in `PAIR_PATH`, which is forbidden
/// (`PROTOCOL_VIOLATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("initial path zero cannot be used for PAIR_PATH"))]
pub struct InitialPathForbiddenError;

/// Protocol violations detected when validating an incoming `PAIR_PATH` frame
/// (`PROTOCOL_VIOLATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(pair_path_protocol_error), visibility(pub(crate)))]
pub enum PairPathProtocolError {
    /// `PAIR_PATH` named initial path `0`, which is forbidden.
    #[snafu(display("rejected incoming PAIR_PATH"))]
    InitialPathForbidden {
        /// Underlying initial path `0` violation.
        source: InitialPathForbiddenError,
    },
    /// `PAIR_PATH` named a `path_id` exceeding the local `MAX_PATH_ID` limit.
    #[snafu(display("PAIR_PATH path identifier {path_id} exceeds local path ID limit"))]
    PathIdExceedsLimit {
        /// Offending path identifier.
        path_id: PathId,
    },
    /// `PAIR_PATH` reused `path_id` with different addresses.
    #[snafu(display("conflicting PAIR_PATH addresses for path identifier {path_id}"))]
    ConflictingPairPath {
        /// Conflicting path identifier.
        path_id: PathId,
    },
}

impl PairPathProtocolError {
    /// The QUIC transport error code for all `PAIR_PATH` protocol violations
    /// ([`TransportErrorCode::PROTOCOL_VIOLATION`]).
    pub const fn transport_error_code(self) -> TransportErrorCode {
        TransportErrorCode::PROTOCOL_VIOLATION
    }
}

/// Entity-side protocol state machine validating incoming `PAIR_PATH` frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityPairingCore<Local = SocketAddr> {
    seen_pairs: BTreeMap<PathId, PairAddresses>,
    _marker: core::marker::PhantomData<fn() -> Local>,
}

impl<Local> Default for EntityPairingCore<Local> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Local> EntityPairingCore<Local> {
    /// Creates an empty entity pairing state machine.
    pub fn new() -> Self {
        Self {
            seen_pairs: BTreeMap::new(),
            _marker: core::marker::PhantomData,
        }
    }

    /// Processes an incoming `PAIR_PATH` frame per Yukari wire-format §6.4.
    ///
    /// # Errors
    ///
    /// Returns [`PairPathProtocolError`] (`PROTOCOL_VIOLATION`) if `path_id` is
    /// zero, exceeds the entity's local limit, or conflicts with an earlier
    /// `PAIR_PATH` for the same `path_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn on_pair_path<C>(
        &mut self,
        frame: &PairPathFrame,
        path_status: EntityPathStatus,
        published: &PublishTable<Local>,
        quota: &mut ProbeTokenBucket<C::Instant>,
        filter: &AddressFilterPolicy,
        clock: &C,
        now: C::Instant,
    ) -> Result<EntityPairAction<Local>, PairPathProtocolError>
    where
        Local: Clone,
        C: MonotonicClock,
    {
        self.on_pair_path_with(
            frame,
            path_status,
            published,
            quota,
            filter,
            now,
            |at, by| clock.checked_add(at, by),
        )
    }

    /// Returns the recorded addresses for `path_id`, if already seen.
    pub(crate) fn seen_addresses(&self, path_id: PathId) -> Option<PairAddresses> {
        self.seen_pairs.get(&path_id).copied()
    }

    /// Retains only tracked `seen_pairs` entries satisfying `keep`.
    pub(crate) fn retain_paths(&mut self, mut keep: impl FnMut(&PathId) -> bool) {
        self.seen_pairs.retain(|path_id, _| keep(path_id));
    }

    fn validate_and_record_pair<'p>(
        &mut self,
        frame: &PairPathFrame,
        path_status: EntityPathStatus,
        published: &'p PublishTable<Local>,
    ) -> Result<Result<&'p PublishedCandidate<Local>, EntityPairAction<Local>>, PairPathProtocolError>
    {
        let path_id = frame.path_id().get();
        if path_id == PathId::ZERO {
            return Err(PairPathProtocolError::InitialPathForbidden {
                source: InitialPathForbiddenError,
            });
        }
        if path_status == EntityPathStatus::ExceedsLocalLimit {
            return Err(PairPathProtocolError::PathIdExceedsLimit { path_id });
        }

        let addresses = frame.addresses();
        if let Some(&previous) = self.seen_pairs.get(&path_id) {
            if previous != addresses {
                return Err(PairPathProtocolError::ConflictingPairPath { path_id });
            }
            return Ok(Err(EntityPairAction::Ignore));
        }

        self.seen_pairs.insert(path_id, addresses);

        if path_status == EntityPathStatus::Abandoned {
            return Ok(Err(EntityPairAction::Ignore));
        }

        let Some(candidate) = published.lookup_current(addresses.entity()) else {
            return Ok(Err(EntityPairAction::AbandonPath {
                path_id,
                error: CANDIDATE_ADDRESS_WITHDRAWN,
            }));
        };

        if path_status == EntityPathStatus::OpenedByClientPacket {
            return Ok(Err(EntityPairAction::AcceptWithoutActiveProbe { path_id }));
        }

        Ok(Ok(candidate))
    }

    /// Validates and records an incoming `PAIR_PATH` frame without debiting the
    /// probe quota bucket or requesting an active entity probe.
    ///
    /// Used when queuing is degraded (e.g., pending ready or probe queues are
    /// full) or when a candidate was already withdrawn.
    pub(crate) fn record_pair_without_active_probe(
        &mut self,
        frame: &PairPathFrame,
        path_status: EntityPathStatus,
        published: &PublishTable<Local>,
    ) -> Result<EntityPairAction<Local>, PairPathProtocolError> {
        match self.validate_and_record_pair(frame, path_status, published)? {
            Ok(_) => Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: frame.path_id().get(),
            }),
            Err(action) => Ok(action),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_pair_path_with<I>(
        &mut self,
        frame: &PairPathFrame,
        path_status: EntityPathStatus,
        published: &PublishTable<Local>,
        quota: &mut ProbeTokenBucket<I>,
        filter: &AddressFilterPolicy,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<EntityPairAction<Local>, PairPathProtocolError>
    where
        Local: Clone,
        I: Ord + Copy + Sub<Output = Duration>,
    {
        let candidate = match self.validate_and_record_pair(frame, path_status, published)? {
            Ok(candidate) => candidate,
            Err(action) => return Ok(action),
        };
        let path_id = frame.path_id().get();
        let addresses = frame.addresses();

        match candidate.reachability {
            Reachability::Relay | Reachability::Open => {
                Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id })
            }
            Reachability::Punch => {
                if !filter.is_allowed(addresses.client()) {
                    return Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id });
                }
                let Some(local) = candidate.local.clone() else {
                    return Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id });
                };
                match quota.try_charge_entity_with(now, checked_add) {
                    Ok(prepayment) => Ok(EntityPairAction::ActiveProbe {
                        path_id,
                        local,
                        client: addresses.client(),
                        prepayment,
                    }),
                    Err(_) => Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id }),
                }
            }
        }
    }

    /// Removes retired `path_id` from the entity's tracked pairing history.
    pub fn on_path_retired(&mut self, path_id: PathId) {
        self.seen_pairs.remove(&path_id);
    }
}

/// Failures when starting a new client-side pairing in [`ClientPairingCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(begin_pair_error), visibility(pub(crate)))]
pub enum BeginPairError {
    /// `path_id` was `PathId::ZERO`, which cannot be paired.
    #[snafu(display("cannot start pairing"))]
    InitialPathForbidden {
        /// Underlying initial path `0` violation.
        source: InitialPathForbiddenError,
    },
    /// `path_id` has already been assigned to an earlier pairing.
    #[snafu(display("path identifier {path_id} has already been paired"))]
    DuplicatePathId {
        /// Reused path identifier.
        path_id: PathId,
    },
    /// Client probe token bucket lacked sufficient quota for the reachability
    /// tier.
    #[snafu(display("insufficient client probe quota to start pairing"))]
    QuotaExhausted {
        /// Underlying quota exhaustion details.
        source: QuotaExhaustedError,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PairFrameState {
    PendingSend,
    InFlight,
    Acked,
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientPairRecord {
    addresses: PairAddresses,
    candidate_generation: VarInt,
    state: PairFrameState,
}

/// Client-side pairing state machine tracking outbound `PAIR_PATH` frames and
/// `CANDIDATE_ADDRESS_WITHDRAWN` retry blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPairingCore {
    records: BTreeMap<PathId, ClientPairRecord>,
    withdrawn_generations: BTreeMap<SocketAddr, VarInt>,
    max_withdrawn_blocks: usize,
}

impl Default for ClientPairingCore {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientPairingCore {
    /// Creates an empty client pairing state machine using
    /// [`DEFAULT_MAX_WITHDRAWN_BLOCKS`].
    pub fn new() -> Self {
        Self::with_max_withdrawn_blocks(DEFAULT_MAX_WITHDRAWN_BLOCKS)
    }

    /// Creates an empty client pairing state machine retaining at most
    /// `max_withdrawn_blocks` address block entries.
    pub fn with_max_withdrawn_blocks(max_withdrawn_blocks: usize) -> Self {
        Self {
            records: BTreeMap::new(),
            withdrawn_generations: BTreeMap::new(),
            max_withdrawn_blocks,
        }
    }

    /// Returns the configured maximum number of retained withdrawn-address
    /// blocks.
    pub const fn max_withdrawn_blocks(&self) -> usize {
        self.max_withdrawn_blocks
    }

    /// Returns the number of currently tracked withdrawn-address blocks.
    pub fn withdrawn_block_count(&self) -> usize {
        self.withdrawn_generations.len()
    }

    /// Initiates pairing for `path_id` toward `addresses` (observed at
    /// `candidate_generation`), debiting client probe quota for `reachability`
    /// at `now` and queuing a pending `PAIR_PATH` frame for
    /// [`Self::take_pending_frame`].
    ///
    /// # Errors
    ///
    /// Returns [`BeginPairError`] if `path_id == PathId::ZERO`, `path_id` was
    /// already paired, or the client token bucket lacks quota.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_pair<C>(
        &mut self,
        path_id: PathId,
        addresses: PairAddresses,
        reachability: Reachability,
        candidate_generation: VarInt,
        quota: &mut ProbeTokenBucket<C::Instant>,
        clock: &C,
        now: C::Instant,
    ) -> Result<ProbePrepayment, BeginPairError>
    where
        C: MonotonicClock,
    {
        self.begin_pair_with(
            path_id,
            addresses,
            reachability,
            candidate_generation,
            quota,
            now,
            |at, by| clock.checked_add(at, by),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_pair_with<I>(
        &mut self,
        path_id: PathId,
        addresses: PairAddresses,
        reachability: Reachability,
        candidate_generation: VarInt,
        quota: &mut ProbeTokenBucket<I>,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<ProbePrepayment, BeginPairError>
    where
        I: Ord + Copy + Sub<Output = Duration>,
    {
        if path_id == PathId::ZERO {
            return Err(BeginPairError::InitialPathForbidden {
                source: InitialPathForbiddenError,
            });
        }
        if self.records.contains_key(&path_id) {
            return Err(BeginPairError::DuplicatePathId { path_id });
        }
        let prepayment = quota
            .try_charge_client_with(now, reachability, checked_add)
            .context(begin_pair_error::QuotaExhaustedSnafu)?;
        self.records.insert(
            path_id,
            ClientPairRecord {
                addresses,
                candidate_generation,
                state: PairFrameState::PendingSend,
            },
        );
        Ok(prepayment)
    }

    /// Peeks at the next pending `PAIR_PATH` frame without marking it in flight.
    pub fn peek_pending_frame(&self) -> Option<PairPathFrame> {
        let (&path_id, record) = self
            .records
            .iter()
            .find(|(_, rec)| rec.state == PairFrameState::PendingSend)?;
        Some(PairPathFrame::new(
            VarIntField::shortest(path_id),
            record.addresses,
        ))
    }

    /// Takes the next pending `PAIR_PATH` frame and marks it in flight.
    pub fn take_pending_frame(&mut self) -> Option<PairPathFrame> {
        let (&path_id, record) = self
            .records
            .iter_mut()
            .find(|(_, rec)| rec.state == PairFrameState::PendingSend)?;
        record.state = PairFrameState::InFlight;
        Some(PairPathFrame::new(
            VarIntField::shortest(path_id),
            record.addresses,
        ))
    }

    /// Peeks at all pending `PAIR_PATH` frames in ascending `PathId` order
    /// without marking them in flight.
    pub(crate) fn peek_all_pending_frames(&self) -> Vec<PairPathFrame> {
        self.records
            .iter()
            .filter(|(_, rec)| rec.state == PairFrameState::PendingSend)
            .map(|(&path_id, rec)| {
                PairPathFrame::new(VarIntField::shortest(path_id), rec.addresses)
            })
            .collect()
    }

    /// Returns `true` if `expected` is currently pending for its `path_id`.
    pub(crate) fn has_pending_frame(&self, expected: PairPathFrame) -> bool {
        let path_id = expected.path_id().get();
        self.records
            .get(&path_id)
            .filter(|rec| rec.state == PairFrameState::PendingSend)
            .map(|rec| PairPathFrame::new(VarIntField::shortest(path_id), rec.addresses))
            == Some(expected)
    }

    /// Marks `path_id` in flight only if it is currently pending send.
    pub(crate) fn mark_frame_in_flight(&mut self, path_id: PathId) -> bool {
        let Some(record) = self.records.get_mut(&path_id) else {
            return false;
        };
        if record.state == PairFrameState::PendingSend {
            record.state = PairFrameState::InFlight;
            true
        } else {
            false
        }
    }

    /// Marks the `PAIR_PATH` frame for `path_id` as acknowledged if it is
    /// currently in flight or re-queued pending send (tolerating spurious loss
    /// reordering).
    pub fn on_frame_acked(&mut self, path_id: PathId) {
        if let Some(record) = self.records.get_mut(&path_id)
            && matches!(
                record.state,
                PairFrameState::InFlight | PairFrameState::PendingSend
            )
        {
            record.state = PairFrameState::Acked;
        }
    }

    /// Re-queues `PAIR_PATH` for `path_id` on packet loss only if the path has
    /// not been abandoned.
    pub fn on_frame_lost(&mut self, path_id: PathId) {
        if let Some(record) = self.records.get_mut(&path_id)
            && record.state == PairFrameState::InFlight
        {
            record.state = PairFrameState::PendingSend;
        }
    }

    fn record_withdrawn_block(&mut self, address: SocketAddr, blocked_gen: VarInt) {
        if self.max_withdrawn_blocks == 0 {
            return;
        }
        if let Some(existing) = self.withdrawn_generations.get_mut(&address) {
            *existing = (*existing).max(blocked_gen);
            return;
        }
        while self.withdrawn_generations.len() >= self.max_withdrawn_blocks {
            let Some((&oldest_addr, _)) = self
                .withdrawn_generations
                .iter()
                .min_by_key(|&(&addr, &generation)| (generation, addr))
            else {
                break;
            };
            self.withdrawn_generations.remove(&oldest_addr);
        }
        self.withdrawn_generations.insert(address, blocked_gen);
    }

    /// Marks `path_id` as abandoned and stops retransmitting its `PAIR_PATH`.
    ///
    /// When `error == CANDIDATE_ADDRESS_WITHDRAWN`, records the entity candidate
    /// address with `record.candidate_generation.max(current_max_generation.unwrap_or(record.candidate_generation))`
    /// so retries are blocked until the entity advertises a strictly newer
    /// generation.
    pub fn on_path_abandoned(
        &mut self,
        path_id: PathId,
        error: TransportErrorCode,
        current_max_generation: Option<VarInt>,
    ) {
        let Some(record) = self.records.get_mut(&path_id) else {
            return;
        };
        record.state = PairFrameState::Abandoned;
        if error == CANDIDATE_ADDRESS_WITHDRAWN {
            // `CANDIDATE_ADDRESS_WITHDRAWN` carries no generation on the wire,
            // so block retries at `record.candidate_generation.max(current_max_generation)`
            // to suppress same-generation retries; the entity must use a
            // strictly larger generation if it later re-publishes the address.
            let entity_addr = record.addresses.entity();
            let blocked_gen = record
                .candidate_generation
                .max(current_max_generation.unwrap_or(record.candidate_generation));
            self.record_withdrawn_block(entity_addr, blocked_gen);
        }
    }

    /// Removes all withdrawn-address block entries whose blocked generation is
    /// strictly less than `min_generation`.
    pub fn prune_withdrawn_blocks_below(&mut self, min_generation: VarInt) {
        self.withdrawn_generations
            .retain(|_, &mut generation| generation >= min_generation);
    }

    /// Removes retired `path_id` from the client's tracked pairing records.
    pub fn on_path_retired(&mut self, path_id: PathId) {
        self.records.remove(&path_id);
    }

    /// Returns `true` if `address` was previously rejected with
    /// `CANDIDATE_ADDRESS_WITHDRAWN` and `current_generation` is not newer than
    /// the blocked generation.
    pub fn is_withdrawn_blocked(&self, address: SocketAddr, current_generation: VarInt) -> bool {
        self.withdrawn_generations
            .get(&address)
            .is_some_and(|&blocked_gen| current_generation <= blocked_gen)
    }

    /// Returns `true` if `path_id` has been marked abandoned.
    pub fn is_abandoned(&self, path_id: PathId) -> bool {
        self.records
            .get(&path_id)
            .is_some_and(|rec| rec.state == PairFrameState::Abandoned)
    }

    /// Returns `true` if at least one `PAIR_PATH` frame is pending send.
    pub fn has_pending_frames(&self) -> bool {
        self.records
            .values()
            .any(|rec| rec.state == PairFrameState::PendingSend)
    }
}

#[cfg(test)]
mod tests;
