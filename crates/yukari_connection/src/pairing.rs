//! `REQUEST_PAIRING` upgrade-only state and entity/client pairing cores.

use core::net::SocketAddr;
use core::ops::{Add, Sub};
use core::time::Duration;
use std::collections::{BTreeMap, HashMap};

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::{ResultExt, Snafu};
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::pair_path::{PairAddresses, PairPathFrame};
use yukari_wire::frame::request_pairing::RequestPairingFrame;
use yukari_wire::reachability::Reachability;

use crate::publish_table::PublishTable;
use crate::quota::{ProbePrepayment, ProbeTokenBucket, QuotaExhaustedError};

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

    /// Takes a pending `REQUEST_PAIRING` frame to transmit and marks it in
    /// flight.
    pub fn take_pending_frame(&mut self) -> Option<RequestPairingFrame> {
        if self.transmission != RequestTransmission::PendingSend {
            return None;
        }
        let required = self.level == PairingRequestLevel::Required;
        self.transmission = RequestTransmission::InFlight { required };
        Some(RequestPairingFrame::new(required))
    }

    /// Marks `frame` acknowledged if it matches the currently in-flight level.
    pub fn on_frame_acked(&mut self, frame: RequestPairingFrame) {
        let current_required = self.level == PairingRequestLevel::Required;
        if self.transmission
            == (RequestTransmission::InFlight {
                required: frame.is_required(),
            })
            && frame.is_required() == current_required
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

/// Protocol violations detected when validating an incoming `PAIR_PATH` frame
/// (`PROTOCOL_VIOLATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum PairPathProtocolError {
    /// `PAIR_PATH` named initial path `0`, which is forbidden.
    #[snafu(display("PAIR_PATH cannot target initial path zero"))]
    InitialPathForbidden,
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
    pub fn on_pair_path<I>(
        &mut self,
        frame: &PairPathFrame,
        path_status: EntityPathStatus,
        published: &PublishTable<Local>,
        quota: &mut ProbeTokenBucket<I>,
        now: I,
    ) -> Result<EntityPairAction<Local>, PairPathProtocolError>
    where
        Local: Clone,
        I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    {
        let path_id = frame.path_id().get();
        if path_id == PathId::ZERO {
            return Err(PairPathProtocolError::InitialPathForbidden);
        }
        if path_status == EntityPathStatus::ExceedsLocalLimit {
            return Err(PairPathProtocolError::PathIdExceedsLimit { path_id });
        }

        let addresses = frame.addresses();
        if let Some(&previous) = self.seen_pairs.get(&path_id) {
            if previous != addresses {
                return Err(PairPathProtocolError::ConflictingPairPath { path_id });
            }
            return Ok(EntityPairAction::Ignore);
        }

        self.seen_pairs.insert(path_id, addresses);

        if path_status == EntityPathStatus::Abandoned {
            return Ok(EntityPairAction::Ignore);
        }

        let Some(candidate) = published.lookup_current(addresses.entity()) else {
            return Ok(EntityPairAction::AbandonPath {
                path_id,
                error: CANDIDATE_ADDRESS_WITHDRAWN,
            });
        };

        if path_status == EntityPathStatus::OpenedByClientPacket {
            return Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id });
        }

        match candidate.reachability {
            Reachability::Relay | Reachability::Open => {
                Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id })
            }
            Reachability::Punch => {
                let Some(local) = candidate.local.clone() else {
                    return Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id });
                };
                match quota.try_charge_entity(now) {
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
}

/// Output of [`ClientPairingCore::begin_pair`]: the `PAIR_PATH` frame to send
/// and the probe quota voucher for the initial client probe.
#[derive(Debug, PartialEq, Eq)]
pub struct StartedPair {
    /// `PAIR_PATH` frame queued for transmission.
    pub frame: PairPathFrame,
    /// Probe quota voucher debited from the client's token bucket.
    pub prepayment: ProbePrepayment,
}

/// Failures when starting a new client-side pairing in [`ClientPairingCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(begin_pair_error), visibility(pub(crate)))]
pub enum BeginPairError {
    /// `path_id` was `PathId::ZERO`, which cannot be paired.
    #[snafu(display("path identifier zero cannot be used for PAIR_PATH"))]
    InitialPathForbidden,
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
    state: PairFrameState,
}

/// Client-side pairing state machine tracking outbound `PAIR_PATH` frames and
/// `CANDIDATE_ADDRESS_WITHDRAWN` retry blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientPairingCore {
    records: BTreeMap<PathId, ClientPairRecord>,
    withdrawn_generations: HashMap<SocketAddr, VarInt>,
}

impl ClientPairingCore {
    /// Creates an empty client pairing state machine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Initiates pairing for `path_id` toward `addresses`, debiting client
    /// probe quota for `reachability` at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`BeginPairError`] if `path_id == PathId::ZERO`, `path_id` was
    /// already paired, or the client token bucket lacks quota.
    pub fn begin_pair<I>(
        &mut self,
        path_id: PathId,
        addresses: PairAddresses,
        reachability: Reachability,
        quota: &mut ProbeTokenBucket<I>,
        now: I,
    ) -> Result<StartedPair, BeginPairError>
    where
        I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    {
        if path_id == PathId::ZERO {
            return Err(BeginPairError::InitialPathForbidden);
        }
        if self.records.contains_key(&path_id) {
            return Err(BeginPairError::DuplicatePathId { path_id });
        }
        let prepayment = quota
            .try_charge_client(now, reachability)
            .context(begin_pair_error::QuotaExhaustedSnafu)?;
        self.records.insert(
            path_id,
            ClientPairRecord {
                addresses,
                state: PairFrameState::PendingSend,
            },
        );
        Ok(StartedPair {
            frame: PairPathFrame::new(VarIntField::shortest(path_id), addresses),
            prepayment,
        })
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

    /// Marks the `PAIR_PATH` frame for `path_id` as acknowledged if it is
    /// currently in flight.
    pub fn on_frame_acked(&mut self, path_id: PathId) {
        if let Some(record) = self.records.get_mut(&path_id)
            && record.state == PairFrameState::InFlight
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

    /// Marks `path_id` as abandoned and stops retransmitting its `PAIR_PATH`.
    ///
    /// When `error == CANDIDATE_ADDRESS_WITHDRAWN`, records the entity candidate
    /// address and `observed_generation` so retries are blocked until the
    /// entity advertises a strictly newer generation.
    pub fn on_path_abandoned(
        &mut self,
        path_id: PathId,
        error: TransportErrorCode,
        observed_generation: Option<VarInt>,
    ) {
        let Some(record) = self.records.get_mut(&path_id) else {
            return;
        };
        record.state = PairFrameState::Abandoned;
        if error == CANDIDATE_ADDRESS_WITHDRAWN {
            let blocked_gen = observed_generation.unwrap_or(VarInt::MAX);
            self.withdrawn_generations
                .entry(record.addresses.entity())
                .and_modify(|existing| *existing = (*existing).max(blocked_gen))
                .or_insert(blocked_gen);
        }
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
mod tests {
    use core::net::{SocketAddr, SocketAddrV4};

    use super::{
        BeginPairError, ClientPairingCore, EntityPairAction, EntityPairingCore, EntityPathStatus,
        PairPathProtocolError, RequestPairingReceiver, RequestPairingSender,
    };
    use crate::publish_table::{PublishTable, PublishedCandidate};
    use crate::quota::{ProbeQuotaConfig, ProbeTokenBucket};
    use crate::test_support::TestInstant;
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_multipath::path_id::PathId;
    use sakuya_wire_v1::transport_error::TransportErrorCode;
    use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
    use yukari_wire::frame::pair_path::{PairAddresses, PairPathFrame};
    use yukari_wire::frame::request_pairing::RequestPairingFrame;
    use yukari_wire::reachability::Reachability;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

    fn v4(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn pair_addrs(entity: &str, client: &str) -> PairAddresses {
        PairAddresses::V4 {
            entity: v4(entity),
            client: v4(client),
        }
    }

    fn pair_frame(path_id: u32, entity: &str, client: &str) -> PairPathFrame {
        PairPathFrame::new(
            VarIntField::shortest(PathId::new(path_id)),
            pair_addrs(entity, client),
        )
    }

    #[test]
    fn request_pairing_only_escalates_and_never_downgrades() {
        let mut sender = RequestPairingSender::new();
        let mut receiver = RequestPairingReceiver::new();
        assert!(!sender.has_requested());
        assert!(!sender.is_required());
        assert!(!receiver.has_requested());

        sender.request(false);
        assert!(sender.has_requested());
        assert!(!sender.is_required());
        let opt = sender.take_pending_frame().unwrap();
        assert_eq!(opt, RequestPairingFrame::OPTIONAL);
        assert!(receiver.on_frame(opt));
        assert!(receiver.has_requested());
        assert!(!receiver.is_required());

        // Escalate while Optional is in flight; old Optional loss must not resend Optional.
        sender.request(true);
        assert!(sender.is_required());
        sender.on_frame_lost(RequestPairingFrame::OPTIONAL);
        let req = sender.take_pending_frame().unwrap();
        assert_eq!(req, RequestPairingFrame::REQUIRED);

        // Calling request(false) while Required is a no-op.
        sender.request(false);
        assert!(sender.is_required());
        assert_eq!(sender.take_pending_frame(), None);

        // Loss of Required re-queues Required; ACK clears it.
        sender.on_frame_lost(RequestPairingFrame::REQUIRED);
        assert_eq!(
            sender.take_pending_frame(),
            Some(RequestPairingFrame::REQUIRED)
        );
        sender.on_frame_acked(RequestPairingFrame::REQUIRED);
        assert_eq!(sender.take_pending_frame(), None);

        // Receiver upgrades to Required and ignores stale Optional.
        assert!(receiver.on_frame(RequestPairingFrame::REQUIRED));
        assert!(receiver.is_required());
        assert!(!receiver.on_frame(RequestPairingFrame::OPTIONAL));
        assert!(receiver.is_required());
    }

    #[test]
    fn entity_pairing_all_eight_branches() {
        let limit = MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap();
        let mut published = PublishTable::<SocketAddr>::new(limit);
        published
            .set_slot(
                VarInt::from(0u8),
                PublishedCandidate {
                    address: "1.1.1.1:443".parse().unwrap(),
                    local: None,
                    reachability: Reachability::Relay,
                },
            )
            .unwrap();
        published
            .set_slot(
                VarInt::from(1u8),
                PublishedCandidate {
                    address: "8.8.8.8:443".parse().unwrap(),
                    local: Some("10.0.0.1:443".parse().unwrap()),
                    reachability: Reachability::Open,
                },
            )
            .unwrap();
        published
            .set_slot(
                VarInt::from(2u8),
                PublishedCandidate {
                    address: "9.9.9.9:5000".parse().unwrap(),
                    local: Some("10.0.0.2:5000".parse().unwrap()),
                    reachability: Reachability::Punch,
                },
            )
            .unwrap();
        published
            .set_slot(
                VarInt::from(3u8),
                PublishedCandidate {
                    address: "4.4.4.4:5000".parse().unwrap(),
                    local: None,
                    reachability: Reachability::Punch,
                },
            )
            .unwrap();

        let mut core = EntityPairingCore::new();
        let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);

        // 1. PathId::ZERO -> InitialPathForbidden (PROTOCOL_VIOLATION)
        let err0 = core
            .on_pair_path(
                &pair_frame(0, "1.1.1.1:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            )
            .unwrap_err();
        assert_eq!(err0, PairPathProtocolError::InitialPathForbidden);
        assert_eq!(
            err0.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );

        // 2. ExceedsLocalLimit -> PathIdExceedsLimit (PROTOCOL_VIOLATION)
        let err_lim = core
            .on_pair_path(
                &pair_frame(99, "1.1.1.1:443", "5.5.5.5:1000"),
                EntityPathStatus::ExceedsLocalLimit,
                &published,
                &mut quota,
                TestInstant::ZERO,
            )
            .unwrap_err();
        assert_eq!(
            err_lim,
            PairPathProtocolError::PathIdExceedsLimit {
                path_id: PathId::new(99)
            }
        );
        assert_eq!(
            err_lim.transport_error_code(),
            TransportErrorCode::PROTOCOL_VIOLATION
        );

        // 3. Not in publish table -> AbandonPath(CANDIDATE_ADDRESS_WITHDRAWN)
        assert_eq!(
            core.on_pair_path(
                &pair_frame(1, "6.6.6.6:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AbandonPath {
                path_id: PathId::new(1),
                error: CANDIDATE_ADDRESS_WITHDRAWN,
            })
        );

        // 4. Duplicate PAIR_PATH on path 1 -> Ignore
        assert_eq!(
            core.on_pair_path(
                &pair_frame(1, "6.6.6.6:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::Ignore)
        );

        // 5. Same path_id with different content -> ConflictingPairPath
        let err_conflict = core
            .on_pair_path(
                &pair_frame(1, "1.1.1.1:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            )
            .unwrap_err();
        assert_eq!(
            err_conflict,
            PairPathProtocolError::ConflictingPairPath {
                path_id: PathId::new(1)
            }
        );

        // 6. Abandoned path -> Ignore
        assert_eq!(
            core.on_pair_path(
                &pair_frame(2, "1.1.1.1:443", "5.5.5.5:1000"),
                EntityPathStatus::Abandoned,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::Ignore)
        );

        // 7. OpenedByClientPacket -> AcceptWithoutActiveProbe without charging bucket
        let tokens_before = quota.available_bytes(TestInstant::ZERO);
        assert_eq!(
            core.on_pair_path(
                &pair_frame(3, "9.9.9.9:5000", "5.5.5.5:1000"),
                EntityPathStatus::OpenedByClientPacket,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: PathId::new(3)
            })
        );
        assert_eq!(quota.available_bytes(TestInstant::ZERO), tokens_before);

        // 8a. Relay & Open -> AcceptWithoutActiveProbe without charging bucket
        assert_eq!(
            core.on_pair_path(
                &pair_frame(4, "1.1.1.1:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: PathId::new(4)
            })
        );
        assert_eq!(
            core.on_pair_path(
                &pair_frame(5, "8.8.8.8:443", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: PathId::new(5)
            })
        );
        assert_eq!(quota.available_bytes(TestInstant::ZERO), tokens_before);

        // 8b. Punch with local = None -> AcceptWithoutActiveProbe without charging bucket
        assert_eq!(
            core.on_pair_path(
                &pair_frame(6, "4.4.4.4:5000", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: PathId::new(6)
            })
        );
        assert_eq!(quota.available_bytes(TestInstant::ZERO), tokens_before);

        // 8c. Punch with local = Some -> ActiveProbe charges bucket
        match core
            .on_pair_path(
                &pair_frame(7, "9.9.9.9:5000", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            )
            .unwrap()
        {
            EntityPairAction::ActiveProbe {
                path_id,
                local,
                client,
                prepayment,
            } => {
                assert_eq!(path_id, PathId::new(7));
                assert_eq!(local, "10.0.0.2:5000".parse::<SocketAddr>().unwrap());
                assert_eq!(client, "5.5.5.5:1000".parse::<SocketAddr>().unwrap());
                assert_eq!(prepayment.bytes(), 512);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert_eq!(
            quota.available_bytes(TestInstant::ZERO),
            tokens_before - 512
        );

        // 8d. Drain bucket -> Punch degrades gracefully to AcceptWithoutActiveProbe
        while quota.try_charge_entity(TestInstant::ZERO).is_ok() {}
        assert_eq!(
            core.on_pair_path(
                &pair_frame(8, "9.9.9.9:5000", "5.5.5.5:1000"),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe {
                path_id: PathId::new(8)
            })
        );
    }

    #[test]
    fn client_pairing_withdrawn_block_and_abandoned_loss_suppression() {
        let mut client = ClientPairingCore::new();
        let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
        let addrs = pair_addrs("9.9.9.9:5000", "5.5.5.5:1000");

        assert_eq!(
            client
                .begin_pair(
                    PathId::ZERO,
                    addrs,
                    Reachability::Punch,
                    &mut quota,
                    TestInstant::ZERO
                )
                .unwrap_err(),
            BeginPairError::InitialPathForbidden
        );

        let started = client
            .begin_pair(
                PathId::new(1),
                addrs,
                Reachability::Punch,
                &mut quota,
                TestInstant::ZERO,
            )
            .unwrap();
        assert_eq!(started.frame.path_id().get(), PathId::new(1));
        assert_eq!(started.prepayment.bytes(), 512);

        assert_eq!(
            client
                .begin_pair(
                    PathId::new(1),
                    addrs,
                    Reachability::Punch,
                    &mut quota,
                    TestInstant::ZERO
                )
                .unwrap_err(),
            BeginPairError::DuplicatePathId {
                path_id: PathId::new(1)
            }
        );

        // Take frame -> in flight, then lose -> re-queued, take again -> in flight.
        assert!(client.take_pending_frame().is_some());
        client.on_frame_lost(PathId::new(1));
        assert!(client.has_pending_frames());
        assert!(client.take_pending_frame().is_some());

        // Abandon with CANDIDATE_ADDRESS_WITHDRAWN at generation 4.
        client.on_path_abandoned(
            PathId::new(1),
            CANDIDATE_ADDRESS_WITHDRAWN,
            Some(VarInt::from(4u8)),
        );
        assert!(client.is_abandoned(PathId::new(1)));

        // Loss after abandon must NOT re-queue PAIR_PATH.
        client.on_frame_lost(PathId::new(1));
        assert!(!client.has_pending_frames());
        assert_eq!(client.take_pending_frame(), None);

        // Blocked for generation <= 4, unblocked when generation >= 5 arrives.
        let entity_addr: SocketAddr = "9.9.9.9:5000".parse().unwrap();
        assert!(client.is_withdrawn_blocked(entity_addr, VarInt::from(3u8)));
        assert!(client.is_withdrawn_blocked(entity_addr, VarInt::from(4u8)));
        assert!(!client.is_withdrawn_blocked(entity_addr, VarInt::from(5u8)));

        // Drain remaining punch quota and verify BeginPairError::QuotaExhausted.
        while quota
            .try_charge_client(TestInstant::ZERO, Reachability::Punch)
            .is_ok()
        {}
        assert!(matches!(
            client.begin_pair(
                PathId::new(2),
                addrs,
                Reachability::Punch,
                &mut quota,
                TestInstant::ZERO
            ),
            Err(BeginPairError::QuotaExhausted { .. })
        ));
    }
}
