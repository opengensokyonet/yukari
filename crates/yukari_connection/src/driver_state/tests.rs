use core::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Waker},
};
use std::{sync::Arc, task::Wake};

use nitori_clock::MonotonicClock;
use sakuya_connection::{
    frame_source::{
        FrameSourcePart, HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket,
        SettlingProbePacket, ZeroRttPacket,
    },
    v1::close::TransportClose,
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::Sum1;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, role::Role, transport_error::TransportErrorCode,
};
use yukari_wire::{
    error::{CANDIDATE_ADDRESS_WITHDRAWN, PAIRING_REQUIRED},
    frame::{
        FrameTypeValue, candidate_address::CandidateAddressFrame, pair_path::PairAddresses,
        request_pairing::RequestPairingFrame,
    },
    reachability::Reachability,
    transport_parameter::MaxCandidateAddresses,
};

use super::{PathAbandonment, YukariState};
use crate::{
    Part, YukariArgs,
    error::ConnectionError,
    negotiation::NegotiationState,
    pairing::EntityPathStatus,
    policy::AddressFilterPolicy,
    quota::ProbeQuotaConfig,
    sending::YukariControlIntent,
    test_support::{TestClock, TestInstant},
};

#[derive(Default)]
struct TestWake(AtomicBool);

impl Wake for TestWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn limit(n: u32) -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::from_u32(n)).unwrap()
}

#[test]
fn negotiation_transitions_publish_state_and_wake_observers() {
    let mut disabled: YukariState<TestInstant> = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    let flag = Arc::new(TestWake::default());
    let mut changed = disabled.observer_changed();
    let waker = Waker::from(Arc::clone(&flag));
    assert!(
        Pin::new(&mut changed)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    disabled.finish_negotiation(Role::Server, NegotiationState::Disabled, TestInstant::ZERO);
    assert!(flag.0.load(Ordering::Relaxed));
    assert_eq!(
        disabled.negotiation_state(),
        Some(NegotiationState::Disabled)
    );
    assert_eq!(disabled.observer_epoch(), 1);

    let mut client: YukariState<TestInstant> = YukariState::new(
        YukariArgs::client(
            limit(8),
            ProbeQuotaConfig::standard(),
            AddressFilterPolicy::default(),
        )
        .with_max_withdrawn_blocks(4),
    );
    client.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    assert_eq!(
        client.negotiation_state(),
        Some(NegotiationState::Enabled {
            max_candidate_addresses: limit(8)
        })
    );
    assert_eq!(client.client().unwrap().pairing.max_withdrawn_blocks(), 4);
}

#[test]
fn late_withdrawal_leaves_a_republished_candidate_usable_and_entity_flushes_pending_abandon() {
    let clock = TestClock::default();
    let mut client: YukariState<TestInstant> = YukariState::new(YukariArgs::client(
        limit(8),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    client.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    let entity_addr: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let client_addr: SocketAddr = "203.0.113.5:5000".parse().unwrap();
    let c = client.client_mut().unwrap();
    c.candidates
        .apply_candidate(&CandidateAddressFrame::new(
            Reachability::Open,
            VarIntField::shortest(VarInt::ZERO),
            VarIntField::shortest(VarInt::from(5u8)),
            entity_addr,
        ))
        .unwrap();
    let addrs = PairAddresses::V4 {
        entity: match entity_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
        client: match client_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
    };
    let path_id = PathId::new(1);
    c.pairing
        .begin_pair(
            path_id,
            addrs,
            Reachability::Open,
            VarInt::from(2u8),
            &mut c.quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    client.record_client_pair_started(path_id, entity_addr);
    client.on_path_abandoned(path_id, CANDIDATE_ADDRESS_WITHDRAWN, TestInstant::ZERO);

    let c_ref = client.client().unwrap();
    assert!(
        c_ref
            .pairing
            .is_withdrawn_blocked(entity_addr, VarInt::from(2u8))
    );
    // Generation 5 arrived before the abandon of the pair made with 2.
    assert!(
        !c_ref
            .pairing
            .is_withdrawn_blocked(entity_addr, VarInt::from(5u8))
    );

    let mut entity: YukariState<TestInstant> = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    entity.finish_negotiation(
        Role::Server,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    entity
        .entity_mut()
        .unwrap()
        .pending_abandons
        .insert(path_id, CANDIDATE_ADDRESS_WITHDRAWN);
    assert_eq!(
        entity.on_logical_path_started(
            path_id,
            EntityPathStatus::UnusedOrPrepared,
            TestInstant::ZERO,
            |at, by| clock.checked_add(at, by),
        ),
        Some(CANDIDATE_ADDRESS_WITHDRAWN)
    );
    assert_eq!(
        entity.on_logical_path_started(
            path_id,
            EntityPathStatus::UnusedOrPrepared,
            TestInstant::ZERO,
            |at, by| clock.checked_add(at, by),
        ),
        None
    );
}

#[test]
fn frame_source_only_one_rtt_and_error_codes_match() {
    let intent = Sum1::V0(YukariControlIntent::RequestPairing(
        RequestPairingFrame::REQUIRED,
    ));
    assert!(<Part as FrameSourcePart<OneRttPacket>>::item(&intent).is_some());
    assert!(<Part as FrameSourcePart<InitialPacket>>::item(&intent).is_none());
    assert!(<Part as FrameSourcePart<HandshakePacket>>::item(&intent).is_none());
    assert!(<Part as FrameSourcePart<ZeroRttPacket>>::item(&intent).is_none());
    assert!(<Part as FrameSourcePart<OneRttProbePacket>>::item(&intent).is_none());
    assert!(<Part as FrameSourcePart<SettlingProbePacket>>::item(&intent).is_none());

    assert_eq!(ConnectionError::PairingRequired.code(), PAIRING_REQUIRED);
    assert_eq!(ConnectionError::PairingRequired.frame_type(), None);

    let ft = FrameTypeValue::of(RequestPairingFrame::REQUIRED.type_value()).unwrap();
    let wrong_lvl = ConnectionError::FrameWrongEncryptionLevel {
        frame_type: ft,
        level: EncryptionLevel::Initial,
    };
    assert_eq!(wrong_lvl.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(wrong_lvl.frame_type(), Some(ft.get()));
}

#[test]
fn opening_candidates_exhausted_abandons_only_unvalidated_tracked_client_paths() {
    let clock = TestClock::default();
    let mut client: YukariState<TestInstant> = YukariState::new(YukariArgs::client(
        limit(8),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    client.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );

    let entity_addr: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let client_addr: SocketAddr = "203.0.113.5:5000".parse().unwrap();
    let addrs = PairAddresses::V4 {
        entity: match entity_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
        client: match client_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
    };

    assert!(
        client
            .on_opening_candidates_exhausted(PathId::ZERO, TestInstant::ZERO)
            .is_none()
    );
    assert!(
        client
            .on_opening_candidates_exhausted(PathId::new(1), TestInstant::ZERO)
            .is_none()
    );

    let p1 = PathId::new(1);
    let p2 = PathId::new(2);
    {
        let c = client.client_mut().unwrap();
        for pid in [p1, p2] {
            c.pairing
                .begin_pair(
                    pid,
                    addrs,
                    Reachability::Open,
                    VarInt::from(1u8),
                    &mut c.quota,
                    &clock,
                    TestInstant::ZERO,
                )
                .unwrap();
        }
    }
    client.record_client_pair_started(p1, entity_addr);
    client.record_client_pair_started(p2, entity_addr);

    // Validated path must not be treated as opening-exhausted.
    client.on_path_validated(p1, TestInstant::ZERO);
    let epoch = client.observer_epoch();
    assert!(
        client
            .on_opening_candidates_exhausted(p1, TestInstant::ZERO)
            .is_none()
    );
    assert_eq!(client.observer_epoch(), epoch);

    // Unvalidated tracked path transitions to abandoned and wakes observers.
    let flag = Arc::new(TestWake::default());
    let mut changed = client.observer_changed();
    let waker = Waker::from(Arc::clone(&flag));
    assert!(
        Pin::new(&mut changed)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(
        client
            .on_opening_candidates_exhausted(p2, TestInstant::ZERO)
            .is_some()
    );
    assert!(flag.0.load(Ordering::Relaxed));
    assert!(!client.client().unwrap().tracked_paths.contains(&p2));
    assert!(client.client().unwrap().pairing.is_abandoned(p2));
    assert_eq!(
        client.client_path(p2).unwrap().snapshot().abandoned,
        Some(PathAbandonment::CandidatesExhausted {
            at: TestInstant::ZERO
        })
    );

    // Idempotent once already abandoned.
    assert!(
        client
            .on_opening_candidates_exhausted(p2, TestInstant::ZERO)
            .is_none()
    );
}

#[test]
fn baton1_mechanism_state_transitions_and_pruning() {
    use crate::{publish_table::PublishedCandidate, quota::ProbeTokenBucket};
    use sakuya_connection_multipath::paths::PathIdStatus;
    use yukari_wire::frame::pair_path::PairPathFrame;

    let clock = TestClock::default();
    let entity_addr: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let client_addr: SocketAddr = "203.0.113.5:5000".parse().unwrap();
    let addrs = PairAddresses::V4 {
        entity: match entity_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
        client: match client_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        },
    };

    // 1. observer_epoch increments monotonically on wake_observers.
    let mut entity: YukariState<TestInstant> = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    let e0 = entity.observer_epoch();
    entity.wake_observers();
    assert_eq!(entity.observer_epoch(), e0.wrapping_add(1));

    entity.finish_negotiation(
        Role::Server,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    entity
        .entity_mut()
        .unwrap()
        .publish_table
        .set_slot(
            VarInt::ZERO,
            PublishedCandidate {
                address: entity_addr,
                reachability: Reachability::Punch,
            },
        )
        .unwrap();

    // 2. Ready-pair replay on on_logical_path_started enqueues active probe.
    let p1 = PathId::new(1);
    let p2 = PathId::new(2);
    let frame1 = PairPathFrame::new(VarIntField::shortest(p1), addrs);
    entity
        .entity_mut()
        .unwrap()
        .defer_pair(&frame1, TestInstant::ZERO, |at, by| {
            clock.checked_add(at, by)
        })
        .unwrap();
    assert_eq!(
        entity.on_logical_path_started(
            p1,
            EntityPathStatus::UnusedOrPrepared,
            TestInstant::ZERO,
            |at, by| clock.checked_add(at, by),
        ),
        None
    );
    assert!(entity.entity().unwrap().started_paths.contains(&p1));
    let probe = entity.entity().unwrap().pending_probes[0].request.clone();
    let path = super::PairedPath::new(p1, entity_addr);
    assert!(entity.finish_probe(
        &probe,
        super::EntityProbeOutcome::Started {
            at: TestInstant::ZERO,
            path: path.clone(),
        }
    ));
    assert!(entity.entity().unwrap().pending_probes.is_empty());

    // 3. Exhaustion abandons an opening probe once. A validated probe
    // does not count as opening, even after its last candidate disappears.
    assert!(
        entity
            .on_opening_candidates_exhausted(p1, TestInstant::ZERO)
            .is_some()
    );
    assert!(
        entity
            .on_opening_candidates_exhausted(p1, TestInstant::ZERO)
            .is_none()
    );
    assert!(matches!(
        path.snapshot().abandoned,
        Some(PathAbandonment::CandidatesExhausted { .. })
    ));
    let validated = super::PairedPath::new(p2, entity_addr);
    entity
        .entity_mut()
        .unwrap()
        .probe_paths
        .insert(p2, validated.clone());
    entity.on_path_validated(p2, TestInstant(1));
    assert_eq!(validated.snapshot().validated_at, Some(TestInstant(1)));
    assert!(
        entity
            .on_opening_candidates_exhausted(p2, TestInstant(2))
            .is_none()
    );

    // 4. prune_ended_entity_paths + on_local_path_abandoned + on_path_entry_ended.
    {
        let ent = entity.entity_mut().unwrap();
        ent.started_paths.insert(p2);
        ent.insert_pending_abandon(p2, CANDIDATE_ADDRESS_WITHDRAWN);
        ent.pending_ready_pairs.insert(p2);
    }
    entity.on_local_path_abandoned(p2, PAIRING_REQUIRED, TestInstant(3));
    assert_eq!(
        validated.snapshot().abandoned,
        Some(PathAbandonment::Local {
            at: TestInstant(3),
            error: PAIRING_REQUIRED,
        })
    );
    assert!(!entity.entity().unwrap().started_paths.contains(&p2));
    assert!(entity.entity().unwrap().pending_abandons.is_empty());
    assert!(entity.entity().unwrap().pending_ready_pairs.is_empty());

    entity.entity_mut().unwrap().started_paths.insert(p2);
    entity.prune_ended_entity_paths(TestInstant(4), |id| {
        if id == p2 {
            PathIdStatus::Ended
        } else {
            PathIdStatus::Unused
        }
    });
    assert!(!entity.entity().unwrap().started_paths.contains(&p2));
    entity.on_path_entry_ended(p1, TestInstant::ZERO);
    assert!(!entity.entity().unwrap().started_paths.contains(&p1));
    assert!(
        entity
            .entity()
            .unwrap()
            .pairing
            .seen_addresses(p1)
            .is_none()
    );

    // Unused PAIR_PATH (no LogicalPath started) -> on_path_entry_ended clears all per-path state.
    let p3 = PathId::new(3);
    let frame3 = PairPathFrame::new(VarIntField::shortest(p3), addrs);
    let status = EntityPathStatus::UnusedOrPrepared;
    {
        let ent = entity.entity_mut().unwrap();
        let _ = ent
            .pairing
            .record_pair_without_active_probe(&frame3, status, &ent.publish_table)
            .unwrap();
        ent.insert_pending_abandon(p3, CANDIDATE_ADDRESS_WITHDRAWN);
        ent.pending_ready_pairs.insert(p3);
    }
    assert!(
        entity
            .entity()
            .unwrap()
            .pairing
            .seen_addresses(p3)
            .is_some()
    );
    entity.on_path_entry_ended(p3, TestInstant::ZERO);
    assert!(
        entity
            .entity()
            .unwrap()
            .pairing
            .seen_addresses(p3)
            .is_none()
    );
    assert!(entity.entity().unwrap().pending_abandons.is_empty());
    assert!(entity.entity().unwrap().pending_ready_pairs.is_empty());

    // 5. Client on_local_path_abandoned stops PAIR_PATH without writing withdrawn block.
    let mut client: YukariState<TestInstant> = YukariState::new(YukariArgs::client(
        limit(8),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    client.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    client
        .client_mut()
        .unwrap()
        .pairing
        .begin_pair(
            p1,
            addrs,
            Reachability::Punch,
            VarInt::from(1u8),
            &mut ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO),
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    client.record_client_pair_started(p1, entity_addr);
    client.on_local_path_abandoned(p1, PAIRING_REQUIRED, TestInstant::ZERO);
    assert!(client.client().unwrap().pairing.is_abandoned(p1));
    assert_eq!(
        client.client_path(p1).unwrap().snapshot().abandoned,
        Some(PathAbandonment::Local {
            at: TestInstant::ZERO,
            error: PAIRING_REQUIRED,
        })
    );
    assert!(!client.client().unwrap().pairing.has_pending_frames());
    assert!(
        !client
            .client()
            .unwrap()
            .pairing
            .is_withdrawn_blocked(entity_addr, VarInt::from(1u8))
    );

    // Idempotent on subsequent local abandon.
    let epoch = client.observer_epoch();
    client.on_local_path_abandoned(p1, PAIRING_REQUIRED, TestInstant::ZERO);
    assert_eq!(client.observer_epoch(), epoch);
}

#[test]
fn pending_abandons_never_evict_withdrawn_pairs_across_70_unprepared_paths() {
    use crate::{pairing::EntityPairAction, publish_table::PublishedCandidate};
    use yukari_wire::frame::pair_path::PairPathFrame;

    let clock = TestClock::default();
    let withdrawn_addr: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let active_addr: SocketAddr = "198.51.100.11:443".parse().unwrap();
    let client_addr: SocketAddr = "203.0.113.5:5000".parse().unwrap();
    let to_v4 = |addr: SocketAddr| match addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!(),
    };
    let withdrawn_addrs = PairAddresses::V4 {
        entity: to_v4(withdrawn_addr),
        client: to_v4(client_addr),
    };
    let active_addrs = PairAddresses::V4 {
        entity: to_v4(active_addr),
        client: to_v4(client_addr),
    };

    let mut entity: YukariState<TestInstant> = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    entity.finish_negotiation(
        Role::Server,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(8),
        },
        TestInstant::ZERO,
    );
    entity
        .entity_mut()
        .unwrap()
        .publish_table
        .set_slot(
            VarInt::ZERO,
            PublishedCandidate {
                address: active_addr,
                reachability: Reachability::Open,
            },
        )
        .unwrap();

    // Receive 70 PAIR_PATH frames for a withdrawn candidate on unprepared paths 1..=70.
    {
        let ent = entity.entity_mut().unwrap();
        for raw_id in 1..=70u32 {
            let pid = PathId::new(raw_id);
            let frame = PairPathFrame::new(VarIntField::shortest(pid), withdrawn_addrs);
            let action = ent
                .pairing
                .record_pair_without_active_probe(
                    &frame,
                    EntityPathStatus::UnusedOrPrepared,
                    &ent.publish_table,
                )
                .unwrap();
            let EntityPairAction::AbandonPath { path_id, error } = action else {
                panic!("expected AbandonPath for withdrawn candidate on {pid:?}, got {action:?}");
            };
            ent.insert_pending_abandon(path_id, error);
        }
        assert_eq!(ent.pending_abandons.len(), 70);
    }

    // Starting PathId(1) must still return CANDIDATE_ADDRESS_WITHDRAWN without eviction bypass.
    assert_eq!(
        entity.on_logical_path_started(
            PathId::new(1),
            EntityPathStatus::UnusedOrPrepared,
            TestInstant::ZERO,
            |at, by| clock.checked_add(at, by),
        ),
        Some(CANDIDATE_ADDRESS_WITHDRAWN)
    );

    // Double-insurance: if seen_addresses recorded a candidate that was later withdrawn while
    // pending_abandons and pending_ready_pairs are empty, starting the path still abandons it.
    let pid_71 = PathId::new(71);
    let frame_71 = PairPathFrame::new(VarIntField::shortest(pid_71), active_addrs);
    {
        let ent = entity.entity_mut().unwrap();
        let action = ent
            .pairing
            .record_pair_without_active_probe(
                &frame_71,
                EntityPathStatus::UnusedOrPrepared,
                &ent.publish_table,
            )
            .unwrap();
        assert_eq!(
            action,
            EntityPairAction::AcceptWithoutActiveProbe { path_id: pid_71 }
        );
        ent.publish_table.withdraw_slot(VarInt::ZERO).unwrap();
    }
    assert_eq!(
        entity.on_logical_path_started(
            pid_71,
            EntityPathStatus::UnusedOrPrepared,
            TestInstant::ZERO,
            |at, by| clock.checked_add(at, by),
        ),
        Some(CANDIDATE_ADDRESS_WITHDRAWN)
    );
}

#[test]
fn immediate_and_deferred_pairs_at_pending_probe_limit_stay_passive_after_a_slot_opens() {
    use super::MAX_PENDING_PROBES;
    use crate::{pairing::EntityPairAction, publish_table::PublishedCandidate};
    use yukari_wire::frame::pair_path::PairPathFrame;

    let clock = TestClock::default();
    let now = TestInstant::ZERO;
    let addresses = PairAddresses::V4 {
        entity: "198.51.100.10:443".parse().unwrap(),
        client: "203.0.113.5:5000".parse().unwrap(),
    };
    let mut state = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    state.finish_negotiation(
        Role::Server,
        NegotiationState::Enabled {
            max_candidate_addresses: limit(1),
        },
        now,
    );
    let entity = state.entity_mut().unwrap();
    entity
        .publish_table
        .set_slot(
            VarInt::ZERO,
            PublishedCandidate {
                address: addresses.entity(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();
    let initial = entity.quota.available_bytes(&clock, now);
    let status = EntityPathStatus::UnusedOrPrepared;
    let checked_add = |at, by| clock.checked_add(at, by);
    let frame = |id| PairPathFrame::new(VarIntField::shortest(PathId::new(id)), addresses);
    let capacity = u32::try_from(MAX_PENDING_PROBES).unwrap();
    // Admit the deferred pairing while space remains, then fill the queue.
    let deferred = frame(capacity + 2);
    let deferred_id = deferred.path_id().get();
    entity.defer_pair(&deferred, now, checked_add).unwrap();
    assert!(entity.pending_ready_pairs.contains(&deferred_id));
    for id in 1..=capacity {
        assert_eq!(
            entity.pair_on_ready_path(&frame(id), status, now, checked_add),
            Ok(EntityPairAction::ActiveProbe {
                path_id: PathId::new(id),
                addresses
            })
        );
    }
    assert_eq!(entity.pending_probes.len(), MAX_PENDING_PROBES);
    assert_eq!(entity.quota.available_bytes(&clock, now), initial);

    let immediate = frame(capacity + 1);
    assert_eq!(
        entity.pair_on_ready_path(&immediate, status, now, checked_add),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: immediate.path_id().get()
        })
    );
    assert_eq!(
        state.on_logical_path_started(deferred_id, status, now, checked_add),
        None
    );
    let entity = state.entity_mut().unwrap();
    assert_eq!(entity.pending_probes.len(), MAX_PENDING_PROBES);
    for overflow in [immediate, deferred] {
        let path_id = overflow.path_id().get();
        assert_eq!(entity.pairing.seen_addresses(path_id), Some(addresses));
        assert!(
            entity
                .pending_probes
                .iter()
                .all(|probe| probe.request.path_id() != path_id)
        );
    }
    assert_eq!(entity.quota.available_bytes(&clock, now), initial);

    // A full queue on receipt also fixes the decision when the slot
    // becomes available *before* the deferred path starts.
    let late = frame(capacity + 4);
    let late_id = late.path_id().get();
    entity.defer_pair(&late, now, checked_add).unwrap();
    assert!(!entity.pending_ready_pairs.contains(&late_id));
    assert_eq!(entity.pairing.seen_addresses(late_id), Some(addresses));
    state.on_link_path_started(PathId::new(1));
    assert_eq!(
        state.on_logical_path_started(late_id, status, now, checked_add),
        None
    );
    let entity = state.entity_mut().unwrap();
    for duplicate in [immediate, deferred, late] {
        assert_eq!(
            entity.pair_on_ready_path(&duplicate, status, now, checked_add),
            Ok(EntityPairAction::Ignore)
        );
    }
    assert_eq!(entity.pending_probes.len(), MAX_PENDING_PROBES - 1);

    let fresh = frame(capacity + 3);
    let next = fresh.path_id().get();
    entity.defer_pair(&fresh, now, checked_add).unwrap();
    assert_eq!(
        state.on_logical_path_started(next, status, now, checked_add),
        None
    );
    let entity = state.entity_mut().unwrap();
    assert_eq!(entity.pending_probes.len(), MAX_PENDING_PROBES);
    assert!(
        entity
            .pending_probes
            .iter()
            .any(|probe| probe.request.path_id() == next)
    );
    assert_eq!(entity.quota.available_bytes(&clock, now), initial);
}
