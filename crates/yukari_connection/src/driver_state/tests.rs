use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    task::Waker,
};
use std::{sync::Arc, task::Wake};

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

use super::{YukariMechanismEvent, YukariState};
use crate::{
    Part, YukariArgs,
    error::ConnectionError,
    negotiation::NegotiationState,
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
fn negotiation_transitions_emit_events_and_wake_observers() {
    let mut disabled: YukariState<TestInstant> = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    let flag = Arc::new(TestWake::default());
    disabled.register_observer_waker(&Waker::from(Arc::clone(&flag)));
    disabled.finish_negotiation(Role::Server, NegotiationState::Disabled, TestInstant::ZERO);
    assert!(flag.0.load(Ordering::Relaxed));
    assert_eq!(
        disabled.negotiation_state(),
        Some(NegotiationState::Disabled)
    );
    assert_eq!(disabled.drain_events(), [YukariMechanismEvent::Disabled]);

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
        client.drain_events(),
        [YukariMechanismEvent::Enabled {
            max_candidate_addresses: limit(8)
        }]
    );
    assert_eq!(client.client().unwrap().pairing.max_withdrawn_blocks(), 4);
}

#[test]
fn client_abandon_uses_latest_candidate_generation_and_entity_flushes_pending_abandon() {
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
    client.on_path_abandoned(path_id, Some(CANDIDATE_ADDRESS_WITHDRAWN));

    let c_ref = client.client().unwrap();
    assert!(
        c_ref
            .pairing
            .is_withdrawn_blocked(entity_addr, VarInt::from(5u8))
    );
    assert!(
        !c_ref
            .pairing
            .is_withdrawn_blocked(entity_addr, VarInt::from(6u8))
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
        entity.on_logical_path_started(path_id),
        Some(CANDIDATE_ADDRESS_WITHDRAWN)
    );
    assert_eq!(entity.on_logical_path_started(path_id), None);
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
    client.drain_events();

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

    assert!(!client.on_opening_candidates_exhausted(PathId::ZERO));
    assert!(!client.on_opening_candidates_exhausted(PathId::new(1)));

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
    client.on_path_validated(p1);
    client.drain_events();
    assert!(!client.on_opening_candidates_exhausted(p1));
    assert!(client.drain_events().is_empty());

    // Unvalidated tracked path transitions to abandoned and wakes observers.
    let flag = Arc::new(TestWake::default());
    client.register_observer_waker(&Waker::from(Arc::clone(&flag)));
    assert!(client.on_opening_candidates_exhausted(p2));
    assert!(flag.0.load(Ordering::Relaxed));
    assert!(!client.client().unwrap().tracked_paths.contains(&p2));
    assert!(client.client().unwrap().pairing.is_abandoned(p2));
    assert_eq!(
        client.drain_events(),
        [YukariMechanismEvent::PathAbandoned {
            path_id: p2,
            error: Some(sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR),
        }]
    );

    // Idempotent once already abandoned.
    assert!(!client.on_opening_candidates_exhausted(p2));
}
