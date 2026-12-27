use super::{
    commit_client_pair_started_prechecked, connect_beside, validate_and_precheck_client_pair,
};
use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use nitori_clock::MonotonicClock;
use nitori_hetero::sum::Sum2;
use sakuya_link::{BindingId, LinkId};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;
use yukari_wire::{
    frame::{candidate_address::CandidateAddressFrame, pair_path::PairAddresses},
    reachability::Reachability,
    transport_parameter::MaxCandidateAddresses,
};

use crate::{
    YukariArgs,
    capabilities::BeginPairAndProbeError,
    driver_state::YukariState,
    negotiation::NegotiationState,
    policy::AddressFilterPolicy,
    quota::{ProbeQuotaConfig, QuotaExhaustedError},
    test_support::{TestClock, TestInstant},
};

struct DummyLink;

fn dummy_link() -> LinkId<(), ()> {
    LinkId::new::<DummyLink>((), (), &BindingId::new())
}

fn enabled_client_state_with_candidates(addrs: &[&str]) -> YukariState<TestInstant> {
    let limit = MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap();
    let mut state = YukariState::new(YukariArgs::client(
        limit,
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    state.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: limit,
        },
        TestInstant::ZERO,
    );
    let client = state.client_mut().unwrap();
    for (idx, addr) in addrs.iter().enumerate() {
        let frame = CandidateAddressFrame::new(
            Reachability::Relay,
            VarIntField::shortest(VarInt::new(idx as u64).unwrap()),
            VarIntField::shortest(VarInt::from(1u8)),
            addr.parse().unwrap(),
        );
        client.candidates.apply_candidate(&frame).unwrap();
    }
    state
}

#[test]
fn an_address_that_only_fits_another_peer_kind_starts_no_attempt() {
    let current = Sum2::<u8, SocketAddr>::V0(7);
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |_| -> Option<core::future::Ready<()>> {
        panic!("the active peer cannot take a socket address")
    });
    assert!(attempt.is_none());
}

#[test]
fn repeated_socket_address_types_keep_the_active_peer_kind() {
    let current = Sum2::<SocketAddr, SocketAddr>::V1("192.0.2.1:443".parse().unwrap());
    let address = "198.51.100.1:443".parse().unwrap();
    let attempt = connect_beside(&current, address, |peer| {
        assert_eq!(peer, Sum2::V1(address));
        Some(core::future::ready(()))
    });
    assert!(attempt.is_some());
}

#[test]
fn client_precheck_dedups_same_tuple_caps_per_target_atomically_and_lifts_on_validation() {
    let clock = TestClock::default();
    let mut state = enabled_client_state_with_candidates(&[
        "198.51.100.99:40001",
        "198.51.100.99:40002",
        "198.51.100.99:40003",
    ]);
    let client_addr: core::net::SocketAddrV4 = "192.0.2.1:50000".parse().unwrap();
    let generation = VarInt::from(1u8);
    let link_1 = dummy_link();
    let link_2 = dummy_link();
    let link_3 = dummy_link();

    let pair_1 = PairAddresses::V4 {
        entity: "198.51.100.99:40001".parse().unwrap(),
        client: client_addr,
    };
    let pre_1 = validate_and_precheck_client_pair::<_, ()>(
        &mut state,
        Some(pair_1.entity()),
        Some(&link_1),
        pair_1,
        Reachability::Relay,
        generation,
        TestInstant::ZERO,
        |a, d| clock.checked_add(a, d),
    )
    .unwrap();
    assert_eq!(pre_1.quota_bytes, 512);
    assert_eq!(pre_1.link_prepayment, 512);
    commit_client_pair_started_prechecked(
        &mut state,
        PathId::new(1),
        pair_1,
        link_1.clone(),
        Reachability::Relay,
        generation,
        pre_1,
        |a, d| clock.checked_add(a, d),
    );

    // Concurrent probe on the same unvalidated 4-tuple gets 0 link_prepayment.
    let pre_dup = validate_and_precheck_client_pair::<_, ()>(
        &mut state,
        Some(pair_1.entity()),
        Some(&link_1),
        pair_1,
        Reachability::Relay,
        generation,
        TestInstant::ZERO,
        |a, d| clock.checked_add(a, d),
    )
    .unwrap();
    assert_eq!(pre_dup.quota_bytes, 512);
    assert_eq!(pre_dup.link_prepayment, 0);

    // Second port on the same victim IP consumes the remaining 512 B of the 1024 B target burst.
    let pair_2 = PairAddresses::V4 {
        entity: "198.51.100.99:40002".parse().unwrap(),
        client: client_addr,
    };
    let pre_2 = validate_and_precheck_client_pair::<_, ()>(
        &mut state,
        Some(pair_2.entity()),
        Some(&link_2),
        pair_2,
        Reachability::Relay,
        generation,
        TestInstant::ZERO,
        |a, d| clock.checked_add(a, d),
    )
    .unwrap();
    assert_eq!(pre_2.link_prepayment, 512);
    commit_client_pair_started_prechecked(
        &mut state,
        PathId::new(2),
        pair_2,
        link_2,
        Reachability::Relay,
        generation,
        pre_2,
        |a, d| clock.checked_add(a, d),
    );

    // Third port on the same victim IP is rejected with QuotaExhausted without debiting the bucket.
    let before_bucket = state
        .client_mut()
        .unwrap()
        .quota
        .available_bytes_with(TestInstant::ZERO, |a, d| clock.checked_add(a, d));
    let pair_3 = PairAddresses::V4 {
        entity: "198.51.100.99:40003".parse().unwrap(),
        client: client_addr,
    };
    let err = validate_and_precheck_client_pair::<_, ()>(
        &mut state,
        Some(pair_3.entity()),
        Some(&link_3),
        pair_3,
        Reachability::Relay,
        generation,
        TestInstant::from_secs(1),
        |a, d| clock.checked_add(a, d),
    )
    .unwrap_err();
    match err {
        BeginPairAndProbeError::QuotaExhausted { source } => {
            assert!(matches!(
                source,
                QuotaExhaustedError::UnvalidatedTarget { .. }
            ));
            assert_eq!(source.available(), 0);
            assert_eq!(source.required(), 512);
            assert_eq!(source.retry_after(), Duration::from_secs(14));
        }
        other => panic!("expected QuotaExhausted, got {other:?}"),
    }
    let after_bucket = state
        .client_mut()
        .unwrap()
        .quota
        .available_bytes_with(TestInstant::from_secs(1), |a, d| clock.checked_add(a, d));
    assert_eq!(after_bucket, before_bucket);

    // Validating link_1 lifts the cap immediately and advances the observer epoch.
    let epoch_before = state.observer_epoch();
    state.on_link_path_validated(
        PathId::new(1),
        Some(&link_1),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
        TestInstant::from_secs(2),
    );
    assert_ne!(state.observer_epoch(), epoch_before);
    let pre_3 = validate_and_precheck_client_pair::<_, ()>(
        &mut state,
        Some(pair_3.entity()),
        Some(&link_3),
        pair_3,
        Reachability::Relay,
        generation,
        TestInstant::from_secs(2),
        |a, d| clock.checked_add(a, d),
    )
    .unwrap();
    assert_eq!(pre_3.link_prepayment, 512);
}
