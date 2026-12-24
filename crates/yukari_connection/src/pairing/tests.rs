use core::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use super::{
    BeginPairError, ClientPairingCore, DEFAULT_MAX_WITHDRAWN_BLOCKS, EntityPairAction,
    EntityPairingCore, EntityPathStatus, InitialPathForbiddenError, PairPathProtocolError,
    RequestPairingReceiver, RequestPairingSender,
};
use crate::candidate_table::CandidateTable;
use crate::policy::AddressFilterPolicy;
use crate::publish_table::{PublishTable, PublishedCandidate};
use crate::quota::{ProbeQuotaConfig, ProbeTokenBucket};
use crate::test_support::{TestClock, TestInstant};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::candidate_address::CandidateAddressFrame;
use yukari_wire::frame::pair_path::{PairAddresses, PairPathFrame};
use yukari_wire::frame::request_pairing::RequestPairingFrame;
use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

fn v4(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

fn v6(s: &str) -> SocketAddrV6 {
    s.parse().unwrap()
}

fn pair_addrs(entity: &str, client: &str) -> PairAddresses {
    PairAddresses::V4 {
        entity: v4(entity),
        client: v4(client),
    }
}

fn pair_addrs_v6(entity: &str, client: &str) -> PairAddresses {
    PairAddresses::V6 {
        entity: v6(entity),
        client: v6(client),
    }
}

fn pair_frame(path_id: u32, entity: &str, client: &str) -> PairPathFrame {
    PairPathFrame::new(
        VarIntField::shortest(PathId::new(path_id)),
        pair_addrs(entity, client),
    )
}

fn pair_frame_v6(path_id: u32, entity: &str, client: &str) -> PairPathFrame {
    PairPathFrame::new(
        VarIntField::shortest(PathId::new(path_id)),
        pair_addrs_v6(entity, client),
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
    let mut published = PublishTable::new(limit);
    published
        .set_slot(
            VarInt::from(0u8),
            PublishedCandidate {
                address: "1.1.1.1:443".parse().unwrap(),
                reachability: Reachability::Relay,
            },
        )
        .unwrap();
    published
        .set_slot(
            VarInt::from(1u8),
            PublishedCandidate {
                address: "8.8.8.8:443".parse().unwrap(),
                reachability: Reachability::Open,
            },
        )
        .unwrap();
    published
        .set_slot(
            VarInt::from(2u8),
            PublishedCandidate {
                address: "9.9.9.9:5000".parse().unwrap(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();
    published
        .set_slot(
            VarInt::from(3u8),
            PublishedCandidate {
                address: "4.4.4.4:5000".parse().unwrap(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();

    let mut core = EntityPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let filter = AddressFilterPolicy::default();
    let clock = TestClock::default();

    // 1. PathId::ZERO -> InitialPathForbidden (PROTOCOL_VIOLATION)
    let err0 = core
        .on_pair_path(
            &pair_frame(0, "1.1.1.1:443", "5.5.5.5:1000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        err0,
        PairPathProtocolError::InitialPathForbidden {
            source: InitialPathForbiddenError,
        }
    );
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
            &filter,
            &clock,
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
            &filter,
            &clock,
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
            &filter,
            &clock,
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
            &filter,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap_err();
    assert_eq!(
        err_conflict,
        PairPathProtocolError::ConflictingPairPath {
            path_id: PathId::new(1)
        }
    );

    // 6. Abandoned path with no prior seen pair -> Ignore without recording into seen_pairs
    assert_eq!(
        core.on_pair_path(
            &pair_frame(2, "1.1.1.1:443", "5.5.5.5:1000"),
            EntityPathStatus::Abandoned,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::Ignore)
    );
    assert_eq!(core.seen_addresses(PathId::new(2)), None);
    // A subsequent PAIR_PATH for that same abandoned path with different addresses is still ignored.
    assert_eq!(
        core.on_pair_path(
            &pair_frame(2, "1.1.1.1:443", "5.5.5.5:2000"),
            EntityPathStatus::Abandoned,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::Ignore)
    );
    // Meanwhile a path that WAS seen before becoming Abandoned still rejects conflicting pairs
    // and ignores legitimate retransmits until on_path_retired is called.
    assert_eq!(
        core.on_pair_path(
            &pair_frame(1, "6.6.6.6:443", "5.5.5.5:1000"),
            EntityPathStatus::Abandoned,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::Ignore)
    );
    assert_eq!(
        core.on_pair_path(
            &pair_frame(1, "6.6.6.6:443", "5.5.5.5:9999"),
            EntityPathStatus::Abandoned,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Err(PairPathProtocolError::ConflictingPairPath {
            path_id: PathId::new(1)
        })
    );

    // 7. OpenedByClientPacket -> AcceptWithoutActiveProbe without charging bucket
    let tokens_before = quota.available_bytes(&clock, TestInstant::ZERO);
    assert_eq!(
        core.on_pair_path(
            &pair_frame(3, "9.9.9.9:5000", "5.5.5.5:1000"),
            EntityPathStatus::OpenedByClientPacket,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(3)
        })
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::ZERO),
        tokens_before
    );

    // 8a. Relay & Open -> AcceptWithoutActiveProbe without charging bucket
    assert_eq!(
        core.on_pair_path(
            &pair_frame(4, "1.1.1.1:443", "5.5.5.5:1000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &filter,
            &clock,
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
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(5)
        })
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::ZERO),
        tokens_before
    );

    // Punch requests carry the pair and leave the entire balance available.
    for (id, addr) in [(6, "4.4.4.4:5000"), (7, "9.9.9.9:5000")] {
        let frame = pair_frame(id, addr, "5.5.5.5:1000");
        assert_eq!(
            core.on_pair_path(
                &frame,
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                &filter,
                &clock,
                TestInstant::ZERO
            ),
            Ok(EntityPairAction::ActiveProbe {
                path_id: frame.path_id().get(),
                addresses: frame.addresses(),
            })
        );
        assert_eq!(
            quota.available_bytes(&clock, TestInstant::ZERO),
            tokens_before
        );
    }

    // 8d. Drain bucket -> Punch degrades gracefully to AcceptWithoutActiveProbe
    while quota.try_charge_entity(&clock, TestInstant::ZERO).is_ok() {}
    assert_eq!(
        core.on_pair_path(
            &pair_frame(8, "9.9.9.9:5000", "5.5.5.5:1000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(8)
        })
    );
}

#[test]
fn entity_pairing_filters_disallowed_client_addresses_without_charging_quota() {
    let limit = MaxCandidateAddresses::new(VarInt::from(4u8)).unwrap();
    let mut published = PublishTable::new(limit);
    published
        .set_slot(
            VarInt::from(0u8),
            PublishedCandidate {
                address: "9.9.9.9:5000".parse().unwrap(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();
    published
        .set_slot(
            VarInt::from(1u8),
            PublishedCandidate {
                address: "[2001:db8::1]:5000".parse().unwrap(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();

    let mut core = EntityPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let clock = TestClock::default();
    let default_filter = AddressFilterPolicy::default();
    let initial_tokens = quota.available_bytes(&clock, TestInstant::ZERO);

    let disallowed_v4 = [
        "127.0.0.1:53",
        "0.0.0.0:0",
        "169.254.169.254:80",
        "224.0.0.1:443",
        "255.255.255.255:1900",
    ];
    for (idx, client) in disallowed_v4.iter().enumerate() {
        let pid = PathId::new(u32::try_from(idx + 1).unwrap());
        assert_eq!(
            core.on_pair_path(
                &pair_frame(pid.get(), "9.9.9.9:5000", client),
                EntityPathStatus::UnusedOrPrepared,
                &published,
                &mut quota,
                &default_filter,
                &clock,
                TestInstant::ZERO,
            ),
            Ok(EntityPairAction::AcceptWithoutActiveProbe { path_id: pid })
        );
        assert_eq!(
            quota.available_bytes(&clock, TestInstant::ZERO),
            initial_tokens
        );
    }

    assert_eq!(
        core.on_pair_path(
            &pair_frame_v6(10, "[2001:db8::1]:5000", "[fe80::1]:443"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &default_filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(10),
        })
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::ZERO),
        initial_tokens
    );

    let private = pair_frame(12, "9.9.9.9:5000", "192.168.1.50:5000");
    assert_eq!(
        core.on_pair_path(
            &private,
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &default_filter,
            &clock,
            TestInstant::ZERO
        ),
        Ok(EntityPairAction::ActiveProbe {
            path_id: private.path_id().get(),
            addresses: private.addresses(),
        })
    );

    // The same destination is filtered when private probes are disabled.
    let no_private = AddressFilterPolicy::new(false);
    assert_eq!(
        core.on_pair_path(
            &pair_frame(11, "9.9.9.9:5000", "192.168.1.50:5000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &no_private,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(11),
        })
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::ZERO),
        initial_tokens
    );
}

#[test]
fn client_pairing_withdrawn_block_and_abandoned_loss_suppression() {
    let mut client = ClientPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let clock = TestClock::default();
    let addrs = pair_addrs("9.9.9.9:5000", "5.5.5.5:1000");

    assert_eq!(
        client
            .begin_pair(
                PathId::ZERO,
                addrs,
                Reachability::Punch,
                VarInt::from(1u8),
                &mut quota,
                &clock,
                TestInstant::ZERO
            )
            .unwrap_err(),
        BeginPairError::InitialPathForbidden {
            source: InitialPathForbiddenError,
        }
    );

    let prepayment = client
        .begin_pair(
            PathId::new(1),
            addrs,
            Reachability::Punch,
            VarInt::from(1u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    assert_eq!(prepayment.bytes(), 512);

    assert_eq!(
        client
            .begin_pair(
                PathId::new(1),
                addrs,
                Reachability::Punch,
                VarInt::from(1u8),
                &mut quota,
                &clock,
                TestInstant::ZERO
            )
            .unwrap_err(),
        BeginPairError::DuplicatePathId {
            path_id: PathId::new(1)
        }
    );

    // Take frame -> in flight, then lose -> re-queued, take again -> in flight.
    let frame = client.take_pending_frame().unwrap();
    assert_eq!(frame.path_id().get(), PathId::new(1));
    assert_eq!(client.take_pending_frame(), None);
    client.on_frame_lost(PathId::new(1));
    assert!(client.has_pending_frames());
    assert!(client.take_pending_frame().is_some());

    client.on_path_abandoned(PathId::new(1), CANDIDATE_ADDRESS_WITHDRAWN);
    assert!(client.is_abandoned(PathId::new(1)));

    // Loss after abandon must NOT re-queue PAIR_PATH.
    client.on_frame_lost(PathId::new(1));
    assert!(!client.has_pending_frames());
    assert_eq!(client.take_pending_frame(), None);

    // Only the generation of the pair is blocked.
    let entity_addr: SocketAddr = "9.9.9.9:5000".parse().unwrap();
    assert!(client.is_withdrawn_blocked(entity_addr, VarInt::from(1u8)));
    assert!(!client.is_withdrawn_blocked(entity_addr, VarInt::from(2u8)));

    // Drain remaining punch quota and verify BeginPairError::QuotaExhausted.
    while quota
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Punch)
        .is_ok()
    {}
    assert!(matches!(
        client.begin_pair(
            PathId::new(2),
            addrs,
            Reachability::Punch,
            VarInt::from(5u8),
            &mut quota,
            &clock,
            TestInstant::ZERO
        ),
        Err(BeginPairError::QuotaExhausted { .. })
    ));
}

#[test]
fn withdrawn_block_covers_generations_up_to_that_of_the_pair() {
    let mut client = ClientPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let clock = TestClock::default();
    let entity_addr: SocketAddr = "9.9.9.9:5000".parse().unwrap();
    let addrs = pair_addrs("9.9.9.9:5000", "5.5.5.5:1000");

    client
        .begin_pair(
            PathId::new(1),
            addrs,
            Reachability::Punch,
            VarInt::from(3u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();

    client.on_path_abandoned(PathId::new(1), CANDIDATE_ADDRESS_WITHDRAWN);
    assert!(client.is_withdrawn_blocked(entity_addr, VarInt::from(2u8)));
    assert!(client.is_withdrawn_blocked(entity_addr, VarInt::from(3u8)));
    assert!(!client.is_withdrawn_blocked(entity_addr, VarInt::from(4u8)));
}

#[test]
fn dual_slot_same_address_uses_max_generation_and_stays_blocked_after_withdraw() {
    let limit = MaxCandidateAddresses::new(VarInt::from(4u8)).unwrap();
    let mut table = CandidateTable::new(limit);
    let addr = "9.9.9.9:5000";

    // Slot 0: Open / gen=2, Slot 1: Punch / gen=5
    table
        .apply_candidate(&CandidateAddressFrame::new(
            Reachability::Open,
            VarIntField::shortest(VarInt::from(0u8)),
            VarIntField::shortest(VarInt::from(2u8)),
            addr.parse().unwrap(),
        ))
        .unwrap();
    table
        .apply_candidate(&CandidateAddressFrame::new(
            Reachability::Punch,
            VarIntField::shortest(VarInt::from(1u8)),
            VarIntField::shortest(VarInt::from(5u8)),
            addr.parse().unwrap(),
        ))
        .unwrap();

    let eff = table.effective_candidates();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].reachability, Reachability::Open);
    assert_eq!(eff[0].generation, VarInt::from(5u8));

    let mut client = ClientPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let clock = TestClock::default();
    let addrs = pair_addrs(addr, "5.5.5.5:1000");

    client
        .begin_pair(
            PathId::new(1),
            addrs,
            eff[0].reachability,
            eff[0].generation,
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();

    // Withdraw slot 0; slot 1 (Punch / gen=5) remains active, and abandon blocks up to gen=5.
    table
        .apply_withdraw(&WithdrawCandidateAddressFrame::new(
            VarIntField::shortest(VarInt::from(0u8)),
            VarIntField::shortest(VarInt::from(3u8)),
        ))
        .unwrap();
    let remaining = table.effective_candidates();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].reachability, Reachability::Punch);
    assert_eq!(remaining[0].generation, VarInt::from(5u8));

    client.on_path_abandoned(PathId::new(1), CANDIDATE_ADDRESS_WITHDRAWN);
    assert!(client.is_withdrawn_blocked(remaining[0].address, remaining[0].generation));
}

#[test]
fn path_retirement_and_bounded_withdrawn_blocks_prevent_unbounded_growth() {
    assert_eq!(DEFAULT_MAX_WITHDRAWN_BLOCKS, 1024);

    // 1. EntityPairingCore::on_path_retired removes seen_pairs entry so path_id
    //    can be reused cleanly after retirement.
    let limit = MaxCandidateAddresses::new(VarInt::from(2u8)).unwrap();
    let mut published = PublishTable::new(limit);
    published
        .set_slot(
            VarInt::from(0u8),
            PublishedCandidate {
                address: "1.1.1.1:443".parse().unwrap(),
                reachability: Reachability::Relay,
            },
        )
        .unwrap();
    let mut entity = EntityPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let filter = AddressFilterPolicy::default();
    let clock = TestClock::default();

    assert_eq!(
        entity.on_pair_path(
            &pair_frame(1, "1.1.1.1:443", "5.5.5.5:1000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(1),
        })
    );
    entity.on_path_retired(PathId::new(1));
    assert_eq!(
        entity.on_pair_path(
            &pair_frame(1, "1.1.1.1:443", "5.5.5.5:2000"),
            EntityPathStatus::UnusedOrPrepared,
            &published,
            &mut quota,
            &filter,
            &clock,
            TestInstant::ZERO,
        ),
        Ok(EntityPairAction::AcceptWithoutActiveProbe {
            path_id: PathId::new(1),
        })
    );

    // 2. ClientPairingCore::on_path_retired and bounded withdrawn_generations.
    let mut client = ClientPairingCore::with_max_withdrawn_blocks(2);
    assert_eq!(client.max_withdrawn_blocks(), 2);

    let addrs1 = pair_addrs("198.51.100.1:5000", "5.5.5.5:1000");
    let addrs2 = pair_addrs("198.51.100.2:5000", "5.5.5.5:1000");
    let addrs3 = pair_addrs("198.51.100.3:5000", "5.5.5.5:1000");

    client
        .begin_pair(
            PathId::new(1),
            addrs1,
            Reachability::Open,
            VarInt::from(1u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    client.on_path_abandoned(PathId::new(1), CANDIDATE_ADDRESS_WITHDRAWN);
    assert!(client.is_abandoned(PathId::new(1)));
    client.on_path_retired(PathId::new(1));
    assert!(!client.is_abandoned(PathId::new(1)));

    client
        .begin_pair(
            PathId::new(2),
            addrs2,
            Reachability::Open,
            VarInt::from(3u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    client.on_path_abandoned(PathId::new(2), CANDIDATE_ADDRESS_WITHDRAWN);

    // Adding a 3rd entry evicts the oldest generation (addrs1 at gen 1).
    client
        .begin_pair(
            PathId::new(3),
            addrs3,
            Reachability::Open,
            VarInt::from(5u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    client.on_path_abandoned(PathId::new(3), CANDIDATE_ADDRESS_WITHDRAWN);

    assert_eq!(client.withdrawn_block_count(), 2);
    assert!(!client.is_withdrawn_blocked(addrs1.entity(), VarInt::from(1u8)));
    assert!(client.is_withdrawn_blocked(addrs2.entity(), VarInt::from(3u8)));
    assert!(client.is_withdrawn_blocked(addrs3.entity(), VarInt::from(5u8)));

    // Manual pruning below min_generation removes addrs2 (gen 3 < 4).
    client.prune_withdrawn_blocks_below(VarInt::from(4u8));
    assert_eq!(client.withdrawn_block_count(), 1);
    assert!(!client.is_withdrawn_blocked(addrs2.entity(), VarInt::from(3u8)));
    assert!(client.is_withdrawn_blocked(addrs3.entity(), VarInt::from(5u8)));
}

#[test]
fn peek_pending_frame_does_not_mark_in_flight() {
    let mut sender = RequestPairingSender::new();
    assert_eq!(sender.peek_pending_frame(), None);
    sender.request(false);
    assert_eq!(
        sender.peek_pending_frame(),
        Some(RequestPairingFrame::OPTIONAL)
    );
    assert_eq!(
        sender.peek_pending_frame(),
        Some(RequestPairingFrame::OPTIONAL)
    );
    assert_eq!(
        sender.take_pending_frame(),
        Some(RequestPairingFrame::OPTIONAL)
    );
    assert_eq!(sender.peek_pending_frame(), None);

    let clock = TestClock::default();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let mut client = ClientPairingCore::new();
    assert_eq!(client.peek_pending_frame(), None);
    let addrs = pair_addrs("198.51.100.1:5000", "5.5.5.5:1000");
    client
        .begin_pair(
            PathId::new(1),
            addrs,
            Reachability::Open,
            VarInt::from(1u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    let expected = pair_frame(1, "198.51.100.1:5000", "5.5.5.5:1000");
    assert_eq!(client.peek_pending_frame(), Some(expected));
    assert_eq!(client.peek_pending_frame(), Some(expected));
    assert!(client.has_pending_frames());
    assert_eq!(client.take_pending_frame(), Some(expected));
    assert_eq!(client.peek_pending_frame(), None);
    assert!(!client.has_pending_frames());
}

#[test]
fn spurious_loss_followed_by_delayed_ack_clears_request_pairing_and_client_pair_path() {
    let mut sender = RequestPairingSender::new();
    sender.request(true);
    let req_frame = sender.take_pending_frame().unwrap();
    sender.on_frame_lost(req_frame);
    assert_eq!(sender.peek_pending_frame(), Some(req_frame));
    sender.on_frame_acked(req_frame);
    assert_eq!(sender.peek_pending_frame(), None);

    let clock = TestClock::default();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let mut client = ClientPairingCore::new();
    let path_id = PathId::new(1);
    client
        .begin_pair(
            path_id,
            pair_addrs("198.51.100.1:5000", "5.5.5.5:1000"),
            Reachability::Open,
            VarInt::from(1u8),
            &mut quota,
            &clock,
            TestInstant::ZERO,
        )
        .unwrap();
    let pair_frame = client.take_pending_frame().unwrap();
    assert_eq!(pair_frame.path_id().get(), path_id);
    client.on_frame_lost(path_id);
    assert!(client.has_pending_frames());
    client.on_frame_acked(path_id);
    assert!(!client.has_pending_frames());
    assert_eq!(client.peek_pending_frame(), None);
}
