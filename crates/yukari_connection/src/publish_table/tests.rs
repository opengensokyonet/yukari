use core::net::SocketAddr;

use super::{
    OutboundCandidateFrame, PublishSlotError, PublishTable, PublishedCandidate,
    reachability_from_candidate_kind,
};
use crate::candidate_table::SlotIndexOutOfRangeError;
use sakuya_var_int::VarInt;
use yukari_address::published::CandidateKind;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

fn limit(n: u64) -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::new(n).unwrap()).unwrap()
}

fn cand(addr: &str, reachability: Reachability) -> PublishedCandidate {
    PublishedCandidate {
        address: addr.parse().unwrap(),
        reachability,
    }
}

#[test]
fn candidate_kind_conversion_matches() {
    assert_eq!(
        reachability_from_candidate_kind(CandidateKind::Relay),
        Reachability::Relay
    );
    assert_eq!(
        reachability_from_candidate_kind(CandidateKind::Open),
        Reachability::Open
    );
    assert_eq!(
        reachability_from_candidate_kind(CandidateKind::Punch),
        Reachability::Punch
    );
}

#[test]
fn sparse_max_limit_and_bounds_check() {
    let mut small = PublishTable::new(limit(2));
    assert_eq!(
        small.set_slot(VarInt::from(2u8), cand("1.1.1.1:443", Reachability::Open)),
        Err(PublishSlotError::IndexOutOfRange {
            source: SlotIndexOutOfRangeError::new(VarInt::from(2u8), limit(2)).unwrap(),
        })
    );
    assert_eq!(
        small.withdraw_slot(VarInt::from(2u8)),
        Err(PublishSlotError::IndexOutOfRange {
            source: SlotIndexOutOfRangeError::new(VarInt::from(2u8), limit(2)).unwrap(),
        })
    );
    assert!(SlotIndexOutOfRangeError::new(VarInt::from(1u8), limit(2)).is_none());

    let mut huge = PublishTable::new(MaxCandidateAddresses::new(VarInt::MAX).unwrap());
    let high = VarInt::new(VarInt::MAX.get() - 1).unwrap();
    huge.set_slot(high, cand("1.1.1.1:443", Reachability::Open))
        .unwrap();
    assert_eq!(huge.active_count(), 1);
    assert!(
        huge.lookup_current("1.1.1.1:443".parse().unwrap())
            .is_some()
    );
}

#[test]
fn only_latest_generation_is_retransmitted_and_acked() {
    let mut table = PublishTable::new(limit(4));
    table
        .set_slot(VarInt::ZERO, cand("93.184.216.34:443", Reachability::Punch))
        .unwrap();

    let peeked = table.peek_pending_frame().unwrap();
    let first = match table.take_pending_frame().unwrap() {
        OutboundCandidateFrame::Candidate(f) => f,
        OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
    };
    assert_eq!(peeked, OutboundCandidateFrame::Candidate(first));
    assert_eq!(table.peek_pending_frame(), None);
    assert_eq!(first.generation().get(), VarInt::from(1u8));
    assert!(!table.has_pending_frames());

    // Supersede slot 0 while generation 1 is in flight.
    table
        .set_slot(VarInt::ZERO, cand("93.184.216.35:443", Reachability::Open))
        .unwrap();
    assert!(table.has_pending_frames());

    // Old generation 1 loss or ACK must NOT touch generation 2 pending state.
    table.on_frame_lost(VarInt::ZERO, VarInt::from(1u8));
    table.on_frame_acked(VarInt::ZERO, VarInt::from(1u8));
    let second = match table.take_pending_frame().unwrap() {
        OutboundCandidateFrame::Candidate(f) => f,
        OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
    };
    assert_eq!(second.generation().get(), VarInt::from(2u8));
    assert_eq!(
        second.address(),
        "93.184.216.35:443".parse::<SocketAddr>().unwrap()
    );

    // Stale ACK for gen 1 while gen 2 is in flight must not clear gen 2.
    table.on_frame_acked(VarInt::ZERO, VarInt::from(1u8));
    table.on_frame_lost(VarInt::ZERO, VarInt::from(2u8));
    assert!(table.has_pending_frames());
    let resent = match table.take_pending_frame().unwrap() {
        OutboundCandidateFrame::Candidate(f) => f,
        OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
    };
    assert_eq!(resent.generation().get(), VarInt::from(2u8));

    // Withdraw supersedes in-flight gen 2; loss of gen 2 does not resend gen 2.
    table.withdraw_slot(VarInt::ZERO).unwrap();
    table.on_frame_lost(VarInt::ZERO, VarInt::from(2u8));
    let withdraw = match table.take_pending_frame().unwrap() {
        OutboundCandidateFrame::Withdraw(w) => w,
        OutboundCandidateFrame::Candidate(_) => panic!("expected withdraw frame"),
    };
    assert_eq!(withdraw.generation().get(), VarInt::from(3u8));
    table.on_frame_acked(VarInt::ZERO, VarInt::from(3u8));
    assert!(!table.has_pending_frames());
    assert_eq!(table.active_count(), 0);
    assert!(
        table
            .lookup_current("93.184.216.35:443".parse().unwrap())
            .is_none()
    );
}

#[test]
fn sync_desired_preserves_slots_reuses_empty_and_truncates_by_priority() {
    let mut table = PublishTable::new(limit(2));
    let relay = cand("1.1.1.1:443", Reachability::Relay);
    let open = cand("8.8.8.8:443", Reachability::Open);
    let punch = cand("9.9.9.9:5000", Reachability::Punch);

    // Truncate 3 desired down to 2, keeping Relay and Open over Punch.
    table
        .sync_desired(&[punch.clone(), open.clone(), relay.clone()])
        .unwrap();
    assert_eq!(table.active_count(), 2);
    assert!(table.lookup_current(relay.address).is_some());
    assert!(table.lookup_current(open.address).is_some());
    assert!(table.lookup_current(punch.address).is_none());

    // Drain and ACK initial frames.
    while let Some(frame) = table.take_pending_frame() {
        match frame {
            OutboundCandidateFrame::Candidate(f) => {
                table.on_frame_acked(f.index().get(), f.generation().get());
            }
            OutboundCandidateFrame::Withdraw(w) => {
                table.on_frame_acked(w.index().get(), w.generation().get());
            }
        }
    }
    assert!(!table.has_pending_frames());

    // Identify which slot held `open` vs `relay`.
    let open_is_slot0 = table.lookup_current(open.address).is_some();
    assert!(open_is_slot0);

    // Remove `open`, keep `relay`, add `punch`: `relay` stays untouched in its
    // slot, `open`'s slot is overwritten/reused after withdrawal.
    table.sync_desired(&[relay.clone(), punch.clone()]).unwrap();
    assert_eq!(table.active_count(), 2);
    assert!(table.lookup_current(relay.address).is_some());
    assert!(table.lookup_current(punch.address).is_some());
    assert!(table.lookup_current(open.address).is_none());

    // Only the changed slot should produce pending frames; `relay`'s slot was untouched.
    // Because withdrawn `open` was paired directly with `punch`, the slot's
    // generation incremented only once (gen 1 = relay, gen 2 = open, gen 3 = punch).
    let mut pending = Vec::new();
    while let Some(frame) = table.take_pending_frame() {
        pending.push(frame);
    }
    assert_eq!(pending.len(), 1);
    match pending[0] {
        OutboundCandidateFrame::Candidate(f) => {
            assert_eq!(f.address(), punch.address);
            assert_eq!(f.generation().get(), VarInt::from(3u8));
        }
        OutboundCandidateFrame::Withdraw(_) => panic!("expected slot reuse candidate"),
    }
}

#[test]
fn sync_desired_explicitly_withdraws_disappeared_addresses() {
    let mut table = PublishTable::new(limit(4));
    let a = cand("1.1.1.1:443", Reachability::Open);
    let b = cand("8.8.8.8:443", Reachability::Punch);
    table.sync_desired(&[a.clone(), b]).unwrap();
    while table.take_pending_frame().is_some() {}

    table.sync_desired(core::slice::from_ref(&a)).unwrap();
    assert_eq!(table.active_count(), 1);
    let frame = table.take_pending_frame().unwrap();
    assert!(matches!(frame, OutboundCandidateFrame::Withdraw(_)));
    assert!(!table.has_pending_frames());

    // Reusing an explicitly emptied slot before claiming a higher unused index.
    table
        .sync_desired(&[a, cand("9.9.9.9:5000", Reachability::Punch)])
        .unwrap();
    let frame = table.take_pending_frame().unwrap();
    match frame {
        OutboundCandidateFrame::Candidate(f) => {
            assert_eq!(f.index().get(), VarInt::from(1u8));
        }
        OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
    }
}

#[test]
fn generation_exhausted_returns_error_and_sync_desired_is_atomic() {
    let mut table = PublishTable::new(limit(4));
    let a = cand("1.1.1.1:443", Reachability::Open);
    let b = cand("8.8.8.8:443", Reachability::Open);
    table.sync_desired(&[a.clone(), b.clone()]).unwrap();
    while table.take_pending_frame().is_some() {}

    // With 1 generation remaining (VarInt::MAX), syncing 2 changes must fail
    // upfront without leaving a half-updated table.
    table.set_next_generation_for_test(VarInt::MAX.get());
    let c = cand("9.9.9.9:5000", Reachability::Punch);
    let d = cand("4.4.4.4:5000", Reachability::Punch);
    assert_eq!(
        table.sync_desired(&[c, d]),
        Err(PublishSlotError::GenerationExhausted)
    );
    assert_eq!(table.active_count(), 2);
    assert!(table.lookup_current(a.address).is_some());
    assert!(table.lookup_current(b.address).is_some());
    assert!(!table.has_pending_frames());

    table.set_next_generation_for_test(VarInt::MAX.get().saturating_add(1));
    assert_eq!(
        table.set_slot(VarInt::ZERO, cand("2.2.2.2:443", Reachability::Open)),
        Err(PublishSlotError::GenerationExhausted)
    );
}

#[test]
fn spurious_loss_followed_by_delayed_ack_syncs_slot_without_retransmission() {
    let mut table = PublishTable::new(limit(4));
    table
        .set_slot(VarInt::ZERO, cand("1.1.1.1:443", Reachability::Open))
        .unwrap();

    let frame = match table.take_pending_frame().unwrap() {
        OutboundCandidateFrame::Candidate(f) => f,
        OutboundCandidateFrame::Withdraw(_) => panic!("expected candidate frame"),
    };
    table.on_frame_lost(frame.index().get(), frame.generation().get());
    assert!(table.has_pending_frames());

    // Delayed ACK arrives while slot is PendingSend at the same generation.
    table.on_frame_acked(frame.index().get(), frame.generation().get());
    assert!(!table.has_pending_frames());
    assert_eq!(table.peek_pending_frame(), None);
}

#[test]
fn ipv6_publication_uses_only_ip_and_port() {
    let mut table = PublishTable::new(limit(2));
    let wire = cand("[2001:db8::1]:443", Reachability::Open);
    let scoped = PublishedCandidate {
        address: SocketAddr::V6(core::net::SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            443,
            12,
            3,
        )),
        reachability: Reachability::Open,
    };
    table.set_slot(VarInt::ZERO, scoped.clone()).unwrap();
    assert_eq!(table.lookup_current(wire.address), Some(&wire));
    assert_eq!(table.lookup_current(scoped.address), Some(&wire));
    let revision = table.revision();
    table.take_pending_frame().unwrap();
    table.set_slot(VarInt::ZERO, wire.clone()).unwrap();
    table
        .sync_desired(&[
            PublishedCandidate {
                reachability: Reachability::Punch,
                ..wire.clone()
            },
            scoped,
        ])
        .unwrap();
    assert_eq!(table.active_count(), 1);
    assert_eq!(table.lookup_current(wire.address), Some(&wire));
    assert_eq!(table.revision(), revision);
    assert!(!table.has_pending_frames());
}

#[test]
fn sync_updates_then_replaces_then_fills_empty_before_unused_indices() {
    let mut table = PublishTable::new(limit(5));
    let open = |n| cand(&format!("192.0.2.{n}:443"), Reachability::Open);
    table.set_slot(VarInt::from(4u8), open(4)).unwrap();
    table.set_slot(VarInt::from(2u8), open(2)).unwrap();
    table.set_slot(VarInt::from(3u8), open(3)).unwrap();
    table.withdraw_slot(VarInt::from(3u8)).unwrap();

    let updated = cand("192.0.2.4:443", Reachability::Relay);
    table
        .sync_desired(&[open(9), open(7), updated.clone(), open(6), open(8), open(1)])
        .unwrap();
    // Input order excludes 1. Address order places 6 through 9.
    for (index, candidate, generation) in [
        (4, updated, 5u8),
        (2, open(6), 6),
        (3, open(7), 7),
        (0, open(8), 8),
        (1, open(9), 9),
    ] {
        let slot = &table.slots[&index];
        assert_eq!(slot.candidate(), Some(&candidate));
        assert_eq!(slot.generation, VarInt::from(generation));
    }
}

#[test]
fn withdrawal_before_packet_write_does_not_imply_delivery() {
    let mut table = PublishTable::new(limit(1));
    let index = VarInt::from(0u8);
    table
        .set_slot(index, cand("1.1.1.1:443", Reachability::Punch))
        .unwrap();
    let Some(OutboundCandidateFrame::Candidate(frame)) = table.current_frames().next() else {
        panic!()
    };
    assert!(!table.packet_written(index, frame.generation().get()));
    table.withdraw_slot(index).unwrap();
    let Some(OutboundCandidateFrame::Withdraw(withdraw)) = table.current_frames().next() else {
        panic!()
    };
    let prior = table.withdrawn_candidate(index).unwrap();
    assert_eq!(prior.address, frame.address());
    assert_eq!(prior.generation, frame.generation().get());
    assert!(!prior.packet_written);
    let generation = withdraw.generation().get();
    assert!(generation > frame.generation().get());
    assert!(!table.mark_frame_in_flight(index, frame.generation().get()));
    assert!(!table.packet_written(index, generation));
    assert!(table.mark_frame_in_flight(index, generation));
    table.on_frame_lost(index, generation);
    assert!(table.packet_written(index, generation));
    assert!(!table.packet_written(index, frame.generation().get()));
    table
        .set_slot(index, cand("1.1.1.2:443", Reachability::Open))
        .unwrap();
    assert_eq!(table.withdrawn_candidate(index), None);
}
