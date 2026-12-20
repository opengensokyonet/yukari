use core::net::SocketAddr;

use super::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo};
use crate::candidate_table::CandidateTable;
use crate::pairing::ClientPairingCore;
use crate::policy::{AddressFilterPolicy, OrchestratorConfig};
use crate::quota::{ProbeQuotaConfig, ProbeTokenBucket};
use crate::test_support::{TestClock, TestInstant};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;
use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::candidate_address::CandidateAddressFrame;
use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

/// The candidate address limit that the client mechanism advertises in these
/// tests.
fn max_candidates() -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::from(16u8)).unwrap()
}

fn cand_frame(
    reachability: Reachability,
    idx: u64,
    generation: u64,
    addr: &str,
) -> CandidateAddressFrame {
    CandidateAddressFrame::new(
        reachability,
        VarIntField::shortest(VarInt::new(idx).unwrap()),
        VarIntField::shortest(VarInt::new(generation).unwrap()),
        addr.parse().unwrap(),
    )
}

fn withdraw_frame(idx: u64, generation: u64) -> WithdrawCandidateAddressFrame {
    WithdrawCandidateAddressFrame::new(
        VarIntField::shortest(VarInt::new(idx).unwrap()),
        VarIntField::shortest(VarInt::new(generation).unwrap()),
    )
}

fn locals() -> Vec<LocalSocketInfo> {
    vec![LocalSocketInfo::new(
        "10.0.0.2:4000".parse().unwrap(),
        vec!["8.8.4.4:4000".parse().unwrap()],
    )]
}

#[test]
fn priority_ordering_open_then_punch_then_relay_without_mutating_quota() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Relay, 0, 1, "1.1.1.1:443"))
        .unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 1, 2, "9.9.9.9:5000"))
        .unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 2, 3, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();

    let actions = orch.poll_actions(
        &clock,
        TestInstant::ZERO,
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &locals(),
    );
    assert_eq!(actions.len(), 3);
    let order: Vec<(Reachability, SocketAddr)> = actions
        .iter()
        .map(|a| match a {
            ClientOrchestratorAction::StartPair {
                addresses,
                reachability,
                ..
            } => (*reachability, addresses.entity()),
            other => panic!("unexpected action {other:?}"),
        })
        .collect();
    assert_eq!(
        order,
        vec![
            (Reachability::Open, "8.8.8.8:443".parse().unwrap()),
            (Reachability::Punch, "9.9.9.9:5000".parse().unwrap()),
            (Reachability::Relay, "1.1.1.1:443".parse().unwrap()),
        ]
    );
    // poll_actions must NOT deduct quota directly.
    assert_eq!(quota.available_bytes(&clock, TestInstant::ZERO), 8192);
}

#[test]
fn network_change_debounce_coalesces_refills_and_clears_backoffs() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let mut pairing = ClientPairingCore::new();
    let loc = locals();

    // Drain quota and trigger a failure backoff (2s).
    while quota.try_charge_entity(&clock, TestInstant::ZERO).is_ok() {}
    orch.on_pair_started(
        PathId::new(1),
        "8.8.8.8:443".parse().unwrap(),
        TestInstant::ZERO,
    );
    orch.on_path_failed_or_abandoned(&clock, PathId::new(1), None, TestInstant::ZERO);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(2)));

    // Network change at t=100ms -> debounce deadline at 300ms (< 2000ms backoff).
    orch.on_local_network_change(&clock, TestInstant::from_millis(100));
    assert_eq!(
        orch.next_deadline(&clock),
        Some(TestInstant::from_millis(300))
    );

    // Second network change at t=250ms pushes debounce to 450ms.
    orch.on_local_network_change(&clock, TestInstant::from_millis(250));
    assert_eq!(
        orch.next_deadline(&clock),
        Some(TestInstant::from_millis(450))
    );

    // During debounce at t=400ms: no StartPair emitted, quota still 0.
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_millis(400),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::from_millis(400)),
        0
    );

    // At t=450ms debounce fires: refills quota to 8192, clears backoff, emits StartPair!
    let actions = orch.poll_actions(
        &clock,
        TestInstant::from_millis(450),
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::from_millis(450)),
        8192
    );
    assert_eq!(actions.len(), 1);
    match actions[0] {
        ClientOrchestratorAction::StartPair {
            addresses,
            generation,
            ..
        } => {
            assert_eq!(
                addresses.entity(),
                "8.8.8.8:443".parse::<SocketAddr>().unwrap()
            );
            pairing
                .begin_pair(
                    PathId::new(2),
                    addresses,
                    Reachability::Open,
                    generation,
                    &mut quota,
                    &clock,
                    TestInstant::from_millis(450),
                )
                .unwrap();
            orch.on_pair_started(
                PathId::new(2),
                addresses.entity(),
                TestInstant::from_millis(450),
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(orch.next_deadline(&clock), None);
}

#[test]
fn exponential_backoff_2_4_8_capped_at_60_and_withdrawn_skips_retries() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let mut pairing = ClientPairingCore::new();
    let loc = locals();

    let expected_delays_secs = [2u64, 4, 8, 16, 32, 60, 60];
    let mut now_secs = 0u64;
    for (idx, &delay) in expected_delays_secs.iter().enumerate() {
        let pid = PathId::new(u32::try_from(idx + 1).unwrap());
        let now = TestInstant::from_secs(now_secs);
        let actions = orch.poll_actions(
            &clock,
            now,
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc,
        );
        assert_eq!(actions.len(), 1);
        orch.on_pair_started(pid, entity, now);
        orch.on_path_failed_or_abandoned(&clock, pid, None, now);

        // Next retry deadline must be now + delay.
        assert_eq!(
            orch.next_deadline(&clock),
            Some(TestInstant::from_secs(now_secs + delay))
        );
        // Before deadline, no StartPair is emitted.
        assert!(
            orch.poll_actions(
                &clock,
                TestInstant::from_secs(now_secs + delay - 1),
                &candidates,
                &pairing,
                &mut quota,
                &AddressFilterPolicy::default(),
                &loc
            )
            .is_empty()
        );
        now_secs += delay;
    }

    // Now simulate CANDIDATE_ADDRESS_WITHDRAWN: pairing blocks retries at gen 1,
    // unblocks at gen 2.
    let pid = PathId::new(10);
    let now = TestInstant::from_secs(now_secs);
    let actions = orch.poll_actions(
        &clock,
        now,
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert_eq!(actions.len(), 1);
    let ClientOrchestratorAction::StartPair {
        addresses,
        reachability,
        generation,
        ..
    } = actions[0]
    else {
        panic!("expected StartPair");
    };
    pairing
        .begin_pair(
            pid,
            addresses,
            reachability,
            generation,
            &mut quota,
            &clock,
            now,
        )
        .unwrap();
    orch.on_pair_started(pid, entity, now);
    pairing.on_path_abandoned(pid, CANDIDATE_ADDRESS_WITHDRAWN, Some(generation));
    orch.on_path_failed_or_abandoned(&clock, pid, Some(CANDIDATE_ADDRESS_WITHDRAWN), now);

    // No backoff deadline was armed for CANDIDATE_ADDRESS_WITHDRAWN, and retry is blocked.
    assert_eq!(orch.next_deadline(&clock), None);
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(now_secs + 100),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );

    // New generation 2 unblocks retry.
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 2, "8.8.8.8:443"))
        .unwrap();
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(now_secs + 100),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .len(),
        1
    );
}

#[test]
fn keepalive_10s_consent_30s_and_new_ack_reset() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let candidates = CandidateTable::new(max_candidates());
    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();
    let pid = PathId::new(1);

    orch.on_pair_started(pid, "8.8.8.8:443".parse().unwrap(), TestInstant::ZERO);
    orch.on_path_validated(pid, TestInstant::ZERO);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(10)));

    // t=9s: neither ping nor abandon.
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(9),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );

    // t=10s: first PingPath, next deadline 20s.
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(10),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(20)));

    // t=15s: throttled until 20s.
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(15),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );

    // New ACK at t=15s resets keepalive to 25s and consent to 45s!
    orch.on_new_ack(pid, TestInstant::from_secs(15));
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(25)));

    // Stale ACK at t=10s (< last_new_ack_at = 15s) after ping at t=25s must NOT clear last_ping_sent_at!
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(25),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    orch.on_new_ack(pid, TestInstant::from_secs(10));
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(35)));
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(30),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );

    // t=35s -> PingPath, t=44s -> silent, t=45s -> AbandonPath!
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(35),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(45)));
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(44),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(45),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::AbandonPath {
            path_id: pid,
            error: PATH_UNSTABLE_OR_POOR,
        }]
    );
    // Consent expiration arms initial retry backoff (45s + 2s = 47s) to
    // prevent immediate tight-loop retries against an unreachable candidate.
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(47)));
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(60),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );
}

#[test]
fn quota_refill_deadline_arms_when_candidate_is_deferred_by_quota() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "203.0.113.10:5000"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();

    // Drain Punch budget down to the reserve floor (2048B) at t = 0.
    while quota
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Punch)
        .is_ok()
    {}
    assert_eq!(quota.available_bytes(&clock, TestInstant::ZERO), 2048);

    // Candidate is deferred due to quota, so next_deadline must arm at the
    // next discrete refill (t = 5s).
    let actions = orch.poll_actions(
        &clock,
        TestInstant::ZERO,
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert!(actions.is_empty());
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(5)));

    // At t = 5s, 512B refills (2560B >= 2048B + 512B), unblocking StartPair.
    let actions = orch.poll_actions(
        &clock,
        TestInstant::from_secs(5),
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        ClientOrchestratorAction::StartPair {
            reachability: Reachability::Punch,
            ..
        }
    ));
}

#[test]
fn full_bucket_emitting_batch_arms_refill_timer_when_13th_punch_is_deferred() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    for idx in 0..13u64 {
        let addr = format!("203.0.113.{}:5000", idx + 1);
        candidates
            .apply_candidate(&cand_frame(Reachability::Punch, idx, 1, &addr))
            .unwrap();
    }

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();

    let now = TestInstant::from_secs(10);
    let actions = orch.poll_actions(
        &clock,
        now,
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert_eq!(actions.len(), 12);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(15)));
}

#[test]
fn expired_backoffs_for_withdrawn_candidates_are_pruned_in_poll_actions() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();

    orch.on_pair_started(
        PathId::new(1),
        "8.8.8.8:443".parse().unwrap(),
        TestInstant::ZERO,
    );
    orch.on_path_failed_or_abandoned(&clock, PathId::new(1), None, TestInstant::ZERO);
    assert_eq!(orch.backoffs.len(), 1);

    // Withdraw candidate before backoff expires: backoff stays until retry_after.
    candidates.apply_withdraw(&withdraw_frame(0, 2)).unwrap();
    orch.poll_actions(
        &clock,
        TestInstant::from_secs(1),
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert_eq!(orch.backoffs.len(), 1);

    // Once retry_after (2s) has elapsed and candidate is still absent, backoff is cleaned up.
    orch.poll_actions(
        &clock,
        TestInstant::from_secs(2),
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert!(orch.backoffs.is_empty());
}

#[test]
fn checked_add_overflow_in_orchestrator_does_not_panic() {
    let cfg = OrchestratorConfig::standard();
    let now = TestInstant::from_secs(100);
    // Max instant below any debounce (+200ms), backoff (+2s), refill (+5s),
    // keepalive (+10s), or consent (+30s) addition from `now`.
    let clock = TestClock::with_max_instant(now, TestInstant::from_secs(100));
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "203.0.113.10:5000"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), now);
    let pairing = ClientPairingCore::new();
    let loc = locals();

    // Debounce overflow is ignored without panic.
    orch.on_local_network_change(&clock, now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Backoff overflow is ignored without panic.
    orch.on_pair_started(PathId::new(1), "8.8.8.8:443".parse().unwrap(), now);
    orch.on_path_failed_or_abandoned(&clock, PathId::new(1), None, now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Active path keepalive/consent overflow is ignored without panic.
    orch.on_pair_started(PathId::new(2), "1.1.1.1:443".parse().unwrap(), now);
    orch.on_path_validated(PathId::new(2), now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Deferred quota refill overflow in poll_actions is ignored without panic.
    while quota
        .try_charge_client(&clock, now, Reachability::Punch)
        .is_ok()
    {}
    let actions = orch.poll_actions(
        &clock,
        now,
        &candidates,
        &pairing,
        &mut quota,
        &AddressFilterPolicy::default(),
        &loc,
    );
    assert!(actions.is_empty());
    assert_eq!(orch.next_deadline(&clock), None);
}

#[test]
fn same_last_new_ack_at_in_keepalive_window_does_not_flood_pings() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let candidates = CandidateTable::new(max_candidates());
    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();
    let pid = PathId::new(1);

    orch.on_pair_started(pid, "8.8.8.8:443".parse().unwrap(), TestInstant::ZERO);
    orch.on_path_validated(pid, TestInstant::ZERO);

    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(10),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );

    // Repeatedly feeding the same last_new_ack_at in 10s..20s must not clear
    // last_ping_sent_at or emit high-frequency PingPath actions.
    for sec in [11, 15, 19] {
        orch.on_new_ack(pid, TestInstant::ZERO);
        assert!(
            orch.poll_actions(
                &clock,
                TestInstant::from_secs(sec),
                &candidates,
                &pairing,
                &mut quota,
                &AddressFilterPolicy::default(),
                &loc
            )
            .is_empty(),
            "unexpected ping flood at t={sec}s"
        );
        assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(20)));
    }

    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(20),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    orch.on_new_ack(pid, TestInstant::ZERO);
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(25),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(30),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::AbandonPath {
            path_id: pid,
            error: PATH_UNSTABLE_OR_POOR,
        }]
    );
}

#[test]
fn duplicate_on_path_validated_preserves_entity_addr() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();
    let pid = PathId::new(1);

    orch.on_pair_started(pid, entity, TestInstant::ZERO);
    orch.on_path_validated(pid, TestInstant::from_secs(1));
    // Redundant validation event for an already active path must preserve entity_addr.
    orch.on_path_validated(pid, TestInstant::from_secs(2));

    assert_eq!(
        orch.active_paths.get(&pid).and_then(|a| a.entity_addr),
        Some(entity)
    );
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(5),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );

    // Consent timeout at 32s still attributes backoff to `entity`.
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(32),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        ),
        vec![ClientOrchestratorAction::AbandonPath {
            path_id: pid,
            error: PATH_UNSTABLE_OR_POOR,
        }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(34)));
}

#[test]
fn path_retired_event_clears_probing_and_active_without_backoff() {
    use crate::YukariArgs;
    use crate::driver_state::YukariState;
    use crate::negotiation::NegotiationState;
    use crate::orchestrator_bridge::step_client_orchestrator;
    use crate::policy::AddressFilterPolicy;
    use crate::quota::ProbeQuotaConfig;
    use nitori_clock::MonotonicClock;
    use sakuya_wire_v1::role::Role;
    use yukari_wire::transport_parameter::MaxCandidateAddresses;

    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let mut state: YukariState<TestInstant> = YukariState::new(YukariArgs::client(
        MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap(),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    state.finish_negotiation(
        Role::Client,
        NegotiationState::Enabled {
            max_candidate_addresses: MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap(),
        },
        TestInstant::ZERO,
    );
    state
        .client_mut()
        .unwrap()
        .candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();
    state.drain_events();

    let mut orch = ClientOrchestrator::new(cfg);
    let loc = locals();

    // 1. Probing path retired directly -> clears probing_paths with no backoff.
    let p1 = PathId::new(1);
    orch.on_pair_started(p1, entity, TestInstant::ZERO);
    state.record_client_pair_started(p1, entity);
    state.on_path_retired(p1);
    let actions = step_client_orchestrator(
        &mut state,
        &mut orch,
        &loc,
        [],
        TestInstant::from_secs(1),
        |at, by| clock.checked_add(at, by),
    );
    assert!(orch.probing_paths.is_empty());
    assert_eq!(orch.next_deadline(&clock), None);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        ClientOrchestratorAction::StartPair { .. }
    ));

    // 2. Validated active path retired directly -> clears active_paths with no backoff.
    let p2 = PathId::new(2);
    orch.on_pair_started(p2, entity, TestInstant::from_secs(1));
    state.record_client_pair_started(p2, entity);
    state.on_path_validated(p2);
    let actions = step_client_orchestrator(
        &mut state,
        &mut orch,
        &loc,
        [],
        TestInstant::from_secs(2),
        |at, by| clock.checked_add(at, by),
    );
    assert!(actions.is_empty());
    assert!(orch.active_paths.contains_key(&p2));

    state.on_path_retired(p2);
    let actions = step_client_orchestrator(
        &mut state,
        &mut orch,
        &loc,
        [],
        TestInstant::from_secs(3),
        |at, by| clock.checked_add(at, by),
    );
    assert!(orch.active_paths.is_empty());
    assert_eq!(orch.next_deadline(&clock), None);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        ClientOrchestratorAction::StartPair { .. }
    ));
}

#[test]
fn pair_start_failed_arms_backoff_and_quota_blocked_arms_refill_deadline() {
    use core::time::Duration;

    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();

    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let loc = locals();

    // Start failure escalates backoff (2s then 4s) and suppresses immediate retries.
    orch.on_pair_start_failed(&clock, entity, TestInstant::ZERO);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(2)));
    assert!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(1),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .is_empty()
    );
    assert_eq!(
        orch.poll_actions(
            &clock,
            TestInstant::from_secs(2),
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &loc
        )
        .len(),
        1
    );

    orch.on_pair_start_failed(&clock, entity, TestInstant::from_secs(2));
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(6)));

    // Quota block arms and tightens quota_wait_until, ignoring overflow cleanly.
    let mut quota_orch = ClientOrchestrator::new(cfg);
    quota_orch.on_quota_blocked(&clock, TestInstant::from_secs(10), Duration::from_secs(5));
    assert_eq!(
        quota_orch.next_deadline(&clock),
        Some(TestInstant::from_secs(15))
    );
    quota_orch.on_quota_blocked(&clock, TestInstant::from_secs(10), Duration::from_secs(2));
    assert_eq!(
        quota_orch.next_deadline(&clock),
        Some(TestInstant::from_secs(12))
    );

    let overflow_clock =
        TestClock::with_max_instant(TestInstant::from_secs(10), TestInstant::from_secs(11));
    quota_orch.on_quota_blocked(
        &overflow_clock,
        TestInstant::from_secs(10),
        Duration::from_secs(5),
    );
    assert_eq!(
        quota_orch.next_deadline(&overflow_clock),
        Some(TestInstant::from_secs(12))
    );
}
