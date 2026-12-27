use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo};
use crate::policy::OrchestratorConfig;
use crate::test_support::{TestClock, TestInstant};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use yukari_connection::candidate_table::CandidateTable;
use yukari_connection::pairing::ClientPairingCore;
use yukari_connection::policy::AddressFilterPolicy;
use yukari_connection::quota::{ProbeQuotaConfig, ProbeTokenBucket};
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::candidate_address::CandidateAddressFrame;
use yukari_wire::frame::withdraw_candidate_address::WithdrawCandidateAddressFrame;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

mod backoff_bounds;
mod keepalive;
mod refusals;
mod target_cooldown;
mod target_waits;

/// The only local end of [`locals`].
const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4000);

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
        LOCAL,
        vec!["8.8.4.4:4000".parse().unwrap()],
    )]
}

fn attempt_for(local: SocketAddr, entity: SocketAddr) -> super::PairAttempt {
    let addresses =
        crate::policy::select_pair_addresses(entity, local, &[], &AddressFilterPolicy::default())
            .unwrap();
    super::PairAttempt { local, addresses }
}

fn poll(
    orch: &mut ClientOrchestrator<TestInstant>,
    clock: &TestClock,
    now: TestInstant,
    candidates: &CandidateTable,
    pairing: &ClientPairingCore,
    quota: &mut ProbeTokenBucket<TestInstant>,
) -> Vec<ClientOrchestratorAction> {
    orch.poll_actions(
        clock,
        now,
        candidates,
        pairing,
        quota,
        &AddressFilterPolicy::default(),
        &locals(),
        |_| None,
    )
}

#[test]
fn public_only_skips_private_candidates_and_private_client_addresses() {
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "10.0.0.1:443"))
        .unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 1, 2, "198.51.100.1:443"))
        .unwrap();
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let private = "10.0.0.2:4000".parse().unwrap();
    let public = "192.0.2.2:4000".parse().unwrap();
    let actions = orch.poll_actions(
        &TestClock::default(),
        TestInstant::ZERO,
        &candidates,
        &ClientPairingCore::new(),
        &mut quota,
        &AddressFilterPolicy::new(false),
        &[
            LocalSocketInfo::new(private, vec![private]),
            LocalSocketInfo::new("10.0.0.3:4000".parse().unwrap(), vec![private, public]),
        ],
        |_| None,
    );
    let [ClientOrchestratorAction::StartPair { attempt, .. }] = actions.as_slice() else {
        panic!("expected only the public pair, got {actions:?}");
    };
    assert_eq!(
        attempt.addresses.entity(),
        "198.51.100.1:443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(attempt.addresses.client(), public);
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

    let actions = poll(
        &mut orch,
        &clock,
        TestInstant::ZERO,
        &candidates,
        &pairing,
        &mut quota,
    );
    assert_eq!(actions.len(), 3);
    let order: Vec<(Reachability, SocketAddr)> = actions
        .iter()
        .map(|a| match a {
            ClientOrchestratorAction::StartPair {
                attempt,
                reachability,
                ..
            } => (*reachability, attempt.addresses.entity()),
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

    // Drain quota and trigger a failure backoff (2s).
    while quota.try_charge_entity(&clock, TestInstant::ZERO).is_ok() {}
    orch.on_pair_started(
        PathId::new(1),
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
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
        poll(
            &mut orch,
            &clock,
            TestInstant::from_millis(400),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::from_millis(400)),
        0
    );

    // At t=450ms debounce fires: refills quota to 8192, clears backoff, emits StartPair!
    let actions = poll(
        &mut orch,
        &clock,
        TestInstant::from_millis(450),
        &candidates,
        &pairing,
        &mut quota,
    );
    assert_eq!(
        quota.available_bytes(&clock, TestInstant::from_millis(450)),
        8192
    );
    assert_eq!(actions.len(), 1);
    match actions[0] {
        ClientOrchestratorAction::StartPair {
            attempt,
            generation,
            ..
        } => {
            assert_eq!(
                attempt.addresses.entity(),
                "8.8.8.8:443".parse::<SocketAddr>().unwrap()
            );
            pairing
                .begin_pair(
                    PathId::new(2),
                    attempt.addresses,
                    Reachability::Open,
                    generation,
                    &mut quota,
                    &clock,
                    TestInstant::from_millis(450),
                )
                .unwrap();
            orch.on_pair_started(PathId::new(2), attempt, TestInstant::from_millis(450));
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

    let expected_delays_secs = [2u64, 4, 8, 16, 32, 60, 60];
    let mut now_secs = 0u64;
    for (idx, &delay) in expected_delays_secs.iter().enumerate() {
        let pid = PathId::new(u32::try_from(idx + 1).unwrap());
        let now = TestInstant::from_secs(now_secs);
        let actions = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
        assert_eq!(actions.len(), 1);
        orch.on_pair_started(pid, attempt_for(LOCAL, entity), now);
        orch.on_path_failed_or_abandoned(&clock, pid, None, now);

        // Next retry deadline must be now + delay.
        assert_eq!(
            orch.next_deadline(&clock),
            Some(TestInstant::from_secs(now_secs + delay))
        );
        // Before deadline, no StartPair is emitted.
        assert!(
            poll(
                &mut orch,
                &clock,
                TestInstant::from_secs(now_secs + delay - 1),
                &candidates,
                &pairing,
                &mut quota
            )
            .is_empty()
        );
        now_secs += delay;
    }

    // Now simulate CANDIDATE_ADDRESS_WITHDRAWN: pairing blocks retries at gen 1,
    // unblocks at gen 2.
    let pid = PathId::new(10);
    let now = TestInstant::from_secs(now_secs);
    let actions = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
    assert_eq!(actions.len(), 1);
    let ClientOrchestratorAction::StartPair {
        attempt,
        reachability,
        generation,
    } = actions[0]
    else {
        panic!("expected StartPair");
    };
    pairing
        .begin_pair(
            pid,
            attempt.addresses,
            reachability,
            generation,
            &mut quota,
            &clock,
            now,
        )
        .unwrap();
    orch.on_pair_started(pid, attempt, now);
    pairing.on_path_abandoned(pid, CANDIDATE_ADDRESS_WITHDRAWN);
    orch.on_path_failed_or_abandoned(&clock, pid, Some(CANDIDATE_ADDRESS_WITHDRAWN), now);

    // No backoff deadline was armed for CANDIDATE_ADDRESS_WITHDRAWN, and retry is blocked.
    assert_eq!(orch.next_deadline(&clock), None);
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(now_secs + 100),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );

    // New generation 2 unblocks retry.
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 2, "8.8.8.8:443"))
        .unwrap();
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(now_secs + 100),
            &candidates,
            &pairing,
            &mut quota
        )
        .len(),
        1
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

    // Drain Punch budget down to the reserve floor (2048B) at t = 0.
    while quota
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Punch)
        .is_ok()
    {}
    assert_eq!(quota.available_bytes(&clock, TestInstant::ZERO), 2048);

    // Candidate is deferred due to quota, so next_deadline must arm at the
    // next discrete refill (t = 5s).
    let actions = poll(
        &mut orch,
        &clock,
        TestInstant::ZERO,
        &candidates,
        &pairing,
        &mut quota,
    );
    assert!(actions.is_empty());
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(5)));

    // At t = 5s, 512B refills (2560B >= 2048B + 512B), unblocking StartPair.
    let actions = poll(
        &mut orch,
        &clock,
        TestInstant::from_secs(5),
        &candidates,
        &pairing,
        &mut quota,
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

    let now = TestInstant::from_secs(10);
    let actions = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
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

    orch.on_pair_started(
        PathId::new(1),
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        TestInstant::ZERO,
    );
    orch.on_path_failed_or_abandoned(&clock, PathId::new(1), None, TestInstant::ZERO);
    assert_eq!(orch.backoffs.len(), 1);

    // Withdraw candidate before backoff expires: backoff stays until retry_after.
    candidates.apply_withdraw(&withdraw_frame(0, 2)).unwrap();
    poll(
        &mut orch,
        &clock,
        TestInstant::from_secs(1),
        &candidates,
        &pairing,
        &mut quota,
    );
    assert_eq!(orch.backoffs.len(), 1);

    // Once retry_after (2s) has elapsed and candidate is still absent, backoff is cleaned up.
    poll(
        &mut orch,
        &clock,
        TestInstant::from_secs(2),
        &candidates,
        &pairing,
        &mut quota,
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

    // Debounce overflow is ignored without panic.
    orch.on_local_network_change(&clock, now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Backoff overflow is ignored without panic.
    orch.on_pair_started(
        PathId::new(1),
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        now,
    );
    orch.on_path_failed_or_abandoned(&clock, PathId::new(1), None, now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Active path keepalive/consent overflow is ignored without panic.
    orch.on_pair_started(
        PathId::new(2),
        attempt_for(LOCAL, "1.1.1.1:443".parse().unwrap()),
        now,
    );
    orch.on_path_validated(PathId::new(2), now);
    assert_eq!(orch.next_deadline(&clock), None);

    // Deferred quota refill overflow in poll_actions is ignored without panic.
    while quota
        .try_charge_client(&clock, now, Reachability::Punch)
        .is_ok()
    {}
    let actions = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
    assert!(actions.is_empty());
    assert_eq!(orch.next_deadline(&clock), None);
}

#[test]
fn path_retirement_clears_probing_and_active_without_backoff() {
    use nitori_clock::MonotonicClock;
    use yukari_connection::capabilities::{PairedPathEnd, PairedPathSnapshot};

    let clock = TestClock::default();
    let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
        .unwrap();
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let mut step = |orch: &mut ClientOrchestrator<TestInstant>, id, now, validated_at, end| {
        let facts = PairedPathSnapshot {
            validated_at,
            abandoned: None,
            end,
        };
        assert_eq!(
            orch.refresh_path(id, facts, |at, by| clock.checked_add(at, by)),
            end.is_none()
        );
        poll(
            orch,
            &clock,
            now,
            &candidates,
            &ClientPairingCore::new(),
            &mut quota,
        )
    };

    // 1. Probing path retired directly -> clears probing_paths with no backoff.
    let p1 = PathId::new(1);
    orch.on_pair_started(p1, attempt_for(LOCAL, entity), TestInstant::ZERO);
    let at = TestInstant::from_secs(1);
    let actions = step(&mut orch, p1, at, None, Some(PairedPathEnd::Retired { at }));
    assert!(orch.probing_paths.is_empty());
    assert_eq!(orch.next_deadline(&clock), None);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        ClientOrchestratorAction::StartPair { .. }
    ));

    // 2. Validated active path retired directly -> clears active_paths with no backoff.
    let p2 = PathId::new(2);
    orch.on_pair_started(p2, attempt_for(LOCAL, entity), TestInstant::from_secs(1));
    let validated = TestInstant::from_secs(2);
    let actions = step(&mut orch, p2, validated, Some(validated), None);
    assert!(actions.is_empty());
    assert!(orch.active_paths.contains_key(&p2));

    let at = TestInstant::from_secs(3);
    let actions = step(
        &mut orch,
        p2,
        at,
        Some(validated),
        Some(PairedPathEnd::Retired { at }),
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

    // Start failure escalates backoff (2s then 4s) and suppresses immediate retries.
    orch.on_pair_start_failed(&clock, attempt_for(LOCAL, entity), TestInstant::ZERO);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(2)));
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(1),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(2),
            &candidates,
            &pairing,
            &mut quota
        )
        .len(),
        1
    );

    orch.on_pair_start_failed(
        &clock,
        attempt_for(LOCAL, entity),
        TestInstant::from_secs(2),
    );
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

#[test]
fn an_open_local_end_with_no_mapping_uses_the_advertised_generation() {
    let mut candidates = CandidateTable::new(max_candidates());
    let local: SocketAddr = "192.0.2.2:50001".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "198.51.100.1:443"))
        .unwrap();
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let actions = orch.poll_actions(
        &TestClock::default(),
        TestInstant::ZERO,
        &candidates,
        &ClientPairingCore::new(),
        &mut ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO),
        &AddressFilterPolicy::default(),
        &[LocalSocketInfo::new(local, vec![])],
        |_| None,
    );
    assert_eq!(
        actions,
        [ClientOrchestratorAction::StartPair {
            attempt: super::PairAttempt {
                addresses: yukari_wire::frame::pair_path::PairAddresses::V4 {
                    entity: "198.51.100.1:443".parse().unwrap(),
                    client: "192.0.2.2:50001".parse().unwrap(),
                },
                local,
            },
            reachability: Reachability::Punch,
            generation: VarInt::from(1u8),
        }]
    );
}

#[test]
fn delayed_validation_and_abandonment_use_their_own_times_once() {
    use nitori_clock::MonotonicClock;
    use yukari_connection::capabilities::{PairedPathSnapshot, PathAbandonment};

    let clock = TestClock::default();
    let config = OrchestratorConfig::standard();
    let mut orch = ClientOrchestrator::new(config);
    let id = PathId::new(1);
    let entity: SocketAddr = "198.51.100.1:443".parse().unwrap();
    orch.on_pair_start_failed(&clock, attempt_for(LOCAL, entity), TestInstant::ZERO);
    orch.started(id, attempt_for(LOCAL, entity));
    let observed = PairedPathSnapshot {
        validated_at: Some(TestInstant::from_secs(5)),
        abandoned: None,
        end: None,
    };
    let add = |at, by| clock.checked_add(at, by);
    assert!(orch.refresh_path(id, observed, add));
    let ack = TestInstant::from_secs(7);
    orch.on_new_ack(id, ack);
    assert!(orch.refresh_path(id, observed, add));
    assert_eq!(
        orch.next_deadline(&clock),
        Some(ack + config.keepalive_interval())
    );

    let at = TestInstant::from_secs(12);
    let failed = PairedPathSnapshot {
        abandoned: Some(PathAbandonment::Local {
            at,
            error: sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR,
        }),
        ..observed
    };
    assert!(!orch.refresh_path(id, failed, add));
    assert_eq!(
        orch.next_deadline(&clock),
        Some(at + config.retry_backoff_initial())
    );

    // Consuming both facts together also clears the earlier failure streak.
    let mut slow = ClientOrchestrator::new(config);
    slow.on_pair_start_failed(&clock, attempt_for(LOCAL, entity), TestInstant::ZERO);
    slow.started(id, attempt_for(LOCAL, entity));
    assert!(!slow.refresh_path(id, failed, add));
    assert_eq!(slow.next_deadline(&clock), orch.next_deadline(&clock));
}

#[test]
fn sequential_choices_share_one_charge_and_skip_unrepresentable_retries() {
    use super::{PairBudget, ProbeQuotaSnapshot};

    let mut candidates = CandidateTable::new(max_candidates());
    let first = "203.0.113.1:443";
    let second = "203.0.113.2:443";
    for (index, addr) in [(0, first), (1, second)] {
        candidates
            .apply_candidate(&cand_frame(Reachability::Punch, index, index + 1, addr))
            .unwrap();
    }
    let now = TestInstant::ZERO;
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let config = ProbeQuotaConfig::standard();
    let snapshot = ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes: config.reserve().punch() + config.prepaid_per_probe(),
        config,
        next_refill_at: None,
    };
    let select = |orch: &mut ClientOrchestrator<_>, budget| {
        orch.poll_actions_with(
            candidates.effective_candidates(),
            &ClientPairingCore::new(),
            budget,
            &AddressFilterPolicy::default(),
            &locals(),
            &std::collections::BTreeMap::new(),
            |_, _| None,
        )
    };
    assert_eq!(select(&mut orch, PairBudget::Batch(snapshot)).len(), 1);
    let sequential = || PairBudget::Sequential(snapshot);
    assert_eq!(select(&mut orch, sequential()).len(), 2);
    orch.on_pair_start_failed_with(attempt_for(LOCAL, first.parse().unwrap()), now, |_, _| None);
    assert!(matches!(
        select(&mut orch, sequential()).as_slice(),
        [ClientOrchestratorAction::StartPair { attempt, .. }]
            if attempt.addresses.entity() == second.parse().unwrap()
    ));
    orch.on_pair_start_failed_with(attempt_for(LOCAL, second.parse().unwrap()), now, |_, _| {
        None
    });
    assert!(select(&mut orch, sequential()).is_empty());
    assert_eq!(orch.next_deadline_with(|_, _| None), None);
}
