use core::{net::SocketAddr, time::Duration};
use std::collections::BTreeMap;

use nitori_clock::MonotonicClock;
use yukari_connection::{
    candidate_table::CandidateTable, capabilities::ProbeQuotaSnapshot, pairing::ClientPairingCore,
    policy::AddressFilterPolicy, quota::ProbeQuotaConfig,
};
use yukari_wire::reachability::Reachability;

use super::{
    super::{ClientOrchestrator, ClientOrchestratorAction, PairBudget},
    cand_frame, locals, max_candidates,
};
use crate::{
    policy::OrchestratorConfig,
    test_support::{TestClock, TestInstant},
};

#[test]
fn single_target_cooldown_skips_candidate_and_arms_exact_wake_deadline() {
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let victim: SocketAddr = "198.51.100.99:40003".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Relay, 0, 1, &victim.to_string()))
        .unwrap();

    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let config = ProbeQuotaConfig::standard();
    let snapshot = ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes: config.capacity() - 1024,
        config,
        next_refill_at: Some(TestInstant::from_secs(15)),
    };
    let mut target_retry_after = BTreeMap::new();
    target_retry_after.insert(victim, Duration::from_secs(15));

    let actions = orch.poll_actions_with(
        candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(snapshot),
        &AddressFilterPolicy::default(),
        &locals(),
        &target_retry_after,
        |at, by| clock.checked_add(at, by),
    );
    assert!(
        actions.is_empty(),
        "cooled-down target must not emit StartPair"
    );
    // Must sleep for the 15s target cooldown, not the 5s connection-bucket refill.
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(25)));
}

#[test]
fn cooled_down_target_does_not_block_other_targets() {
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let victim: SocketAddr = "198.51.100.99:40003".parse().unwrap();
    let healthy: SocketAddr = "203.0.113.50:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, &victim.to_string()))
        .unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Relay, 1, 2, &healthy.to_string()))
        .unwrap();

    let now = TestInstant::from_secs(20);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let config = ProbeQuotaConfig::standard();
    let snapshot = ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes: config.capacity() - 1024,
        config,
        next_refill_at: Some(TestInstant::from_secs(25)),
    };
    let mut target_retry_after = BTreeMap::new();
    target_retry_after.insert(victim, Duration::from_secs(12));

    let actions = orch.poll_actions_with(
        candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(snapshot),
        &AddressFilterPolicy::default(),
        &locals(),
        &target_retry_after,
        |at, by| clock.checked_add(at, by),
    );
    assert!(
        matches!(
            actions.as_slice(),
            [ClientOrchestratorAction::StartPair { attempt, .. }]
                if attempt.addresses.entity() == healthy
        ),
        "expected healthy target to pair while victim is cooling down, got {actions:?}"
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(32)));
}

#[test]
fn target_cooldown_and_connection_bucket_deferral_pick_earliest_deadline() {
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let victim: SocketAddr = "198.51.100.99:40003".parse().unwrap();
    let healthy: SocketAddr = "203.0.113.50:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Relay, 0, 1, &victim.to_string()))
        .unwrap();
    candidates
        .apply_candidate(&cand_frame(Reachability::Relay, 1, 2, &healthy.to_string()))
        .unwrap();

    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let config = ProbeQuotaConfig::standard();
    let snapshot = ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes: 0,
        config,
        next_refill_at: Some(TestInstant::from_secs(14)),
    };
    let mut target_retry_after = BTreeMap::new();
    target_retry_after.insert(victim, Duration::from_secs(15));

    let actions = orch.poll_actions_with(
        candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(snapshot),
        &AddressFilterPolicy::default(),
        &locals(),
        &target_retry_after,
        |at, by| clock.checked_add(at, by),
    );
    assert!(actions.is_empty());
    // Healthy target only waits for the 4s bucket refill, earlier than victim's 15s cooldown.
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(14)));

    // Clock overflow omits the deadline cleanly while still skipping the cooled-down target.
    let overflow_actions = orch.poll_actions_with(
        candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(ProbeQuotaSnapshot {
            observed_at: now,
            available_bytes: config.capacity(),
            config,
            next_refill_at: None,
        }),
        &AddressFilterPolicy::default(),
        &locals(),
        &target_retry_after,
        |_, _| None,
    );
    assert_eq!(overflow_actions.len(), 1);
    assert_eq!(orch.next_deadline_with(|_, _| None), None);
}

#[test]
fn public_batch_skips_waiting_target_before_reserving_the_only_probe() {
    use yukari_connection::quota::{ProbeTokenBucket, ReachabilityReserve};

    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let first: SocketAddr = "198.51.100.99:40003".parse().unwrap();
    let second: SocketAddr = "203.0.113.50:443".parse().unwrap();
    for (index, address) in [(0, first), (1, second)] {
        candidates
            .apply_candidate(&cand_frame(
                Reachability::Open,
                index,
                index + 1,
                &address.to_string(),
            ))
            .unwrap();
    }
    let now = TestInstant::ZERO;
    let wait = Duration::from_secs(15);
    let config = ProbeQuotaConfig::new(
        512,
        512,
        Duration::from_secs(5),
        512,
        ReachabilityReserve::new(0, 0, 0).unwrap(),
    )
    .unwrap();
    let mut quota = ProbeTokenBucket::new(config, now);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let actions = orch.poll_actions(
        &clock,
        now,
        &candidates,
        &ClientPairingCore::new(),
        &mut quota,
        &AddressFilterPolicy::default(),
        &locals(),
        |addr| (addr == first).then_some(wait),
    );
    let [ClientOrchestratorAction::StartPair { attempt, .. }] = actions.as_slice() else {
        panic!("{actions:?}")
    };
    assert_eq!(attempt.addresses.entity(), second);
    assert_eq!(orch.next_deadline(&clock), Some(now + wait));
    assert_eq!(quota.available_bytes(&clock, now), 512);
    let actions = orch.poll_actions(
        &clock,
        now + wait,
        &candidates,
        &ClientPairingCore::new(),
        &mut quota,
        &AddressFilterPolicy::default(),
        &locals(),
        |_| None,
    );
    assert!(matches!(
        actions.as_slice(),
        [ClientOrchestratorAction::StartPair { attempt, .. }] if attempt.addresses.entity() == first
    ));
}
