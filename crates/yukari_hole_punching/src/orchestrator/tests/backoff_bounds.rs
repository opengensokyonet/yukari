use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use sakuya_var_int::VarInt;
use yukari_connection::candidate_table::CandidateTable;
use yukari_connection::pairing::ClientPairingCore;
use yukari_connection::policy::AddressFilterPolicy;
use yukari_connection::quota::ProbeQuotaConfig;
use yukari_wire::reachability::Reachability;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use super::super::{MAX_RETAINED_REMOVED_BACKOFFS, PairBudget};
use super::*;
use yukari_connection::capabilities::ProbeQuotaSnapshot;

fn test_addr(index: usize) -> SocketAddr {
    let octet3 = u8::try_from((index >> 8) & 0xff).unwrap();
    let octet4 = u8::try_from(index & 0xff).unwrap();
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(198, 51, octet3, octet4),
        443,
    ))
}

fn sequential_poll(
    orch: &mut ClientOrchestrator<TestInstant>,
    clock: &TestClock,
    now: TestInstant,
    candidates: &CandidateTable,
) -> Vec<ClientOrchestratorAction> {
    use nitori_clock::MonotonicClock;

    let config = ProbeQuotaConfig::standard();
    let snapshot = ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes: config.capacity(),
        config,
        next_refill_at: None,
    };
    let no_target_cooldowns = std::collections::BTreeMap::new();
    orch.poll_actions_with(
        || candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(snapshot),
        &AddressFilterPolicy::default(),
        &locals(),
        &no_target_cooldowns,
        |at, by| clock.checked_add(at, by),
    )
}

#[test]
fn all_1025_active_candidates_stay_backed_off_without_busy_loop() {
    let clock = TestClock::default();
    let total = MAX_RETAINED_REMOVED_BACKOFFS + 1;
    let limit =
        MaxCandidateAddresses::new(VarInt::new(u64::try_from(total).unwrap()).unwrap()).unwrap();
    let mut candidates = CandidateTable::new(limit);
    for idx in 0..total {
        let addr = test_addr(idx).to_string();
        candidates
            .apply_candidate(&cand_frame(
                Reachability::Open,
                u64::try_from(idx).unwrap(),
                1,
                &addr,
            ))
            .unwrap();
    }

    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let now = TestInstant::ZERO;

    for attempt in 0..total {
        let actions = sequential_poll(&mut orch, &clock, now, &candidates);
        let Some(ClientOrchestratorAction::StartPair { addresses, .. }) = actions.first() else {
            panic!("expected StartPair on attempt {attempt}, got {actions:?}");
        };
        orch.on_pair_start_failed(&clock, LOCAL, addresses.entity(), now);
    }

    // All 1025 candidates are still in the candidate table and backed off:
    // the orchestrator must stop selecting and wait for the backoff deadline.
    let actions = sequential_poll(&mut orch, &clock, now, &candidates);
    assert!(
        actions.is_empty(),
        "expected no StartPair after all {total} candidates failed, got {} actions",
        actions.len()
    );
    assert_eq!(orch.backoffs.len(), total);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(2)));
}

#[test]
fn removed_backoffs_are_bounded_without_evicting_active_candidates() {
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    let active_addr = test_addr(0);
    candidates
        .apply_candidate(&cand_frame(
            Reachability::Open,
            0,
            1,
            &active_addr.to_string(),
        ))
        .unwrap();

    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    // Active candidate fails first at t=0 (expires at 2000ms).
    orch.on_pair_start_failed(&clock, LOCAL, active_addr, TestInstant::ZERO);

    // 1500 distinct non-candidate addresses fail within the backoff window
    // (t=1ms..=1500ms -> retry_after 2001ms..=3500ms).
    let removed_total = MAX_RETAINED_REMOVED_BACKOFFS + 476;
    for idx in 1..=removed_total {
        let now = TestInstant::from_millis(u64::try_from(idx).unwrap());
        orch.on_pair_start_failed(&clock, LOCAL, test_addr(idx), now);
    }

    let now = TestInstant::from_millis(u64::try_from(removed_total).unwrap());
    let actions = sequential_poll(&mut orch, &clock, now, &candidates);

    // Active candidate must NOT have been evicted and must NOT be retried early.
    assert!(actions.is_empty());
    assert!(orch.backoffs.contains_key(&active_addr));

    // Only removed-from-table entries are capped at 1024; earliest-expiring 476 are evicted.
    assert_eq!(orch.backoffs.len(), 1 + MAX_RETAINED_REMOVED_BACKOFFS);
    let evicted_count = removed_total - MAX_RETAINED_REMOVED_BACKOFFS;
    for idx in 1..=evicted_count {
        assert!(
            !orch.backoffs.contains_key(&test_addr(idx)),
            "earliest-expiring removed address {idx} should have been evicted",
        );
    }
    for idx in (evicted_count + 1)..=removed_total {
        assert!(
            orch.backoffs.contains_key(&test_addr(idx)),
            "recent removed address {idx} should be retained",
        );
    }
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(2)),);
}

#[test]
fn overflowed_backoffs_stay_for_active_candidates_and_prune_for_removed_ones() {
    let now = TestInstant::from_secs(100);
    let clock = TestClock::with_max_instant(now, now);
    let mut candidates = CandidateTable::new(max_candidates());
    let active_addr = test_addr(0);
    candidates
        .apply_candidate(&cand_frame(
            Reachability::Open,
            0,
            1,
            &active_addr.to_string(),
        ))
        .unwrap();

    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    orch.on_pair_start_failed(&clock, LOCAL, active_addr, now);
    for idx in 1..=(MAX_RETAINED_REMOVED_BACKOFFS + 76) {
        orch.on_pair_start_failed(&clock, LOCAL, test_addr(idx), now);
    }

    let actions = sequential_poll(&mut orch, &clock, now, &candidates);
    // Removed entries with unrepresentable deadlines are pruned by retain,
    // while the active candidate stays backed off to avoid tight-looping.
    assert!(actions.is_empty());
    assert_eq!(orch.backoffs.len(), 1);
    assert!(orch.backoffs.contains_key(&active_addr));
    assert_eq!(orch.next_deadline(&clock), None);
}
