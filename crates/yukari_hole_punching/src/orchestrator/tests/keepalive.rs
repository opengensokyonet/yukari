use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;

use super::*;

#[test]
fn keepalive_precedes_pair_selection_when_quota_refills_at_the_same_instant() {
    let clock = TestClock::default();
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let path = PathId::new(1);
    orch.on_pair_started(
        path,
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        TestInstant::ZERO,
    );
    orch.on_path_validated(path, TestInstant::ZERO);

    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "203.0.113.10:5000"))
        .unwrap();
    let pairing = ClientPairingCore::new();
    let start = TestInstant::from_secs(5);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), start);
    while quota
        .try_charge_client(&clock, start, Reachability::Punch)
        .is_ok()
    {}
    assert!(poll(&mut orch, &clock, start, &candidates, &pairing, &mut quota).is_empty());

    let due = TestInstant::from_secs(10);
    assert_eq!(orch.next_deadline(&clock), Some(due));
    let mut refilled = quota.clone();
    refilled.refill(&clock, due);
    let actions = poll(&mut orch, &clock, due, &candidates, &pairing, &mut quota);
    assert!(matches!(
        actions.as_slice(),
        [
            ClientOrchestratorAction::PingPath { path_id },
            ClientOrchestratorAction::StartPair { .. }
        ] if *path_id == path
    ));
    assert_eq!(quota, refilled);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(20)));
}

#[test]
fn keepalive_10s_consent_30s_and_new_ack_reset() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let candidates = CandidateTable::new(max_candidates());
    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let pid = PathId::new(1);

    orch.on_pair_started(
        pid,
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        TestInstant::ZERO,
    );
    orch.on_path_validated(pid, TestInstant::ZERO);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(10)));

    // t=9s: neither ping nor abandon.
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(9),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );

    // t=10s: first PingPath, next deadline 20s.
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(10),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(20)));

    // t=15s: throttled until 20s.
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(15),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );

    // New ACK at t=15s resets keepalive to 25s and consent to 45s!
    orch.on_new_ack(pid, TestInstant::from_secs(15));
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(25)));

    // Stale ACK at t=10s (< last_new_ack_at = 15s) after ping at t=25s must NOT clear last_ping_sent_at!
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(25),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    orch.on_new_ack(pid, TestInstant::from_secs(10));
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(35)));
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(30),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );

    // t=35s -> PingPath, t=44s -> silent, t=45s -> AbandonPath!
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(35),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(45)));
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(44),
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
            TestInstant::from_secs(45),
            &candidates,
            &pairing,
            &mut quota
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
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(60),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );
}

#[test]
fn same_last_new_ack_at_in_keepalive_window_does_not_flood_pings() {
    let cfg = OrchestratorConfig::standard();
    let clock = TestClock::default();
    let candidates = CandidateTable::new(max_candidates());
    let mut orch = ClientOrchestrator::new(cfg);
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let pairing = ClientPairingCore::new();
    let pid = PathId::new(1);

    orch.on_pair_started(
        pid,
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        TestInstant::ZERO,
    );
    orch.on_path_validated(pid, TestInstant::ZERO);

    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(10),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );

    // Repeatedly feeding the same last_new_ack_at in 10s..20s must not clear
    // last_ping_sent_at or emit high-frequency PingPath actions.
    for sec in [11, 15, 19] {
        orch.on_new_ack(pid, TestInstant::ZERO);
        assert!(
            poll(
                &mut orch,
                &clock,
                TestInstant::from_secs(sec),
                &candidates,
                &pairing,
                &mut quota
            )
            .is_empty(),
            "unexpected ping flood at t={sec}s"
        );
        assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(20)));
    }

    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(20),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::PingPath { path_id: pid }]
    );
    orch.on_new_ack(pid, TestInstant::ZERO);
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(25),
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
            TestInstant::from_secs(30),
            &candidates,
            &pairing,
            &mut quota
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
    let pid = PathId::new(1);

    orch.on_pair_started(pid, attempt_for(LOCAL, entity), TestInstant::ZERO);
    orch.on_path_validated(pid, TestInstant::from_secs(1));
    // Redundant validation event for an already active path must preserve entity_addr.
    orch.on_path_validated(pid, TestInstant::from_secs(2));

    assert_eq!(
        orch.active_paths
            .get(&pid)
            .and_then(|a| a.pair)
            .map(|pair| pair.entity),
        Some(entity)
    );
    assert!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(5),
            &candidates,
            &pairing,
            &mut quota
        )
        .is_empty()
    );

    // Consent timeout at 32s still attributes backoff to `entity`.
    assert_eq!(
        poll(
            &mut orch,
            &clock,
            TestInstant::from_secs(32),
            &candidates,
            &pairing,
            &mut quota
        ),
        vec![ClientOrchestratorAction::AbandonPath {
            path_id: pid,
            error: PATH_UNSTABLE_OR_POOR,
        }]
    );
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(34)));
}

fn assert_path_action_survives_query_panic(now: TestInstant, expected: ClientOrchestratorAction) {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let clock = TestClock::default();
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let path = PathId::new(1);
    orch.on_pair_started(
        path,
        attempt_for(LOCAL, "8.8.8.8:443".parse().unwrap()),
        TestInstant::ZERO,
    );
    orch.on_path_validated(path, TestInstant::ZERO);
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "203.0.113.10:5000"))
        .unwrap();
    let pairing = ClientPairingCore::new();
    let mut quota = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    let before = orch.clone();
    let before_quota = quota.clone();
    let mut queried = false;
    let result = catch_unwind(AssertUnwindSafe(|| {
        orch.poll_actions(
            &clock,
            now,
            &candidates,
            &pairing,
            &mut quota,
            &AddressFilterPolicy::default(),
            &locals(),
            |_| {
                queried = true;
                panic!("host query failed")
            },
        )
    }));
    assert!(queried && result.is_err());
    assert_eq!(orch, before);
    assert_eq!(quota, before_quota);

    let actions = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
    let [action, ClientOrchestratorAction::StartPair { .. }] = actions.as_slice() else {
        panic!("missing path action or pairing after query panic: {actions:?}");
    };
    assert_eq!(*action, expected);
    let repeated = poll(&mut orch, &clock, now, &candidates, &pairing, &mut quota);
    assert!(matches!(
        repeated.as_slice(),
        [ClientOrchestratorAction::StartPair { .. }]
    ));
}

#[test]
fn query_panic_leaves_keepalive_due() {
    assert_path_action_survives_query_panic(
        TestInstant::from_secs(10),
        ClientOrchestratorAction::PingPath {
            path_id: PathId::new(1),
        },
    );
}

#[test]
fn query_panic_leaves_consent_abandonment_due() {
    assert_path_action_survives_query_panic(
        TestInstant::from_secs(30),
        ClientOrchestratorAction::AbandonPath {
            path_id: PathId::new(1),
            error: PATH_UNSTABLE_OR_POOR,
        },
    );
}
