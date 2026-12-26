//! Refusals by the mechanism that no cooldown had predicted. Every selection
//! here passes an empty cooldown table.

use core::{net::SocketAddr, time::Duration};
use std::collections::BTreeMap;

use nitori_clock::MonotonicClock;
use sakuya_wire_multipath::path_id::PathId;
use yukari_connection::{
    candidate_table::CandidateTable, capabilities::ProbeQuotaSnapshot, pairing::ClientPairingCore,
    policy::AddressFilterPolicy, quota::ProbeQuotaConfig,
};
use yukari_wire::reachability::Reachability;

use super::{
    super::{ClientOrchestrator, ClientOrchestratorAction, PairBudget, refusals::AddressPair},
    cand_frame, locals, max_candidates,
};
use crate::{
    policy::OrchestratorConfig,
    test_support::{TestClock, TestInstant},
};

use super::LOCAL;

const COOLED_HOST: &str = "198.51.100.99";

fn snapshot(now: TestInstant, available_bytes: u64) -> ProbeQuotaSnapshot<TestInstant> {
    let config = ProbeQuotaConfig::standard();
    ProbeQuotaSnapshot {
        observed_at: now,
        available_bytes,
        config,
        next_refill_at: (available_bytes < config.capacity())
            .then(|| now + config.refill_interval()),
    }
}

fn full(now: TestInstant) -> ProbeQuotaSnapshot<TestInstant> {
    snapshot(now, ProbeQuotaConfig::standard().capacity())
}

/// The pairing a sequential driver would request first.
fn select(
    orch: &mut ClientOrchestrator<TestInstant>,
    candidates: &CandidateTable,
    quota: ProbeQuotaSnapshot<TestInstant>,
) -> Option<SocketAddr> {
    let clock = TestClock::default();
    orch.poll_actions_with(
        || candidates.effective_candidates(),
        &ClientPairingCore::new(),
        PairBudget::Sequential(quota),
        &AddressFilterPolicy::default(),
        &locals(),
        &BTreeMap::new(),
        |at, by| clock.checked_add(at, by),
    )
    .into_iter()
    .find_map(|action| match action {
        ClientOrchestratorAction::StartPair { addresses, .. } => Some(addresses.entity()),
        _ => None,
    })
}

fn refuse(
    orch: &mut ClientOrchestrator<TestInstant>,
    entity: SocketAddr,
    wait: Duration,
    quota: ProbeQuotaSnapshot<TestInstant>,
) {
    let clock = TestClock::default();
    orch.on_quota_refused_with(entity, Reachability::Open, wait, &quota, |at, by| {
        clock.checked_add(at, by)
    });
}

fn one_candidate() -> (CandidateTable, SocketAddr) {
    let address = format!("{COOLED_HOST}:40001");
    let mut candidates = CandidateTable::new(max_candidates());
    candidates
        .apply_candidate(&cand_frame(Reachability::Open, 0, 1, &address))
        .unwrap();
    (candidates, address.parse().unwrap())
}

#[test]
fn refused_target_waits_alone_without_a_predicted_cooldown() {
    let clock = TestClock::default();
    let mut candidates = CandidateTable::new(max_candidates());
    for port in 0..14 {
        candidates
            .apply_candidate(&cand_frame(
                Reachability::Open,
                port,
                port + 1,
                &format!("{COOLED_HOST}:{}", 40001 + port),
            ))
            .unwrap();
    }
    // Sorted after every port of the cooled host.
    let healthy: SocketAddr = "203.0.113.50:443".parse().unwrap();
    candidates
        .apply_candidate(&cand_frame(
            Reachability::Relay,
            14,
            15,
            &healthy.to_string(),
        ))
        .unwrap();

    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    let mut requested = Vec::new();
    while let Some(entity) = select(&mut orch, &candidates, full(now)) {
        assert!(
            !requested.contains(&entity),
            "{entity} was requested again right after its refusal"
        );
        requested.push(entity);
        if entity == healthy {
            orch.on_pair_started(PathId::new(1), LOCAL, healthy, now);
        } else {
            refuse(&mut orch, entity, Duration::from_secs(15), full(now));
        }
    }
    assert_eq!(requested.len(), 15);
    assert_eq!(requested.last(), Some(&healthy));

    // The driver sleeps until the refused target may be tried again.
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(25)));
    let early = TestInstant::from_secs(24);
    assert_eq!(select(&mut orch, &candidates, full(early)), None);
    assert_eq!(orch.next_deadline(&clock), Some(TestInstant::from_secs(25)));
    let due = TestInstant::from_secs(25);
    assert_eq!(
        select(&mut orch, &candidates, full(due)),
        Some(requested[0])
    );
}

#[test]
fn only_a_refusal_the_connection_bucket_could_pay_cools_the_candidate() {
    let (candidates, address) = one_candidate();
    let config = ProbeQuotaConfig::standard();
    let required =
        config.prepaid_per_probe() + config.reserve().for_reachability(Reachability::Open);
    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());

    // The connection bucket was short, so its refill readmits the candidate.
    refuse(
        &mut orch,
        address,
        Duration::from_secs(5),
        snapshot(now, required - 1),
    );
    assert_eq!(select(&mut orch, &candidates, full(now)), Some(address));

    refuse(
        &mut orch,
        address,
        Duration::from_secs(15),
        snapshot(now, required),
    );
    assert_eq!(select(&mut orch, &candidates, full(now)), None);
}

#[test]
fn validation_and_local_network_change_end_the_wait_of_a_refused_target() {
    let clock = TestClock::default();
    let (candidates, address) = one_candidate();
    let config = OrchestratorConfig::standard();
    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(config);

    refuse(&mut orch, address, Duration::from_secs(15), full(now));
    assert_eq!(select(&mut orch, &candidates, full(now)), None);
    // A validated path may have lifted the limit of any target.
    let sibling = format!("{COOLED_HOST}:40002").parse().unwrap();
    orch.on_pair_started(PathId::new(1), LOCAL, sibling, now);
    orch.on_path_validated(PathId::new(1), now);
    assert_eq!(select(&mut orch, &candidates, full(now)), Some(address));

    refuse(&mut orch, address, Duration::from_secs(15), full(now));
    assert_eq!(select(&mut orch, &candidates, full(now)), None);
    orch.on_local_network_change(&clock, now);
    let settled = now + config.network_change_debounce();
    assert!(settled < TestInstant::from_secs(25));
    assert!(orch.finish_network_change(settled));
    assert_eq!(select(&mut orch, &candidates, full(settled)), Some(address));
}

#[test]
fn refused_target_without_a_representable_deadline_is_not_retried_at_once() {
    let clock = TestClock::default();
    let (candidates, address) = one_candidate();
    let now = TestInstant::from_secs(10);
    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());

    let wait = Duration::from_secs(15);
    orch.on_quota_refused_with(address, Reachability::Open, wait, &full(now), |_, _| None);
    assert_eq!(select(&mut orch, &candidates, full(now)), None);
    assert_eq!(orch.next_deadline(&clock), None);

    // Publishing the address anew gives it a fresh attempt.
    let withdrawn = CandidateTable::new(max_candidates());
    assert_eq!(select(&mut orch, &withdrawn, full(now)), None);
    assert_eq!(select(&mut orch, &candidates, full(now)), Some(address));
}

/// Another driver, or the host, can spend the target's allowance while the link
/// for a pair is requested.
#[test]
fn a_target_that_has_to_wait_does_not_cancel_the_request_under_way() {
    let (candidates, entity) = one_candidate();
    let clock = TestClock::default();
    let now = TestInstant::from_secs(10);
    let wait = Duration::from_secs(15);
    let predicted = BTreeMap::from([(entity, wait)]);
    let under_way = Some(AddressPair {
        entity,
        local: locals()[0].local,
    });
    let select = |orch: &mut ClientOrchestrator<TestInstant>, predicted: &BTreeMap<_, _>| {
        orch.poll_actions_with(
            || candidates.effective_candidates(),
            &ClientPairingCore::new(),
            PairBudget::Sequential(full(now)),
            &AddressFilterPolicy::default(),
            &locals(),
            predicted,
            |at, by| clock.checked_add(at, by),
        )
        .iter()
        .filter(|action| matches!(action, ClientOrchestratorAction::StartPair { .. }))
        .count()
    };

    let mut orch = ClientOrchestrator::new(OrchestratorConfig::standard());
    assert_eq!(select(&mut orch, &predicted), 0);
    orch.set_connecting(under_way);
    assert_eq!(select(&mut orch, &predicted), 1);

    // Refused all the same once the link was there: the candidate waits.
    refuse(&mut orch, entity, wait, full(now));
    assert_eq!(select(&mut orch, &BTreeMap::new()), 1);
    orch.set_connecting(None);
    assert_eq!(select(&mut orch, &BTreeMap::new()), 0);
}
