//! What the connection's refusals to start a path leave the client to choose.

use core::time::Duration;

use super::super::AddressPair;
use super::*;
use nitori_clock::MonotonicClock as _;
use yukari_connection::capabilities::ProbeQuotaSnapshot;

const HANDSHAKE: &str = "8.8.8.8:443";
const PREFERRED: &str = "9.9.9.9:443";
const OTHER: &str = "1.1.1.1:443";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn local(index: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, index], 4000))
}

/// A client that holds the given candidates, each at generation 1.
struct Client {
    orch: ClientOrchestrator<TestInstant>,
    candidates: CandidateTable,
    clock: TestClock,
}

impl Client {
    fn new(candidates: &[&str]) -> Self {
        let mut client = Self {
            orch: ClientOrchestrator::new(OrchestratorConfig::standard()),
            candidates: CandidateTable::new(max_candidates()),
            clock: TestClock::default(),
        };
        for (index, candidate) in (0u64..).zip(candidates) {
            client.publish(index, 1, candidate);
        }
        client
    }

    fn publish(&mut self, index: u64, generation: u64, candidate: &str) {
        self.candidates
            .apply_candidate(&cand_frame(
                Reachability::Punch,
                index,
                generation,
                candidate,
            ))
            .unwrap();
    }

    fn migration_required(&mut self, from: u8, entity: &str, now: TestInstant) {
        let clock = self.clock;
        self.orch
            .on_migration_required_with(local(from), address(entity), now, |at, by| {
                clock.checked_add(at, by)
            });
    }

    /// The mechanism refused a probe of `entity` for the limit on its target.
    fn target_limited(&mut self, entity: &str, wait: Duration, now: TestInstant) {
        let clock = self.clock;
        let config = ProbeQuotaConfig::standard();
        let quota = ProbeQuotaSnapshot {
            observed_at: now,
            available_bytes: config.capacity(),
            config,
            next_refill_at: None,
        };
        self.orch.on_quota_refused_with(
            address(entity),
            Reachability::Punch,
            wait,
            &quota,
            |at, by| clock.checked_add(at, by),
        );
    }

    /// The pairs to start when the host lists the local ends `from`.
    fn choices(&mut self, from: &[u8], now: TestInstant) -> Vec<(SocketAddr, SocketAddr)> {
        let locals: Vec<_> = from
            .iter()
            .map(|&index| LocalSocketInfo::new(local(index), vec![address("8.8.4.4:4000")]))
            .collect();
        self.orch
            .poll_actions(
                &self.clock,
                now,
                &self.candidates,
                &ClientPairingCore::new(),
                &mut ProbeTokenBucket::new(ProbeQuotaConfig::standard(), now),
                &AddressFilterPolicy::default(),
                &locals,
            )
            .into_iter()
            .filter_map(|action| match action {
                ClientOrchestratorAction::StartPair {
                    addresses, local, ..
                } => Some((local, addresses.entity())),
                _ => None,
            })
            .collect()
    }

    fn deadline(&self) -> Option<TestInstant> {
        self.orch.next_deadline(&self.clock)
    }
}

#[test]
fn a_failed_start_yields_to_the_next_local_end_after_its_wait() {
    let mut client = Client::new(&[OTHER]);
    let other = address(OTHER);
    let at = TestInstant::from_secs;
    for (from, now, wait) in [(1, 0, 2), (2, 2, 4), (3, 6, 8), (1, 14, 16)] {
        assert_eq!(client.choices(&[1, 2, 3], at(now)), [(local(from), other)]);
        client
            .orch
            .on_pair_start_failed(&client.clock, local(from), other, at(now));
        assert!(client.choices(&[1, 2, 3], at(now)).is_empty());
        assert_eq!(client.deadline(), Some(at(now + wait)));
    }
}

#[test]
fn a_failed_path_yields_to_the_next_local_end_after_its_wait() {
    let mut client = Client::new(&[OTHER]);
    let other = address(OTHER);
    let at = TestInstant::from_secs;
    for (path, from, now) in [(1, 1, 0), (2, 2, 2), (3, 1, 6)] {
        assert_eq!(client.choices(&[1, 2], at(now)), [(local(from), other)]);
        let path = PathId::new(path);
        client
            .orch
            .on_pair_started(path, local(from), other, at(now));
        client
            .orch
            .on_path_failed_or_abandoned(&client.clock, path, None, at(now));
    }
}

#[test]
fn the_search_starts_over_without_the_failed_local_end_or_its_failure() {
    let mut client = Client::new(&[OTHER]);
    let other = address(OTHER);
    let at = TestInstant::from_secs;
    client
        .orch
        .on_pair_start_failed(&client.clock, local(2), other, at(0));
    assert_eq!(client.choices(&[1, 2, 3], at(2)), [(local(3), other)]);
    assert_eq!(client.choices(&[1, 3], at(2)), [(local(1), other)]);

    let path = PathId::new(1);
    client.orch.on_pair_started(path, local(3), other, at(2));
    client.orch.on_path_validated(path, at(2));
    client.orch.on_path_retired(path);
    assert_eq!(client.choices(&[1, 2, 3], at(2)), [(local(1), other)]);
}

#[test]
fn a_changed_list_keeps_the_request_after_a_failure() {
    let other = address(OTHER);
    let at = TestInstant::from_secs;
    // The failed local end leaves the list, or a new one follows it.
    for (listed, under_way, changed) in [(&[1, 2, 3][..], 3, &[1, 3][..]), (&[1, 2], 1, &[1, 2, 3])]
    {
        let mut client = Client::new(&[OTHER]);
        client
            .orch
            .on_pair_start_failed(&client.clock, local(2), other, at(0));
        assert_eq!(client.choices(listed, at(2)), [(local(under_way), other)]);
        client.orch.set_connecting(Some(AddressPair {
            entity: other,
            local: local(under_way),
        }));
        assert_eq!(client.choices(changed, at(2)), [(local(under_way), other)]);

        // Without a request the choice is made anew.
        client.orch.set_connecting(None);
        assert_ne!(client.choices(changed, at(2)), [(local(under_way), other)]);
    }
}

#[test]
fn a_refused_local_end_is_passed_over_after_a_failure() {
    let mut client = Client::new(&[PREFERRED]);
    let preferred = address(PREFERRED);
    let at = TestInstant::from_secs;
    client.migration_required(1, PREFERRED, at(1));
    client
        .orch
        .on_pair_start_failed(&client.clock, local(2), preferred, at(0));
    assert_eq!(client.choices(&[1, 2], at(2)), [(local(2), preferred)]);
    assert_eq!(client.choices(&[1, 2], at(3)), [(local(1), preferred)]);
}

#[test]
fn a_refused_pair_yields_to_the_next_local_end_until_its_wait_is_over() {
    let mut client = Client::new(&[PREFERRED]);
    let preferred = address(PREFERRED);
    let at = TestInstant::from_secs;
    client.migration_required(1, PREFERRED, at(0));
    assert_eq!(client.choices(&[1, 2], at(0)), [(local(2), preferred)]);

    client.migration_required(2, PREFERRED, at(1));
    assert!(client.choices(&[1, 2], at(1)).is_empty());
    assert_eq!(client.deadline(), Some(at(2)), "the earliest pair wakes");
    assert_eq!(client.choices(&[1, 2], at(2)), [(local(1), preferred)]);

    client.migration_required(1, PREFERRED, at(2));
    assert_eq!(client.deadline(), Some(at(3)));
    assert_eq!(client.choices(&[1, 2], at(3)), [(local(2), preferred)]);
    assert_eq!(client.deadline(), Some(at(6)), "the second wait doubles");
}

#[test]
fn a_due_refusal_does_not_wake_again() {
    let at = TestInstant::from_millis;
    let mut client = Client::new(&[PREFERRED]);
    client.migration_required(1, PREFERRED, at(0));
    assert_eq!(client.deadline(), Some(at(2000)));
    assert_eq!(client.choices(&[1], at(2000)).len(), 1);
    assert_eq!(client.deadline(), None);

    // Nor while a debounce holds back the selection.
    let mut client = Client::new(&[PREFERRED]);
    client.migration_required(1, PREFERRED, at(0));
    client.orch.on_local_network_change(&client.clock, at(1900));
    assert!(client.choices(&[1], at(2000)).is_empty());
    assert_eq!(client.deadline(), Some(at(2100)));
}

#[test]
fn a_refused_pair_does_not_wake_while_its_candidate_has_a_path() {
    let at = TestInstant::from_secs;
    let mut client = Client::new(&[PREFERRED]);
    let path = PathId::new(1);
    client.migration_required(1, PREFERRED, at(0));
    client.orch.started(path, local(2), address(PREFERRED));
    assert!(client.choices(&[1, 2], at(0)).is_empty());
    assert_eq!(client.deadline(), None);

    client.orch.on_path_validated(path, at(1));
    let keepalive = at(1) + OrchestratorConfig::standard().keepalive_interval();
    assert!(keepalive > at(2));
    assert_eq!(client.deadline(), Some(keepalive));
}

#[test]
fn starting_a_refused_pair_forgets_the_refusal() {
    let at = TestInstant::from_secs;
    let mut client = Client::new(&[PREFERRED]);
    let path = PathId::new(1);
    client.migration_required(1, PREFERRED, at(0));
    client.migration_required(2, PREFERRED, at(0));
    client.orch.started(path, local(1), address(PREFERRED));
    assert_eq!(client.orch.refusals.pair_count(), 1);

    client.orch.on_path_retired(path);
    assert_eq!(
        client.choices(&[2, 1], at(1)),
        [(local(1), address(PREFERRED))]
    );
    client.migration_required(1, PREFERRED, at(1));
    assert!(client.choices(&[1], at(1)).is_empty());
    assert_eq!(client.deadline(), Some(at(3)), "the wait starts over");
}

#[test]
fn a_network_change_forgets_refused_pairs_but_not_the_handshake_address() {
    let at = TestInstant::from_secs;
    let mut client = Client::new(&[HANDSHAKE, PREFERRED]);
    client
        .orch
        .on_pair_start_failed(&client.clock, local(1), address(HANDSHAKE), at(0));
    client
        .orch
        .on_handshake_address_forbidden(address(HANDSHAKE));
    assert_eq!(client.deadline(), None, "nothing to wait for");
    client.migration_required(1, PREFERRED, at(0));
    assert!(client.choices(&[1], at(0)).is_empty());

    client.orch.on_local_network_change(&client.clock, at(0));
    let preferred = [(local(1), address(PREFERRED))];
    assert_eq!(client.choices(&[1], at(1)), preferred);
    assert_eq!(client.orch.refusals.pair_count(), 0);

    // Nor does a new generation, or the end of any wait, bring it back.
    client.publish(0, 2, HANDSHAKE);
    assert_eq!(client.choices(&[1, 2], at(1000)), preferred);
    assert_eq!(client.deadline(), None);
}

#[test]
fn refused_pairs_last_as_long_as_their_candidate_and_local_end() {
    let now = TestInstant::ZERO;
    let mut client = Client::new(&[HANDSHAKE, PREFERRED]);
    for from in [1, 2] {
        for candidate in [HANDSHAKE, PREFERRED] {
            client.migration_required(from, candidate, now);
        }
    }
    client.choices(&[1, 2], now);
    assert_eq!(client.orch.refusals.pair_count(), 4);
    client.choices(&[2], now);
    assert_eq!(client.orch.refusals.pair_count(), 2);
    client
        .candidates
        .apply_withdraw(&withdraw_frame(0, 2))
        .unwrap();
    client.choices(&[2], now);
    assert_eq!(client.orch.refusals.pair_count(), 1);

    // A host that keeps replacing its local ends adds nothing up.
    for from in 3..=200 {
        client.migration_required(from, PREFERRED, now);
        client.choices(&[from], now);
        assert_eq!(client.orch.refusals.pair_count(), 1);
    }
}

#[test]
fn a_refused_pair_does_not_cancel_the_request_from_another_local_end() {
    let at = TestInstant::from_secs;
    let mut client = Client::new(&[PREFERRED]);
    let preferred = address(PREFERRED);
    client.migration_required(1, PREFERRED, at(0));
    client.orch.set_connecting(Some(AddressPair {
        entity: preferred,
        local: local(2),
    }));
    assert_eq!(client.choices(&[1, 2], at(3)), [(local(2), preferred)]);
    // The host decides among the other local ends.
    assert_eq!(client.choices(&[3, 1, 2], at(3)), [(local(3), preferred)]);
    assert_eq!(client.choices(&[1], at(3)), [(local(1), preferred)]);

    client.orch.set_connecting(None);
    assert_eq!(client.choices(&[1, 2], at(3)), [(local(1), preferred)]);
}

#[test]
fn a_refused_pair_and_a_limited_target_each_wake_and_cancel_no_request() {
    let at = TestInstant::from_secs;
    let mut client = Client::new(&[PREFERRED, OTHER]);
    let under_way = (local(2), address(OTHER));
    client.migration_required(1, OTHER, at(0));
    client.orch.set_connecting(Some(AddressPair {
        entity: under_way.1,
        local: under_way.0,
    }));

    client.migration_required(1, PREFERRED, at(0));
    client.target_limited(PREFERRED, Duration::from_secs(10), at(0));
    assert_eq!(client.orch.refusals.pair_count(), 2);
    // The limit holds from every local end, the refused pair from one.
    assert_eq!(client.choices(&[1, 2], at(0)), [under_way]);
    assert_eq!(client.deadline(), Some(at(2)), "the refused pairs wake");
    assert_eq!(client.choices(&[1, 2], at(2)), [under_way]);
    assert_eq!(client.deadline(), Some(at(10)), "the limited target wakes");
    assert_eq!(
        client.choices(&[1, 2], at(10)),
        [under_way, (local(1), address(PREFERRED))]
    );
    assert_eq!(client.deadline(), None);

    // The refused pair can also be the one to wait longer.
    client.migration_required(1, PREFERRED, at(10));
    client.target_limited(PREFERRED, Duration::from_secs(1), at(10));
    assert_eq!(client.choices(&[1, 2], at(10)), [under_way]);
    assert_eq!(client.deadline(), Some(at(11)));
    assert_eq!(
        client.choices(&[1, 2], at(11)),
        [under_way, (local(2), address(PREFERRED))]
    );
    assert_eq!(client.deadline(), Some(at(14)));
}

#[test]
fn a_refused_pair_and_a_limited_target_end_apart() {
    let at = TestInstant::from_secs;
    let wait = Duration::from_secs(10);
    let mut client = Client::new(&[PREFERRED]);
    client.migration_required(1, PREFERRED, at(0));
    client.target_limited(PREFERRED, wait, at(0));

    // A validated path ends the wait of the target only.
    client
        .orch
        .started(PathId::new(1), local(2), address(OTHER));
    client.orch.on_path_validated(PathId::new(1), at(1));
    assert_eq!(client.orch.refusals.pair_count(), 1);
    assert_eq!(
        client.choices(&[1, 2], at(1)),
        [(local(2), address(PREFERRED))]
    );

    // Starting the refused pair ends its refusal only.
    client.target_limited(PREFERRED, wait, at(1));
    client
        .orch
        .started(PathId::new(2), local(1), address(PREFERRED));
    client.orch.on_path_retired(PathId::new(2));
    assert_eq!(client.orch.refusals.pair_count(), 0);
    assert!(client.choices(&[1, 2], at(1)).is_empty());
    assert_eq!(client.deadline(), Some(at(11)));
}
