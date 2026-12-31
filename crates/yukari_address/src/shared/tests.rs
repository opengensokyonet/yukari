use core::{
    net::SocketAddr,
    pin::pin,
    task::{Poll, Waker},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use super::*;
use crate::test_support::{TestLink, WakeCounter, addr, poll_once};

fn version(id: u64) -> ObservationVersion {
    core::num::NonZeroU64::new(id).unwrap().into()
}

fn collect_external(
    lookup: &impl ExternalAddressLookup<TestLink>,
    local: &SocketAddr,
) -> (ObservationVersion, BTreeSet<SocketAddr>) {
    let mut out = BTreeSet::new();
    let version = lookup.visit_external_addresses(local, |peer| {
        out.insert(*peer);
    });
    (version, out)
}

fn collect_published(
    published: &impl PublishedCandidateAddresses<TestLink>,
) -> (
    u64,
    BTreeMap<SocketAddr, (Option<SocketAddr>, CandidateKind)>,
) {
    let mut out = BTreeMap::new();
    let version = published.visit_published_candidates(|entry| {
        let prev = out.insert(*entry.address(), (entry.local().copied(), entry.kind()));
        assert!(prev.is_none(), "duplicate published address");
    });
    (version, out)
}

#[test]
fn unit_and_forwarding_impls_work() {
    let local = addr("192.0.2.1:1000");

    assert_eq!(().network_epoch(), 0);
    assert_eq!(
        ExternalAddressLookup::<TestLink>::observation_version(&(), &local),
        ObservationVersion::EMPTY
    );
    let mut visited = 0usize;
    assert_eq!(
        ExternalAddressLookup::<TestLink>::visit_external_addresses(&(), &local, |_| {
            visited += 1;
        }),
        ObservationVersion::EMPTY
    );
    assert_eq!(
        PublishedCandidateAddresses::<TestLink>::published_version(&()),
        0
    );
    assert_eq!(
        PublishedCandidateAddresses::<TestLink>::visit_published_candidates(&(), |_| {
            visited += 1;
        }),
        0
    );
    assert_eq!(visited, 0);

    assert_eq!(
        poll_once(pin!(().wait_network_change(0)), Waker::noop()),
        Poll::Ready(None)
    );
    assert_eq!(
        poll_once(
            pin!(ExternalAddressLookup::<TestLink>::wait_external_change(
                &(),
                &local,
                ObservationVersion::EMPTY
            )),
            Waker::noop()
        ),
        Poll::Ready(None)
    );
    assert_eq!(
        poll_once(
            pin!(PublishedCandidateAddresses::<TestLink>::wait_published_change(&(), 0)),
            Waker::noop()
        ),
        Poll::Ready(None)
    );

    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let arc_reader = Arc::new(reader.clone());
    let ref_reader = &reader;

    assert_eq!(ref_reader.network_epoch(), 0);
    assert_eq!(arc_reader.network_epoch(), 0);

    writer.set_relay_addresses([addr("198.51.100.1:443")]);
    assert_eq!(ref_reader.published_version(), 1);
    assert_eq!(arc_reader.published_version(), 1);

    let source = writer.register_source();
    source.apply(ExternalAddressChange::Observed {
        local,
        external: addr("203.0.113.1:5000"),
    });
    assert_eq!(ref_reader.observation_version(&local), version(1));
    assert_eq!(arc_reader.observation_version(&local), version(1));

    let mut fut_ref = pin!(ref_reader.wait_network_change(0));
    assert_eq!(poll_once(fut_ref.as_mut(), Waker::noop()), Poll::Pending);
    writer.notify_network_change();
    assert_eq!(
        poll_once(fut_ref.as_mut(), Waker::noop()),
        Poll::Ready(Some(1))
    );

    let fut_arc = pin!(arc_reader.wait_external_change(&local, ObservationVersion::EMPTY));
    assert_eq!(
        poll_once(fut_arc, Waker::noop()),
        Poll::Ready(Some(version(1)))
    );
}

#[test]
fn layer1_is_strictly_isolated_from_layers_2_and_3() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source = writer.register_source();
    let local = addr("192.168.1.10:40000");

    let waker_l1 = WakeCounter::new();
    let waker_l2 = WakeCounter::new();
    let waker_l3 = WakeCounter::new();

    let mut wait_l1 = pin!(reader.wait_network_change(0));
    let mut wait_l2 = pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY));
    let mut wait_l3 = pin!(reader.wait_published_change(0));

    assert_eq!(
        poll_once(wait_l1.as_mut(), &waker_l1.waker()),
        Poll::Pending
    );
    assert_eq!(
        poll_once(wait_l2.as_mut(), &waker_l2.waker()),
        Poll::Pending
    );
    assert_eq!(
        poll_once(wait_l3.as_mut(), &waker_l3.waker()),
        Poll::Pending
    );

    // Layer 2 & Layer 3 mutations must never touch Layer 1.
    source.apply(ExternalAddressChange::Observed {
        local,
        external: addr("203.0.113.10:40000"),
    });
    writer.set_relay_addresses([addr("198.51.100.1:443")]);
    writer.set_open_addresses([OpenAddress {
        address: addr("198.51.100.2:443"),
        local: Some(local),
    }]);
    writer.set_local_punch_addresses([LocalPunchAddress {
        address: addr("192.168.1.10:40000"),
        local,
    }]);
    source.apply(ExternalAddressChange::Lost { local });
    source.clear();

    assert_eq!(reader.network_epoch(), 0);
    assert_eq!(waker_l1.count(), 0);
    assert_eq!(
        poll_once(wait_l1.as_mut(), &waker_l1.waker()),
        Poll::Pending
    );
    assert!(waker_l2.count() >= 1);
    assert!(waker_l3.count() >= 1);

    let l2_ver = reader.observation_version(&local);
    let l3_ver = reader.published_version();
    let waker_l2_after = WakeCounter::new();
    let waker_l3_after = WakeCounter::new();
    let mut wait_l2_after = pin!(reader.wait_external_change(&local, l2_ver));
    let mut wait_l3_after = pin!(reader.wait_published_change(l3_ver));
    assert_eq!(
        poll_once(wait_l2_after.as_mut(), &waker_l2_after.waker()),
        Poll::Pending
    );
    assert_eq!(
        poll_once(wait_l3_after.as_mut(), &waker_l3_after.waker()),
        Poll::Pending
    );

    // Layer 1 mutation must never touch Layer 2 or Layer 3.
    let new_epoch = writer.notify_network_change();
    assert_eq!(new_epoch, 1);
    assert_eq!(reader.network_epoch(), 1);
    assert_eq!(waker_l1.count(), 1);
    assert_eq!(
        poll_once(wait_l1.as_mut(), &waker_l1.waker()),
        Poll::Ready(Some(1))
    );

    assert_eq!(reader.observation_version(&local), l2_ver);
    assert_eq!(reader.published_version(), l3_ver);
    assert_eq!(waker_l2_after.count(), 0);
    assert_eq!(waker_l3_after.count(), 0);
    assert_eq!(
        poll_once(wait_l2_after.as_mut(), &waker_l2_after.waker()),
        Poll::Pending
    );
    assert_eq!(
        poll_once(wait_l3_after.as_mut(), &waker_l3_after.waker()),
        Poll::Pending
    );
}

#[test]
fn layer2_targeted_wakeup_and_duplicate_suppression() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source = writer.register_source();
    let local_a = addr("192.168.1.10:40001");
    let local_b = addr("192.168.1.10:40002");
    let ext_1 = addr("203.0.113.7:10001");
    let ext_2 = addr("203.0.113.7:10002");

    let waker_a = WakeCounter::new();
    let waker_b = WakeCounter::new();

    let mut wait_a = pin!(reader.wait_external_change(&local_a, ObservationVersion::EMPTY));
    let mut wait_b = pin!(reader.wait_external_change(&local_b, ObservationVersion::EMPTY));
    assert_eq!(poll_once(wait_a.as_mut(), &waker_a.waker()), Poll::Pending);
    assert_eq!(poll_once(wait_b.as_mut(), &waker_b.waker()), Poll::Pending);

    source.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_1,
    });

    assert_eq!(waker_a.count(), 1);
    assert_eq!(waker_b.count(), 0);
    assert_eq!(
        poll_once(wait_a.as_mut(), &waker_a.waker()),
        Poll::Ready(Some(version(1)))
    );
    assert_eq!(poll_once(wait_b.as_mut(), &waker_b.waker()), Poll::Pending);
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(1), BTreeSet::from([ext_1]))
    );
    assert_eq!(
        collect_external(&reader, &local_b),
        (ObservationVersion::EMPTY, BTreeSet::new())
    );

    // Re-reporting the same external address does not bump version or wake.
    let mut wait_a2 = pin!(reader.wait_external_change(&local_a, version(1)));
    assert_eq!(poll_once(wait_a2.as_mut(), &waker_a.waker()), Poll::Pending);
    source.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_1,
    });
    assert_eq!(reader.observation_version(&local_a), version(1));
    assert_eq!(waker_a.count(), 1);
    assert_eq!(waker_b.count(), 0);

    // Lost on an unseen local does nothing.
    source.apply(ExternalAddressChange::Lost { local: local_b });
    assert_eq!(
        reader.observation_version(&local_b),
        ObservationVersion::EMPTY
    );
    assert_eq!(waker_b.count(), 0);

    // Updating local_a to a new address wakes only local_a.
    source.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_2,
    });
    assert_eq!(waker_a.count(), 2);
    assert_eq!(waker_b.count(), 0);
    assert_eq!(
        poll_once(wait_a2.as_mut(), &waker_a.waker()),
        Poll::Ready(Some(version(2)))
    );
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(2), BTreeSet::from([ext_2]))
    );
}

#[test]
fn multi_source_isolation_retains_remaining_observations() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source1 = writer.register_source();
    let source2 = writer.register_source();
    let local_a = addr("192.168.1.10:40000");
    let ext_shared = addr("203.0.113.7:40000");
    let ext_other = addr("203.0.113.7:40001");

    // Both sources report the same address on local_a.
    source1.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_shared,
    });
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(1), BTreeSet::from([ext_shared]))
    );

    let waker = WakeCounter::new();
    let mut wait = pin!(reader.wait_external_change(&local_a, version(1)));
    assert_eq!(poll_once(wait.as_mut(), &waker.waker()), Poll::Pending);

    source2.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_shared,
    });
    assert_eq!(reader.observation_version(&local_a), version(1));
    assert_eq!(waker.count(), 0);

    // Losing source1 keeps source2's observation without bumping or waking.
    source1.apply(ExternalAddressChange::Lost { local: local_a });
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(1), BTreeSet::from([ext_shared]))
    );
    assert_eq!(waker.count(), 0);

    // Now source1 observes a distinct address on local_a.
    source1.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: ext_other,
    });
    assert_eq!(waker.count(), 1);
    assert_eq!(
        poll_once(wait.as_mut(), &waker.waker()),
        Poll::Ready(Some(version(2)))
    );
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(2), BTreeSet::from([ext_shared, ext_other]))
    );

    // Dropping source1 removes only ext_other, leaving ext_shared from source2.
    drop(source1);
    assert_eq!(
        collect_external(&reader, &local_a),
        (version(3), BTreeSet::from([ext_shared]))
    );

    // Dropping source2 empties local_a.
    drop(source2);
    assert_eq!(
        collect_external(&reader, &local_a),
        (ObservationVersion::EMPTY, BTreeSet::new())
    );
}

#[test]
fn layer3_published_dedup_priority_and_observation_integration() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source = writer.register_source();
    let local_a = addr("192.168.1.10:40000");
    let local_b = addr("192.168.1.11:40000");
    let shared_addr = addr("203.0.113.7:40000");
    let local_punch = addr("192.168.1.10:40000");

    // External observation enters as Punch.
    source.apply(ExternalAddressChange::Observed {
        local: local_a,
        external: shared_addr,
    });
    writer.set_local_punch_addresses([LocalPunchAddress {
        address: local_punch,
        local: local_a,
    }]);
    assert_eq!(
        collect_published(&reader),
        (
            2,
            BTreeMap::from([
                (shared_addr, (Some(local_a), CandidateKind::Punch)),
                (local_punch, (Some(local_a), CandidateKind::Punch)),
            ])
        )
    );

    // Open overrides Punch for shared_addr.
    writer.set_open_addresses([OpenAddress {
        address: shared_addr,
        local: Some(local_b),
    }]);
    assert_eq!(
        collect_published(&reader),
        (
            3,
            BTreeMap::from([
                (shared_addr, (Some(local_b), CandidateKind::Open)),
                (local_punch, (Some(local_a), CandidateKind::Punch)),
            ])
        )
    );

    // Relay overrides Open and Punch for shared_addr (and sets local to None).
    writer.set_relay_addresses([shared_addr]);
    assert_eq!(
        collect_published(&reader),
        (
            4,
            BTreeMap::from([
                (shared_addr, (None, CandidateKind::Relay)),
                (local_punch, (Some(local_a), CandidateKind::Punch)),
            ])
        )
    );

    // Re-setting identical relay addresses does not bump published_version.
    let waker = WakeCounter::new();
    let mut wait = pin!(reader.wait_published_change(4));
    assert_eq!(poll_once(wait.as_mut(), &waker.waker()), Poll::Pending);
    writer.set_relay_addresses([shared_addr]);
    assert_eq!(reader.published_version(), 4);
    assert_eq!(waker.count(), 0);

    // Losing the underlying observation while Relay still covers shared_addr
    // updates Layer 2 but does not change Layer 3.
    source.apply(ExternalAddressChange::Lost { local: local_a });
    assert_eq!(
        collect_external(&reader, &local_a),
        (ObservationVersion::EMPTY, BTreeSet::new())
    );
    assert_eq!(reader.published_version(), 4);
    assert_eq!(waker.count(), 0);

    // Removing Relay falls back to Open.
    writer.set_relay_addresses([]);
    assert_eq!(waker.count(), 1);
    assert_eq!(
        poll_once(wait.as_mut(), &waker.waker()),
        Poll::Ready(Some(5))
    );
    assert_eq!(
        collect_published(&reader),
        (
            5,
            BTreeMap::from([
                (shared_addr, (Some(local_b), CandidateKind::Open)),
                (local_punch, (Some(local_a), CandidateKind::Punch)),
            ])
        )
    );

    // Removing Open and local punch clears published set.
    writer.set_open_addresses([]);
    writer.set_local_punch_addresses([]);
    assert_eq!(collect_published(&reader), (7, BTreeMap::new()));
}

#[test]
fn wakers_can_reenter_the_table_on_replacement_cancellation_and_notification() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Probe {
        reader: SharedAddressReader<TestLink>,
        drops: Arc<AtomicUsize>,
    }

    impl Probe {
        fn reenter(&self) {
            // Fail immediately instead of hanging on a recursive lock.
            assert!(self.reader.shared.state.try_lock().is_ok());
            let _ = self.reader.network_epoch();
        }
    }

    impl std::task::Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.reenter();
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.reenter();
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let drops = Arc::new(AtomicUsize::new(0));
    let probe = || {
        Waker::from(Arc::new(Probe {
            reader: reader.clone(),
            drops: Arc::clone(&drops),
        }))
    };
    let local = addr("192.0.2.1:1000");
    {
        let mut network = pin!(reader.wait_network_change(0));
        let mut external = pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY));
        let mut published = pin!(reader.wait_published_change(0));
        for _ in 0..2 {
            assert_eq!(poll_once(network.as_mut(), &probe()), Poll::Pending);
            assert_eq!(poll_once(external.as_mut(), &probe()), Poll::Pending);
            assert_eq!(poll_once(published.as_mut(), &probe()), Poll::Pending);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        writer.notify_network_change();
        assert_eq!(drops.load(Ordering::SeqCst), 4);
    }
    assert_eq!(drops.load(Ordering::SeqCst), 6);
    assert!(!reader.shared.lock_state().locals.contains_key(&local));
}

#[test]
fn cancellation_safety_removes_waiters_without_leaking() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let unseen_local = addr("192.168.1.99:9999");
    let observed_local = addr("192.168.1.10:40000");

    let source = writer.register_source();
    source.apply(ExternalAddressChange::Observed {
        local: observed_local,
        external: addr("203.0.113.7:40000"),
    });

    let waker1 = WakeCounter::new();
    let waker2 = WakeCounter::new();

    {
        let mut f1 = pin!(reader.wait_network_change(0));
        let mut f2 = pin!(reader.wait_external_change(&unseen_local, ObservationVersion::EMPTY));
        let mut f3 = pin!(reader.wait_external_change(&observed_local, version(1)));
        let mut f4 = pin!(reader.wait_published_change(1));

        assert_eq!(poll_once(f1.as_mut(), &waker1.waker()), Poll::Pending);
        assert_eq!(poll_once(f2.as_mut(), &waker1.waker()), Poll::Pending);
        assert_eq!(poll_once(f3.as_mut(), &waker1.waker()), Poll::Pending);
        assert_eq!(poll_once(f4.as_mut(), &waker1.waker()), Poll::Pending);

        // Re-polling with a new waker updates the existing waiter slot in place.
        assert_eq!(poll_once(f1.as_mut(), &waker2.waker()), Poll::Pending);

        let state = reader.shared.lock_state();
        assert_eq!(state.network_waiters.waiters.len(), 1);
        assert_eq!(state.published_waiters.waiters.len(), 1);
        assert_eq!(state.locals[&unseen_local].waiters.waiters.len(), 1);
        assert_eq!(state.locals[&observed_local].waiters.waiters.len(), 1);
    }

    // All futures were dropped: waiter tables are completely empty and the
    // unseen local's zero-version placeholder entry was pruned.
    {
        let state = reader.shared.lock_state();
        assert!(state.network_waiters.is_empty());
        assert!(state.published_waiters.is_empty());
        assert!(!state.locals.contains_key(&unseen_local));
        assert!(state.locals[&observed_local].waiters.is_empty());
    }

    // Registering, cancelling repeatedly, then checking only surviving waker fires.
    for _ in 0..10 {
        let mut f = pin!(reader.wait_network_change(0));
        assert_eq!(poll_once(f.as_mut(), &waker1.waker()), Poll::Pending);
    }
    let mut surviving = pin!(reader.wait_network_change(0));
    assert_eq!(
        poll_once(surviving.as_mut(), &waker2.waker()),
        Poll::Pending
    );

    let before_w1 = waker1.count();
    let before_w2 = waker2.count();
    writer.notify_network_change();
    assert_eq!(waker1.count(), before_w1);
    assert_eq!(waker2.count(), before_w2 + 1);
    assert_eq!(
        poll_once(surviving.as_mut(), &waker2.waker()),
        Poll::Ready(Some(1))
    );
}

#[test]
fn dropping_all_writers_and_sources_closes_and_wakes_waiters() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let writer_clone = writer.clone();
    let source = writer.register_source();
    let local = addr("192.168.1.10:40000");

    let w1 = WakeCounter::new();
    let w2 = WakeCounter::new();
    let w3 = WakeCounter::new();

    let mut wait_l1 = pin!(reader.wait_network_change(0));
    let mut wait_l2 = pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY));
    let mut wait_l3 = pin!(reader.wait_published_change(0));

    assert_eq!(poll_once(wait_l1.as_mut(), &w1.waker()), Poll::Pending);
    assert_eq!(poll_once(wait_l2.as_mut(), &w2.waker()), Poll::Pending);
    assert_eq!(poll_once(wait_l3.as_mut(), &w3.waker()), Poll::Pending);

    // Dropping one writer clone does not close the table.
    drop(writer_clone);
    assert_eq!(w1.count(), 0);
    assert_eq!(w2.count(), 0);
    assert_eq!(w3.count(), 0);

    // Dropping the last writer closes Layer 1 immediately (no one can signal
    // further network changes), while Layer 2 and Layer 3 stay open as long as
    // a source registration remains alive.
    drop(writer);
    assert_eq!(w1.count(), 1);
    assert_eq!(poll_once(wait_l1.as_mut(), &w1.waker()), Poll::Ready(None));
    assert_eq!(w2.count(), 0);
    assert_eq!(w3.count(), 0);

    // The remaining source can still push a final update before being dropped.
    source.apply(ExternalAddressChange::Observed {
        local,
        external: addr("203.0.113.7:40000"),
    });
    assert_eq!(w2.count(), 1);
    assert_eq!(w3.count(), 1);
    assert_eq!(
        poll_once(wait_l2.as_mut(), &w2.waker()),
        Poll::Ready(Some(version(1)))
    );
    assert_eq!(
        poll_once(wait_l3.as_mut(), &w3.waker()),
        Poll::Ready(Some(1))
    );

    // Re-arm Layer 2 and Layer 3 waits at version 1, then drop the last source.
    let mut wait_l2_next = pin!(reader.wait_external_change(&local, version(1)));
    let mut wait_l3_next = pin!(reader.wait_published_change(1));
    assert_eq!(poll_once(wait_l2_next.as_mut(), &w2.waker()), Poll::Pending);
    assert_eq!(poll_once(wait_l3_next.as_mut(), &w3.waker()), Poll::Pending);

    drop(source);

    // Both layers report the clearing before closure.
    assert!(reader.shared.lock_state().locals.is_empty());
    assert_eq!(
        poll_once(wait_l2_next.as_mut(), &w2.waker()),
        Poll::Ready(Some(ObservationVersion::EMPTY))
    );
    assert_eq!(
        poll_once(wait_l3_next.as_mut(), &w3.waker()),
        Poll::Ready(Some(2))
    );

    // Subsequent waits at the latest version immediately resolve to None.
    assert_eq!(
        poll_once(pin!(reader.wait_network_change(0)), Waker::noop()),
        Poll::Ready(None)
    );
    assert_eq!(
        poll_once(
            pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY)),
            Waker::noop()
        ),
        Poll::Ready(None)
    );
    assert_eq!(
        poll_once(pin!(reader.wait_published_change(2)), Waker::noop()),
        Poll::Ready(None)
    );
}

#[test]
fn identity_allocation_stops_before_reusing_zero() {
    assert_eq!(next_id(u64::MAX - 1), Some(core::num::NonZeroU64::MAX));
    assert_eq!(next_id(u64::MAX), None);
}

#[test]
fn nonempty_versions_are_table_wide_and_empty_locals_do_not_accumulate() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source = writer.register_source();
    let external = addr("203.0.113.7:40000");
    for port in 1..=1024u16 {
        let local = SocketAddr::from(([192, 0, 2, 1], port));
        source.apply(ExternalAddressChange::Observed { local, external });
        let seen = reader.observation_version(&local);
        assert_eq!(seen, version(port.into()));
        assert_eq!(reader.shared.lock_state().locals.len(), 1);
        source.apply(ExternalAddressChange::Lost { local });
        assert!(reader.shared.lock_state().locals.is_empty());
        assert_eq!(
            poll_once(
                pin!(reader.wait_external_change(&local, seen)),
                Waker::noop()
            ),
            Poll::Ready(Some(ObservationVersion::EMPTY))
        );
    }
}

#[test]
fn cancelled_wait_from_a_pruned_entry_cannot_displace_a_new_wait() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let source = writer.register_source();
    let local = addr("192.0.2.1:4000");
    let external = addr("203.0.113.7:40000");
    let old_task = WakeCounter::new();
    let new_task = WakeCounter::new();
    let mut old = Box::pin(reader.wait_external_change(&local, ObservationVersion::EMPTY));
    assert!(poll_once(old.as_mut(), &old_task.waker()).is_pending());
    source.apply(ExternalAddressChange::Observed { local, external });
    let seen = reader.observation_version(&local);
    source.clear();
    assert!(reader.shared.lock_state().locals.is_empty());
    assert_eq!(old_task.count(), 1);

    let mut current = pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY));
    assert!(poll_once(current.as_mut(), &new_task.waker()).is_pending());
    assert!(poll_once(old.as_mut(), &old_task.waker()).is_pending());
    drop(old);
    assert_eq!(
        reader.shared.lock_state().locals[&local]
            .waiters
            .waiters
            .len(),
        1
    );

    std::thread::scope(|scope| {
        scope.spawn(|| source.apply(ExternalAddressChange::Observed { local, external }));
    });
    let latest = reader.observation_version(&local);
    assert_ne!(latest, seen);
    assert_ne!(latest, ObservationVersion::EMPTY);
    assert_eq!(new_task.count(), 1);
    assert_eq!(old_task.count(), 1);
    assert_eq!(
        poll_once(current.as_mut(), &new_task.waker()),
        Poll::Ready(Some(latest))
    );
    assert_eq!(
        poll_once(
            pin!(reader.wait_external_change(&local, seen)),
            Waker::noop()
        ),
        Poll::Ready(Some(latest))
    );
}

#[test]
fn concurrent_sources_allocate_distinct_versions_and_release_their_locals() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let external = addr("203.0.113.7:40000");
    let locals = [addr("192.0.2.1:4000"), addr("192.0.2.2:4000")];
    let sources = [writer.register_source(), writer.register_source()];
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for (source, local) in sources.iter().zip(locals) {
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                source.apply(ExternalAddressChange::Observed { local, external });
            });
        }
    });
    let ids = locals.map(|local| reader.observation_version(&local));
    assert!(ids.contains(&version(1)) && ids.contains(&version(2)));
    drop(sources);
    assert!(reader.shared.lock_state().locals.is_empty());
}

#[test]
fn closing_releases_an_empty_local_before_its_wait_is_polled_again() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let local = addr("192.0.2.1:4000");
    let task = WakeCounter::new();
    let mut wait = pin!(reader.wait_external_change(&local, ObservationVersion::EMPTY));
    assert!(poll_once(wait.as_mut(), &task.waker()).is_pending());
    drop(writer);
    assert_eq!(task.count(), 1);
    assert!(reader.shared.lock_state().locals.is_empty());
    assert_eq!(poll_once(wait.as_mut(), &task.waker()), Poll::Ready(None));
}

#[test]
fn external_visit_keeps_its_version_across_reentrant_changes_and_panic() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let first = writer.register_source();
    let second = writer.register_source();
    let local = addr("192.168.1.1:1000");
    let a = addr("203.0.113.1:1001");
    let b = addr("203.0.113.2:1002");
    first.apply(ExternalAddressChange::Observed { local, external: a });
    second.apply(ExternalAddressChange::Observed { local, external: b });
    let before = collect_external(&reader, &local);
    let mut seen = BTreeSet::new();
    let version = reader.visit_external_addresses(&local, |peer| {
        assert!(reader.shared.state.try_lock().is_ok());
        if seen.is_empty() {
            assert_eq!(collect_external(&reader, &local), before);
            first.clear();
            assert_ne!(reader.observation_version(&local), before.0);
        }
        assert!(seen.insert(*peer));
    });
    assert_eq!((version, seen), before);
    assert_eq!(collect_external(&reader, &local).1, BTreeSet::from([b]));

    assert!(
        std::panic::catch_unwind(|| {
            reader.visit_external_addresses(&local, |_| panic!("external visitor"));
        })
        .is_err()
    );
    assert!(!reader.shared.state.is_poisoned());
    second.clear();
    assert_eq!(
        collect_external(&reader, &local),
        (ObservationVersion::EMPTY, BTreeSet::new())
    );
}

#[test]
fn published_visit_keeps_its_version_across_reentrant_changes_and_panic() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let a = addr("203.0.113.1:1001");
    let b = addr("203.0.113.2:1002");
    writer.set_open_addresses([OpenAddress {
        address: a,
        local: Some(b),
    }]);
    writer.set_relay_addresses([b]);
    let before = collect_published(&reader);
    let mut seen = BTreeMap::new();
    let version = reader.visit_published_candidates(|entry| {
        assert!(reader.shared.state.try_lock().is_ok());
        if seen.is_empty() {
            assert_eq!(collect_published(&reader), before);
            writer.set_relay_addresses([a]);
            assert_ne!(reader.published_version(), before.0);
        }
        let old = seen.insert(*entry.address(), (entry.local().copied(), entry.kind()));
        assert!(old.is_none());
    });
    assert_eq!((version, seen), before);
    assert_eq!(
        collect_published(&reader).1,
        BTreeMap::from([(a, (None, CandidateKind::Relay))])
    );

    assert!(
        std::panic::catch_unwind(|| {
            reader.visit_published_candidates(|_| panic!("candidate visitor"));
        })
        .is_err()
    );
    assert!(!reader.shared.state.is_poisoned());
    writer.set_relay_addresses([]);
    assert_eq!(
        collect_published(&reader).1,
        BTreeMap::from([(a, (Some(b), CandidateKind::Open))])
    );
}

mod wake_panics;
