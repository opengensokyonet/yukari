use super::*;
use crate::{
    YukariArgs, negotiation::NegotiationState, pairing::EntityPathStatus,
    policy::AddressFilterPolicy, publish_table::PublishedCandidate, quota::ProbeQuotaConfig,
    test_support::TestInstant,
};
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Waker},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::role::Role;
use std::task::Wake;
use yukari_wire::{frame::pair_path::PairPathFrame, transport_parameter::MaxCandidateAddresses};

type Request = EntityProbe<TestInstant>;

fn queued() -> YukariState<TestInstant> {
    let mut state = YukariState::new(YukariArgs::entity(
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    ));
    state.finish_negotiation(
        Role::Server,
        NegotiationState::Enabled {
            max_candidate_addresses: MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap(),
        },
        TestInstant::ZERO,
    );
    let id = PathId::new(1);
    let addresses = PairAddresses::V4 {
        entity: "198.51.100.1:443".parse().unwrap(),
        client: "192.0.2.1:50000".parse().unwrap(),
    };
    let entity = state.entity_mut().unwrap();
    entity
        .publish_table
        .set_slot(
            VarInt::ZERO,
            PublishedCandidate {
                address: addresses.entity(),
                reachability: Reachability::Punch,
            },
        )
        .unwrap();
    entity
        .defer_pair(
            &PairPathFrame::new(VarIntField::shortest(id), addresses),
            TestInstant::ZERO,
            |at, by| Some(at + by),
        )
        .unwrap();
    assert!(
        state
            .on_logical_path_started(
                id,
                EntityPathStatus::UnusedOrPrepared,
                TestInstant::ZERO,
                |at, by| Some(at + by)
            )
            .is_none()
    );
    state
}

fn read(state: &YukariState<TestInstant>) -> Request {
    state.entity().unwrap().pending_probes[0].request.clone()
}

fn wait(request: &Request) -> ObserverChanged {
    let EntityProbeObservation::Waiting(wait) = request.observe() else {
        panic!("request no longer pending");
    };
    wait
}

#[derive(Default)]
struct Task(AtomicUsize);

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn register(wait: &mut ObserverChanged, task: &Arc<Task>) {
    let waker = Waker::from(Arc::clone(task));
    assert!(
        Pin::new(wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
}

#[test]
fn changing_tasks_and_cancelling_one_wait_leave_the_pending_request_intact() {
    let mut state = queued();
    let first = read(&state);
    let second = read(&state);
    let quota = state.entity().unwrap().quota.clone();
    let mut cancelled = wait(&first);
    let mut kept = wait(&second);
    let old = Arc::new(Task::default());
    let current = Arc::new(Task::default());
    register(&mut kept, &old);
    register(&mut kept, &current);
    assert_eq!(Arc::strong_count(&old), 1);
    register(&mut cancelled, &current);
    drop(cancelled);
    assert_eq!(Arc::strong_count(&current), 2);
    assert!(read(&state).same_request(&first));
    assert!(state.entity().unwrap().is_pending(&first));
    state.on_link_path_started(first.path_id());
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    assert_eq!(state.entity().unwrap().quota, quota);
    assert!(matches!(
        second.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::PathOpened)
    ));
    assert!(!state.finish_probe(
        &first,
        EntityProbeOutcome::Skipped {
            at: TestInstant(1),
            reason: ProbeFailure::Unavailable,
        }
    ));
}

#[test]
fn withdrawal_and_republication_cannot_reactivate_a_stale_request() {
    let mut state = queued();
    let first = read(&state);
    let before = state.entity().unwrap().quota.clone();
    let table = &mut state.entity_mut().unwrap().publish_table;
    let published = table
        .lookup_current(first.addresses().entity())
        .unwrap()
        .clone();
    table.withdraw_slot(VarInt::ZERO).unwrap();
    state.publication_changed();
    state
        .entity_mut()
        .unwrap()
        .publish_table
        .set_slot(VarInt::ZERO, published)
        .unwrap();
    state.publication_changed();
    assert!(!state.entity().unwrap().is_pending(&first));
    assert!(matches!(
        first.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::PublicationChanged)
    ));
    assert_eq!(state.entity().unwrap().quota, before);

    // Same path number, and addresses on a fresh connection.
    let mut other = queued();
    let fresh = read(&other);
    assert!(!fresh.same_request(&first));
    assert!(!other.entity().unwrap().is_pending(&first));
    assert!(!other.finish_probe(
        &first,
        EntityProbeOutcome::Skipped {
            at: TestInstant(2),
            reason: ProbeFailure::Unavailable,
        }
    ));
    assert!(other.entity().unwrap().is_pending(&fresh));
    assert!(other.finish_probe(
        &fresh,
        EntityProbeOutcome::Skipped {
            at: TestInstant(3),
            reason: ProbeFailure::ConnectFailed,
        }
    ));
    assert!(matches!(
        fresh.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::Skipped {
            at: TestInstant(3),
            reason: ProbeFailure::ConnectFailed,
        })
    ));
}

#[test]
fn retirement_and_driver_drop_resolve_every_remaining_subscription() {
    for retire in [false, true] {
        let mut state = queued();
        let request = read(&state);
        let mut left = wait(&request);
        let mut right = wait(&request);
        let task = Arc::new(Task::default());
        register(&mut left, &task);
        register(&mut right, &task);
        if retire {
            state.on_path_retired(request.path_id(), TestInstant(4));
            assert_eq!(task.0.load(Ordering::Relaxed), 2);
        }
        drop(state);
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
        assert!(matches!(
            (retire, request.observe()),
            (
                true,
                EntityProbeObservation::Decided(EntityProbeOutcome::PathEnded)
            ) | (
                false,
                EntityProbeObservation::Decided(EntityProbeOutcome::ConnectionClosed)
            )
        ));
    }
}

#[test]
fn delayed_path_start_cannot_upgrade_or_revive_a_passive_pair() {
    use crate::{pairing::EntityPairAction, test_support::TestClock};

    let now = TestInstant::ZERO;
    let add = |at: TestInstant, by| Some(at + by);
    let status = EntityPathStatus::UnusedOrPrepared;
    let mut state = queued();
    let addresses = read(&state).addresses();
    state.on_link_path_started(PathId::new(1));
    let candidate = |reachability| PublishedCandidate {
        address: addresses.entity(),
        reachability,
    };
    let publish = |state: &mut YukariState<TestInstant>, kind| {
        state
            .entity_mut()
            .unwrap()
            .publish_table
            .set_slot(VarInt::ZERO, candidate(kind))
            .unwrap();
        state.publication_changed();
    };
    let frame = |id| PairPathFrame::new(VarIntField::shortest(PathId::new(id)), addresses);
    let defer = |state: &mut YukariState<TestInstant>, id| {
        state
            .entity_mut()
            .unwrap()
            .defer_pair(&frame(id), now, add)
            .unwrap();
    };

    let assert_passive = |state: &mut YukariState<TestInstant>, id| {
        assert_eq!(
            state.on_logical_path_started(PathId::new(id), status, now, add),
            None
        );
        let entity = state.entity_mut().unwrap();
        assert_eq!(
            entity.pair_on_ready_path(&frame(id), status, now, add),
            Ok(EntityPairAction::Ignore)
        );
        assert!(entity.pending_probes.is_empty());
    };

    // A later upgrade to Punch cannot turn the original passive pair active.
    publish(&mut state, Reachability::Open);
    defer(&mut state, 2);
    publish(&mut state, Reachability::Punch);
    assert_passive(&mut state, 2);

    defer(&mut state, 3);
    assert!(
        state
            .entity()
            .unwrap()
            .pending_ready_pairs
            .contains(&PathId::new(3))
    );
    state
        .entity_mut()
        .unwrap()
        .publish_table
        .withdraw_slot(VarInt::ZERO)
        .unwrap();
    state.publication_changed();
    publish(&mut state, Reachability::Punch);

    assert_passive(&mut state, 3);

    // Recovery before path start cannot revive a pair received without quota.
    let clock = TestClock::default();
    let entity = state.entity_mut().unwrap();
    while entity.quota.try_charge_entity(&clock, now).is_ok() {}
    defer(&mut state, 4);
    state
        .entity_mut()
        .unwrap()
        .quota
        .refill_on_local_network_change(now);

    assert_passive(&mut state, 4);
    defer(&mut state, 5);
    assert_eq!(
        state.on_logical_path_started(PathId::new(5), status, now, add),
        None
    );
    assert_eq!(read(&state).path_id(), PathId::new(5));
}

#[test]
fn a_panicking_probe_task_does_not_lose_other_publication_wakes() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("first probe task");
        }
    }

    let mut state = queued();
    let request = read(&state);
    let mut first = wait(&request);
    let mut second = wait(&request);
    let mut changed = state.observer_changed();
    let epoch = state.observer_epoch();
    let waker = Waker::from(Arc::new(Panics));
    assert!(
        Pin::new(&mut first)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let probe_task = Arc::new(Task::default());
    let connection_task = Arc::new(Task::default());
    register(&mut second, &probe_task);
    register(&mut changed, &connection_task);

    state
        .entity_mut()
        .unwrap()
        .publish_table
        .withdraw_slot(VarInt::ZERO)
        .unwrap();
    let wakes = state.publication_changed();
    assert_eq!(state.observer_epoch(), epoch.wrapping_add(1));
    assert!(matches!(
        request.observe(),
        EntityProbeObservation::Decided(EntityProbeOutcome::PublicationChanged)
    ));
    assert_eq!(probe_task.0.load(Ordering::Relaxed), 0);
    assert_eq!(connection_task.0.load(Ordering::Relaxed), 0);
    let panic = catch_unwind(AssertUnwindSafe(|| drop(wakes))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"first probe task"));
    assert_eq!(probe_task.0.load(Ordering::Relaxed), 1);
    assert_eq!(connection_task.0.load(Ordering::Relaxed), 1);
    for mut wait in [first, second, changed] {
        assert!(
            Pin::new(&mut wait)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }
    let mut later = state.observer_changed();
    register(&mut later, &connection_task);
    state.wake_observers();
    assert_eq!(connection_task.0.load(Ordering::Relaxed), 2);
}

#[test]
fn probe_cancellation_panic_cannot_interrupt_pruning_or_connection_notification() {
    use sakuya_connection_multipath::paths::PathIdStatus;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("cancelled probe");
        }
    }

    for prune in [false, true] {
        let mut state = queued();
        let first = read(&state);
        let second_id = PathId::new(2);
        let second = PendingProbe::new(second_id, first.addresses(), state.delivery());
        let other = second.request.clone();
        state.entity_mut().unwrap().pending_probes.push_back(second);
        let mut cancelled = wait(&first);
        let waker = Waker::from(Arc::new(Panics));
        assert!(
            Pin::new(&mut cancelled)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let mut later = wait(&other);
        let other_task = Arc::new(Task::default());
        register(&mut later, &other_task);
        let epoch = state.observer_epoch();
        let mut changed = state.observer_changed();
        let connection = Arc::new(Task::default());
        register(&mut changed, &connection);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            if prune {
                state.prune_ended_entity_paths(TestInstant(9), |_| PathIdStatus::Ended);
            } else {
                state.on_link_path_started(first.path_id());
            }
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"cancelled probe"));
        assert_eq!(state.observer_epoch(), epoch.wrapping_add(1));
        assert_eq!(connection.0.load(Ordering::Relaxed), 1);
        assert!(
            Pin::new(&mut changed)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        if prune {
            assert!(state.entity().unwrap().pending_probes.is_empty());
            for request in [first, other] {
                assert!(matches!(
                    request.observe(),
                    EntityProbeObservation::Decided(EntityProbeOutcome::PathEnded)
                ));
            }
        } else {
            assert!(matches!(
                first.observe(),
                EntityProbeObservation::Decided(EntityProbeOutcome::PathOpened)
            ));
            assert!(read(&state).same_request(&other));
            assert_eq!(other_task.0.load(Ordering::Relaxed), 0);
            state.on_link_path_started(second_id);
        }
        assert_eq!(other_task.0.load(Ordering::Relaxed), 1);
        assert!(
            Pin::new(&mut later)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
    }
}

#[test]
fn closing_commits_all_decisions_and_paths_before_notifying_a_probe() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct Check {
        committed: Arc<AtomicUsize>,
        other: Request,
        path: PairedPath<TestInstant>,
    }
    impl Wake for Check {
        fn wake(self: Arc<Self>) {
            assert!(matches!(
                self.other.observe(),
                EntityProbeObservation::Decided(EntityProbeOutcome::ConnectionClosed)
            ));
            assert!(matches!(
                self.path.snapshot().end,
                Some(PairedPathEnd::ConnectionClosed { .. })
            ));
            self.committed.fetch_add(1, Ordering::Relaxed);
            panic!("closed probe");
        }
    }

    for explicit in [false, true] {
        let mut state = queued();
        let first = read(&state);
        let next = PendingProbe::new(PathId::new(2), first.addresses(), state.delivery());
        let other = next.request.clone();
        let path = PairedPath::new(PathId::new(3), first.addresses().entity(), state.delivery());
        let entity = state.entity_mut().unwrap();
        entity.pending_probes.push_back(next);
        entity.probe_paths.insert(path.path_id(), path.clone());
        let mut first_wait = wait(&first);
        let committed = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(Check {
            committed: committed.clone(),
            other: other.clone(),
            path: path.clone(),
        }));
        assert!(
            Pin::new(&mut first_wait)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let mut waits = [
            wait(&other),
            path.observe().changed.unwrap(),
            state.observer_changed(),
        ];
        let tasks = waits.each_mut().map(|wait| {
            let task = Arc::new(Task::default());
            register(wait, &task);
            task
        });

        let at = explicit.then_some(TestInstant(8));
        let result = catch_unwind(AssertUnwindSafe(move || {
            if explicit {
                state.close_observers(|| at);
            }
            drop(state);
        }));
        assert_eq!(committed.load(Ordering::Relaxed), 1);
        if explicit {
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"closed probe")
            );
        } else {
            result.expect("teardown isolates observer panics");
        }
        assert_eq!(
            path.snapshot().end,
            Some(PairedPathEnd::ConnectionClosed { at })
        );
        for (mut wait, task) in waits.into_iter().zip(tasks) {
            assert_eq!(task.0.load(Ordering::Relaxed), 1);
            assert!(
                Pin::new(&mut wait)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
    }
}

#[test]
fn deferred_and_passive_receipt_wake_once_and_pruning_wakes_on_removal() {
    use sakuya_connection_multipath::paths::PathIdStatus;
    for status in [
        EntityPathStatus::UnusedOrPrepared,
        EntityPathStatus::OpenedByClientPacket,
    ] {
        let mut state = queued();
        let id = PathId::new(2);
        let frame = PairPathFrame::new(VarIntField::shortest(id), read(&state).addresses());
        let receive = |state: &mut YukariState<TestInstant>| {
            let mut wakes = ObserverWakes::default();
            state
                .receive_entity_pair(
                    &frame,
                    status,
                    TestInstant::ZERO,
                    |at, by| Some(at + by),
                    &mut wakes,
                )
                .unwrap()
        };
        let task = Arc::new(Task::default());
        let mut wait = state.observer_changed();
        register(&mut wait, &task);
        let action = receive(&mut state);
        if status == EntityPathStatus::OpenedByClientPacket {
            assert!(matches!(
                action,
                EntityPairAction::AcceptWithoutActiveProbe { .. }
            ));
        }
        assert!(
            state
                .entity()
                .unwrap()
                .pairing
                .received_pair_ids()
                .contains(&id)
        );
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        let mut next = state.observer_changed();
        register(&mut next, &task);
        assert!(matches!(receive(&mut state), EntityPairAction::Ignore));
        state.prune_ended_entity_paths(TestInstant(1), |path| {
            if path == id {
                PathIdStatus::Held
            } else {
                PathIdStatus::Unused
            }
        });
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(
            state
                .entity()
                .unwrap()
                .pairing
                .received_pair_ids()
                .contains(&id)
        );
        state.prune_ended_entity_paths(TestInstant(2), |path| {
            if path == id {
                PathIdStatus::Ended
            } else {
                PathIdStatus::Unused
            }
        });
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
        assert!(
            !state
                .entity()
                .unwrap()
                .pairing
                .received_pair_ids()
                .contains(&id)
        );
        let mut again = state.observer_changed();
        register(&mut again, &task);
        state.on_path_entry_ended(id, TestInstant(3));
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn first_packet_write_per_generation_wakes_but_retransmission_does_not() {
    let mut state = queued();
    let task = Arc::new(Task::default());
    let index = VarInt::ZERO;
    for (generation, count) in [(1u8, 1), (2, 3)] {
        let generation = VarInt::from(generation);
        let mut first = state.observer_changed();
        register(&mut first, &task);
        state.publication_written(index, generation);
        assert!(
            state
                .entity()
                .unwrap()
                .publish_table
                .packet_written(index, generation)
        );
        assert_eq!(task.0.load(Ordering::Relaxed), count);
        let mut next = state.observer_changed();
        register(&mut next, &task);
        state
            .entity_mut()
            .unwrap()
            .publish_table
            .on_frame_lost(index, generation);
        state.publication_written(index, generation);
        assert_eq!(task.0.load(Ordering::Relaxed), count);
        if count == 1 {
            state
                .entity_mut()
                .unwrap()
                .publish_table
                .withdraw_slot(index)
                .unwrap();
            drop(state.publication_changed());
            assert_eq!(task.0.load(Ordering::Relaxed), 2);
            assert!(
                !state
                    .entity()
                    .unwrap()
                    .publish_table
                    .packet_written(index, generation)
            );
        }
    }
}
