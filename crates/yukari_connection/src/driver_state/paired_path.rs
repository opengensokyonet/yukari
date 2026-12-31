//! Retained results for an accepted additional-path pairing.

use core::{mem, net::SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use sakuya_connection::v1::path_validation::PathValidationOutcome;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{
    ClientMechanismState, DeferredWakes, ObserverChanged, ObserverWakes, YukariState,
    observation::Observations,
};

/// Why and when a paired logical path was first abandoned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathAbandonment<I> {
    /// The peer abandoned the logical path.
    Peer {
        /// Start of peer abandonment retention.
        at: I,
        /// The peer's PATH_ABANDON code.
        error: TransportErrorCode,
    },
    /// The local endpoint started abandoning the logical path.
    Local {
        /// Start of local abandonment.
        at: I,
        /// The local PATH_ABANDON code.
        error: TransportErrorCode,
    },
    /// Validation failed irrecoverably.
    ValidationFailed {
        /// Time of the validation failure.
        at: I,
        /// The validation outcome reported by the connection.
        outcome: PathValidationOutcome,
    },
    /// The last candidate link disappeared before validation succeeded.
    CandidatesExhausted {
        /// Time the last candidate ended.
        at: I,
    },
}

/// The first event that ended observation of a paired logical path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairedPathEnd<I> {
    /// The logical path retired before the connection closed.
    Retired {
        /// Time of retirement.
        at: I,
    },
    /// The connection closed or its state was dropped.
    ConnectionClosed {
        /// Time the driver processed the close notification. Absent if the
        /// state was destroyed without a close notification.
        at: Option<I>,
    },
}

/// Facts retained for one paired logical path, in the connection's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedPathSnapshot<I> {
    /// First full validation, retained even after abandonment.
    pub validated_at: Option<I>,
    /// First abandonment, retained even after retirement.
    pub abandoned: Option<PathAbandonment<I>>,
    /// Once present, no further facts can be added.
    pub end: Option<PairedPathEnd<I>>,
}

/// A snapshot and an independent subscription made in the same operation.
pub struct PairedPathObservation<I> {
    /// Facts already recorded.
    pub snapshot: PairedPathSnapshot<I>,
    /// Wait for a new fact and observe again. Absent after the record ends.
    pub changed: Option<ObserverChanged>,
}

struct Record<I> {
    snapshot: PairedPathSnapshot<I>,
    observers: Observations,
}

/// Read-only results for a paired additional logical path. Clones observe
/// the same facts without consuming events or keeping the connection alive.
#[derive(Clone)]
pub struct PairedPath<I> {
    path_id: PathId,
    entity: SocketAddr,
    record: Arc<Mutex<Record<I>>>,
    delivery: DeferredWakes,
}

impl<I> core::fmt::Debug for PairedPath<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairedPath")
            .field("path_id", &self.path_id)
            .field("entity", &self.entity)
            .finish_non_exhaustive()
    }
}

impl<I> PairedPath<I> {
    pub(crate) fn new(path_id: PathId, entity: SocketAddr, delivery: &DeferredWakes) -> Self {
        Self {
            path_id,
            entity,
            delivery: delivery.clone(),
            record: Arc::new(Mutex::new(Record {
                snapshot: PairedPathSnapshot {
                    validated_at: None,
                    abandoned: None,
                    end: None,
                },
                observers: Observations::default(),
            })),
        }
    }

    /// The multipath protocol's identifier for the paired logical path.
    pub fn path_id(&self) -> PathId {
        self.path_id
    }

    /// The entity address used for this pairing.
    pub fn entity(&self) -> SocketAddr {
        self.entity
    }

    /// Read all facts so far without subscribing.
    pub fn snapshot(&self) -> PairedPathSnapshot<I>
    where
        I: Copy,
    {
        self.record
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot
    }

    /// Read all facts so far and subscribe to the next change atomically.
    /// Dropping the returned wait does not affect any other observation.
    pub fn observe(&self) -> PairedPathObservation<I>
    where
        I: Copy,
    {
        let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
        let snapshot = record.snapshot;
        PairedPathObservation {
            snapshot,
            changed: snapshot
                .end
                .is_none()
                .then(|| record.observers.subscribe(&self.delivery)),
        }
    }

    fn update(
        &self,
        wakes: &mut ObserverWakes,
        change: impl FnOnce(&mut PairedPathSnapshot<I>) -> bool,
    ) -> bool {
        let mut observers = {
            let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
            if record.snapshot.end.is_some() || !change(&mut record.snapshot) {
                return false;
            }
            mem::take(&mut record.observers)
        };
        observers.finish_into(wakes);
        true
    }

    pub(super) fn validate(&self, at: I, wakes: &mut ObserverWakes) -> bool {
        self.update(wakes, |snapshot| {
            if snapshot.validated_at.is_some() || snapshot.abandoned.is_some() {
                return false;
            }
            snapshot.validated_at = Some(at);
            true
        })
    }

    pub(super) fn abandon(&self, reason: PathAbandonment<I>, wakes: &mut ObserverWakes) {
        self.update(wakes, |snapshot| {
            if snapshot.abandoned.is_some() {
                return false;
            }
            snapshot.abandoned = Some(reason);
            true
        });
    }

    pub(super) fn end(&self, end: PairedPathEnd<I>, wakes: &mut ObserverWakes) {
        self.update(wakes, |snapshot| {
            snapshot.end = Some(end);
            true
        });
    }
}

impl<I> Drop for ClientMechanismState<I> {
    fn drop(&mut self) {
        self.close_paths(|| None, &mut ObserverWakes::teardown());
    }
}

impl<I> ClientMechanismState<I> {
    pub(super) fn close_paths(&mut self, at: impl Fn() -> Option<I>, wakes: &mut ObserverWakes) {
        self.prepayments.clear_all();
        for path in self.paths.values() {
            path.end(PairedPathEnd::ConnectionClosed { at: at() }, wakes);
        }
    }
}

impl<I> YukariState<I> {
    pub(crate) fn record_client_pair_started(
        &mut self,
        path_id: PathId,
        entity: SocketAddr,
    ) -> ObserverWakes {
        let mut wakes = ObserverWakes::default();
        let delivery = self.delivery().clone();
        if path_id != PathId::ZERO
            && let Some(client) = self.client_mut()
            && let std::collections::btree_map::Entry::Vacant(entry) = client.paths.entry(path_id)
        {
            entry.insert(PairedPath::new(path_id, entity, &delivery));
            client.tracked_paths.insert(path_id);
            self.collect_observers(&mut wakes);
        }
        wakes
    }

    pub(crate) fn client_paths(&self) -> Vec<PairedPath<I>>
    where
        I: Copy,
    {
        self.client()
            .map_or_else(Vec::new, |client| client.paths.values().cloned().collect())
    }

    pub(crate) fn client_path(&self, path_id: PathId) -> Option<PairedPath<I>>
    where
        I: Copy,
    {
        self.client()?.paths.get(&path_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        YukariArgs,
        capabilities::operations::{PrecheckedClientPair, commit_client_pair_started_prechecked},
        negotiation::NegotiationState,
        policy::AddressFilterPolicy,
        quota::ProbeQuotaConfig,
        test_support::TestInstant,
    };
    use core::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };
    use sakuya_link::{BindingId, LinkId};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::role::Role;
    use std::task::Wake;
    use yukari_wire::{
        error::CANDIDATE_ADDRESS_WITHDRAWN, frame::pair_path::PairAddresses,
        reachability::Reachability, transport_parameter::MaxCandidateAddresses,
    };

    #[derive(Default)]
    struct Task(AtomicUsize);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn poll(wait: &mut ObserverChanged, task: &Arc<Task>) -> Poll<()> {
        let waker = Waker::from(Arc::clone(task));
        Pin::new(wait).poll(&mut Context::from_waker(&waker))
    }

    fn paired() -> YukariState<TestInstant> {
        let limit = MaxCandidateAddresses::new(VarInt::from(8u8)).unwrap();
        let mut state = YukariState::new(YukariArgs::client(
            limit,
            ProbeQuotaConfig::standard(),
            AddressFilterPolicy::default(),
        ));
        state.finish_negotiation(
            Role::Client,
            NegotiationState::Enabled {
                max_candidate_addresses: limit,
            },
            TestInstant::ZERO,
        );
        struct DummyLink;
        commit_client_pair_started_prechecked(
            &mut state,
            PathId::new(1),
            PairAddresses::V4 {
                entity: "198.51.100.10:443".parse().unwrap(),
                client: "203.0.113.5:5000".parse().unwrap(),
            },
            LinkId::new::<DummyLink>((), (), &BindingId::new()),
            Reachability::Open,
            VarInt::from(1u8),
            PrecheckedClientPair {
                quota_bytes: 512,
                link_prepayment: 512,
                now: TestInstant::ZERO,
            },
            |at, by| Some(at + by),
        );
        state
    }

    #[test]
    fn crossed_withdrawal_wakes_selection_after_local_abandonment() {
        use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;

        let mut state = paired();
        let id = PathId::new(1);
        let path = state.client_path(id).unwrap();
        let blocked = |s: &YukariState<TestInstant>| {
            s.client()
                .unwrap()
                .pairing
                .is_withdrawn_blocked(path.entity(), VarInt::from(1u8))
        };
        state.on_local_path_abandoned(id, PATH_UNSTABLE_OR_POOR, TestInstant(10));
        let first = path.snapshot().abandoned;
        assert!(matches!(first, Some(PathAbandonment::Local { .. })));
        assert!(!blocked(&state));
        let task = Arc::new(Task::default());
        let mut wait = state.observer_changed();
        assert!(poll(&mut wait, &task).is_pending());

        state.on_path_abandoned(id, CANDIDATE_ADDRESS_WITHDRAWN, TestInstant(20));
        assert!(blocked(&state));
        assert_eq!(path.snapshot().abandoned, first);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut wait, &task).is_ready());
    }

    #[test]
    fn slow_and_cancelled_observers_do_not_consume_each_others_results() {
        let mut state = paired();
        let id = PathId::new(1);
        let early = state.client_path(id).unwrap();
        let mut cancelled = early.observe().changed.unwrap();
        let mut slow = early.observe().changed.unwrap();
        let mut fast = early.observe().changed.unwrap();
        let shared = Arc::new(Task::default());
        let other = Arc::new(Task::default());
        assert!(poll(&mut cancelled, &shared).is_pending());
        assert!(poll(&mut slow, &shared).is_pending());
        assert!(poll(&mut fast, &other).is_pending());
        drop(cancelled);

        state.on_path_validated(id, TestInstant(10));
        assert_eq!(shared.0.load(Ordering::Relaxed), 1);
        assert_eq!(other.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut fast, &other).is_ready());
        let late = state.client_path(id).unwrap();
        let observed = late.observe();
        assert_eq!(observed.snapshot.validated_at, Some(TestInstant(10)));
        let mut next = observed.changed.unwrap();
        state.record_client_pair_started(id, "198.51.100.99:443".parse().unwrap());
        state.on_path_validated(id, TestInstant(11));
        assert!(poll(&mut next, &other).is_pending());
        state.on_path_abandoned(id, CANDIDATE_ADDRESS_WITHDRAWN, TestInstant(20));
        state.on_local_path_abandoned(id, CANDIDATE_ADDRESS_WITHDRAWN, TestInstant(21));
        assert_eq!(other.0.load(Ordering::Relaxed), 2);
        assert!(poll(&mut next, &other).is_ready());
        state.on_path_retired(id, TestInstant(30));
        assert!(state.client_path(id).is_none());

        drop(state);

        assert!(poll(&mut slow, &shared).is_ready());
        assert_eq!(early.path_id(), id);
        assert_eq!(
            early.entity(),
            "198.51.100.10:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(early.snapshot(), late.snapshot());
        assert_eq!(
            early.snapshot(),
            PairedPathSnapshot {
                validated_at: Some(TestInstant(10)),
                abandoned: Some(PathAbandonment::Peer {
                    at: TestInstant(20),
                    error: CANDIDATE_ADDRESS_WITHDRAWN,
                }),
                end: Some(PairedPathEnd::Retired {
                    at: TestInstant(30)
                }),
            }
        );
        assert!(late.observe().changed.is_none());
    }

    #[test]
    fn closing_preserves_validation_failure_and_does_not_invent_a_drop_time() {
        let id = PathId::new(1);
        let mut state = paired();
        let failure = PathAbandonment::ValidationFailed {
            at: TestInstant(3),
            outcome: PathValidationOutcome::MinimumUnsupported,
        };
        state.on_path_validation_failed(id, failure);
        let path = state.client_path(id).unwrap();
        let mut wait = path.observe().changed.unwrap();
        state.close_observers(|| Some(TestInstant(5)));
        state.on_path_retired(id, TestInstant(6));
        drop(state);
        assert!(poll(&mut wait, &Arc::new(Task::default())).is_ready());
        assert_eq!(path.snapshot().abandoned, Some(failure));
        assert_eq!(
            path.snapshot().end,
            Some(PairedPathEnd::ConnectionClosed {
                at: Some(TestInstant(5))
            })
        );

        let state = paired();
        let path = state.client_path(id).unwrap();
        let mut wait = path.observe().changed.unwrap();
        let task = Arc::new(Task::default());
        assert!(poll(&mut wait, &task).is_pending());
        drop(state);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            path.snapshot().end,
            Some(PairedPathEnd::ConnectionClosed { at: None })
        );
    }

    #[test]
    fn unpaired_paths_never_gain_records_and_unobserved_records_retire() {
        let mut state = paired();
        let unpaired = PathId::new(2);
        assert!(state.client_path(PathId::ZERO).is_none());
        state.on_path_validated(unpaired, TestInstant(1));
        state.on_local_path_abandoned(unpaired, CANDIDATE_ADDRESS_WITHDRAWN, TestInstant(2));
        assert!(state.client_path(unpaired).is_none());
        let id = PathId::new(1);
        let weak = Arc::downgrade(&state.client_path(id).unwrap().record);
        state.on_path_entry_ended(id, TestInstant(3));
        assert!(weak.upgrade().is_none());
        assert!(state.client_path(id).is_none());
    }

    #[test]
    fn all_paths_close_before_the_first_panicking_task_runs() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        struct Check {
            path: PairedPath<TestInstant>,
            committed: Arc<AtomicUsize>,
        }
        impl Wake for Check {
            fn wake(self: Arc<Self>) {
                assert!(matches!(
                    self.path.snapshot().end,
                    Some(PairedPathEnd::ConnectionClosed { .. })
                ));
                self.committed.fetch_add(1, Ordering::Relaxed);
                panic!("first path");
            }
        }

        for explicit in [false, true] {
            let mut state = paired();
            let a = state.client_path(PathId::new(1)).unwrap();
            state.record_client_pair_started(PathId::new(2), a.entity());
            let b = state.client_path(PathId::new(2)).unwrap();
            let mut first = a.observe().changed.unwrap();
            let mut second = b.observe().changed.unwrap();
            let mut connection = state.observer_changed();
            let committed = Arc::new(AtomicUsize::new(0));
            let task = Waker::from(Arc::new(Check {
                path: b.clone(),
                committed: committed.clone(),
            }));
            assert!(
                Pin::new(&mut first)
                    .poll(&mut Context::from_waker(&task))
                    .is_pending()
            );
            let paths = Arc::new(Task::default());
            let changes = Arc::new(Task::default());
            assert!(poll(&mut second, &paths).is_pending());
            assert!(poll(&mut connection, &changes).is_pending());
            let at = explicit.then_some(TestInstant(7));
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
                    Some(&"first path")
                );
            } else {
                result.expect("teardown isolates observer panics");
            }
            for path in [a, b] {
                assert_eq!(
                    path.snapshot().end,
                    Some(PairedPathEnd::ConnectionClosed { at })
                );
            }
            assert_eq!(paths.0.load(Ordering::Relaxed), 1);
            assert_eq!(changes.0.load(Ordering::Relaxed), 1);
            assert!(poll(&mut second, &paths).is_ready());
            assert!(poll(&mut connection, &changes).is_ready());
        }
    }
}
