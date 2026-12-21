//! Retained results for a client's accepted additional-path pairing.

use core::{mem, net::SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use sakuya_connection::v1::path_validation::PathValidationOutcome;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{ClientMechanismState, ObserverChanged, YukariState, observation::Observations};

/// Why and when a paired logical path was first abandoned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientPathAbandonment<I> {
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
pub enum ClientPathEnd<I> {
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
pub struct ClientPathSnapshot<I> {
    /// First full validation, retained even after abandonment.
    pub validated_at: Option<I>,
    /// First abandonment, retained even after retirement.
    pub abandoned: Option<ClientPathAbandonment<I>>,
    /// Once present, no further facts can be added.
    pub end: Option<ClientPathEnd<I>>,
}

/// A snapshot and an independent subscription made in the same operation.
pub struct ClientPathObservation<I> {
    /// Facts already recorded.
    pub snapshot: ClientPathSnapshot<I>,
    /// Wait for a new fact and observe again. Absent after the record ends.
    pub changed: Option<ObserverChanged>,
}

struct Record<I> {
    snapshot: ClientPathSnapshot<I>,
    observers: Observations,
}

/// Read-only results for a client's additional logical path. Clones observe
/// the same facts without consuming events or keeping the connection alive.
#[derive(Clone)]
pub struct ClientPath<I> {
    path_id: PathId,
    entity: SocketAddr,
    record: Arc<Mutex<Record<I>>>,
}

impl<I> core::fmt::Debug for ClientPath<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientPath")
            .field("path_id", &self.path_id)
            .field("entity", &self.entity)
            .finish_non_exhaustive()
    }
}

impl<I> ClientPath<I> {
    fn new(path_id: PathId, entity: SocketAddr) -> Self {
        Self {
            path_id,
            entity,
            record: Arc::new(Mutex::new(Record {
                snapshot: ClientPathSnapshot {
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
    pub fn snapshot(&self) -> ClientPathSnapshot<I>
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
    pub fn observe(&self) -> ClientPathObservation<I>
    where
        I: Copy,
    {
        let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
        let snapshot = record.snapshot;
        ClientPathObservation {
            snapshot,
            changed: snapshot.end.is_none().then(|| record.observers.subscribe()),
        }
    }

    fn update(&self, change: impl FnOnce(&mut ClientPathSnapshot<I>) -> bool) -> bool {
        let mut observers = {
            let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
            if record.snapshot.end.is_some() || !change(&mut record.snapshot) {
                return false;
            }
            mem::take(&mut record.observers)
        };
        observers.notify();
        true
    }

    pub(super) fn validate(&self, at: I) -> bool {
        self.update(|snapshot| {
            if snapshot.validated_at.is_some() || snapshot.abandoned.is_some() {
                return false;
            }
            snapshot.validated_at = Some(at);
            true
        })
    }

    pub(super) fn abandon(&self, reason: ClientPathAbandonment<I>) {
        self.update(|snapshot| {
            if snapshot.abandoned.is_some() {
                return false;
            }
            snapshot.abandoned = Some(reason);
            true
        });
    }

    pub(super) fn end(&self, end: ClientPathEnd<I>) {
        self.update(|snapshot| {
            snapshot.end = Some(end);
            true
        });
    }
}

impl<I> Drop for ClientMechanismState<I> {
    fn drop(&mut self) {
        // A dropped driver need not have processed a close reaction.
        for path in self.paths.values() {
            path.end(ClientPathEnd::ConnectionClosed { at: None });
        }
    }
}

impl<I, Local> YukariState<I, Local> {
    pub(crate) fn record_client_pair_started(&mut self, path_id: PathId, entity: SocketAddr) {
        if path_id != PathId::ZERO
            && let Some(client) = self.client_mut()
            && let std::collections::btree_map::Entry::Vacant(entry) = client.paths.entry(path_id)
        {
            entry.insert(ClientPath::new(path_id, entity));
            client.tracked_paths.insert(path_id);
            self.wake_observers();
        }
    }

    pub(crate) fn client_path(&self, path_id: PathId) -> Option<ClientPath<I>>
    where
        I: Copy,
    {
        self.client()?.paths.get(&path_id).cloned()
    }

    pub(crate) fn close_client_paths(&self, at: I)
    where
        I: Copy,
    {
        if let Some(client) = self.client() {
            for path in client.paths.values() {
                path.end(ClientPathEnd::ConnectionClosed { at: Some(at) });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        YukariArgs, negotiation::NegotiationState,
        orchestrator_bridge::commit_client_pair_started_prechecked, policy::AddressFilterPolicy,
        quota::ProbeQuotaConfig, test_support::TestInstant,
    };
    use core::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };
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
        commit_client_pair_started_prechecked(
            &mut state,
            PathId::new(1),
            PairAddresses::V4 {
                entity: "198.51.100.10:443".parse().unwrap(),
                client: "203.0.113.5:5000".parse().unwrap(),
            },
            Reachability::Open,
            VarInt::from(1u8),
            TestInstant::ZERO,
            |at, by| Some(at + by),
        );
        state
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
        assert!(!state.drain_events().is_empty());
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
            ClientPathSnapshot {
                validated_at: Some(TestInstant(10)),
                abandoned: Some(ClientPathAbandonment::Peer {
                    at: TestInstant(20),
                    error: CANDIDATE_ADDRESS_WITHDRAWN,
                }),
                end: Some(ClientPathEnd::Retired {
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
        let failure = ClientPathAbandonment::ValidationFailed {
            at: TestInstant(3),
            outcome: PathValidationOutcome::MinimumUnsupported,
        };
        state.on_path_validation_failed(id, failure);
        let path = state.client_path(id).unwrap();
        let mut wait = path.observe().changed.unwrap();
        state.close_client_paths(TestInstant(5));
        state.on_path_retired(id, TestInstant(6));
        drop(state);
        assert!(poll(&mut wait, &Arc::new(Task::default())).is_ready());
        assert_eq!(path.snapshot().abandoned, Some(failure));
        assert_eq!(
            path.snapshot().end,
            Some(ClientPathEnd::ConnectionClosed {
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
            Some(ClientPathEnd::ConnectionClosed { at: None })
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
}
