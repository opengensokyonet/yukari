//! One independent task registration per observation.

use core::{
    mem,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, Mutex, PoisonError, Weak},
};

use super::{DeferredWakes, YukariState};

enum State {
    Waiting(Option<Waker>),
    Finished,
}

struct Slot {
    state: Mutex<State>,
    delivery: DeferredWakes,
}

impl Slot {
    fn finish(&self) -> Option<Waker> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match mem::replace(&mut *state, State::Finished) {
            State::Waiting(task) => task,
            State::Finished => None,
        }
    }
}

/// One notification that Yukari state may have changed since subscription.
///
/// This does not consume events or keep the connection alive. Once notified,
/// borrow the connection again to check its status. A notification before
/// the first poll makes that poll ready. Polling with another task replaces
/// the previous registration. Dropping this future releases its task unless
/// a concurrent notification has already taken the task to wake it.
///
/// Poll outside the connection loan. Driver reactions and application
/// operations deliver notifications after this connection is released.
#[must_use = "dropping the future cancels this observation"]
pub struct ObserverChanged {
    slot: Arc<Slot>,
}

impl Future for ObserverChanged {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Waker callbacks (including clone and drop) can run host code.
        // Hold the slot lock only while transferring ownership.
        let next = cx.waker().clone();
        let (poll, release) = {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match &mut *state {
                State::Finished => (Poll::Ready(()), Some(next)),
                State::Waiting(task) => (Poll::Pending, task.replace(next)),
            }
        };
        if let Some(task) = release {
            self.slot.delivery.release(task);
        }
        poll
    }
}

impl Drop for ObserverChanged {
    fn drop(&mut self) {
        // A notifier might already hold a temporary strong reference.
        if let Some(task) = self.slot.finish()
            && let Err(payload) =
                catch_unwind(AssertUnwindSafe(|| self.slot.delivery.release(task)))
        {
            discard(payload);
        }
    }
}

// Each transition belongs to one connection. Its probes, paths and root
// finish their slots before the first notification is submitted, even in a
// detached tree where DeferredWakes can deliver synchronously.
#[derive(Default)]
pub(crate) struct ObserverWakes {
    delivery: Option<DeferredWakes>,
    tasks: Vec<Waker>,
    teardown: bool,
}

impl ObserverWakes {
    pub(super) fn teardown() -> Self {
        Self {
            teardown: true,
            delivery: None,
            tasks: Vec::new(),
        }
    }

    fn push(&mut self, delivery: &DeferredWakes, task: Waker) {
        self.delivery.get_or_insert_with(|| delivery.clone());
        self.tasks.push(task);
    }
}

// Secondary panic payloads can themselves panic on drop.
fn discard(payload: Box<dyn core::any::Any + Send>) {
    if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
        mem::forget(nested);
    }
}

impl Drop for ObserverWakes {
    fn drop(&mut self) {
        let Some(delivery) = &self.delivery else {
            return;
        };
        let propagate = !self.teardown && !std::thread::panicking();
        let mut first = None;
        for task in self.tasks.drain(..) {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| delivery.wake(task))) {
                if propagate && first.is_none() {
                    first = Some(payload);
                } else {
                    discard(payload);
                }
            }
        }
        if let Some(payload) = first {
            resume_unwind(payload);
        }
    }
}

#[derive(Default)]
pub(super) struct Observations(Vec<Weak<Slot>>);

impl Observations {
    pub(super) fn subscribe(&mut self, delivery: &DeferredWakes) -> ObserverChanged {
        self.0.retain(|slot| slot.strong_count() != 0);
        let slot = Arc::new(Slot {
            state: Mutex::new(State::Waiting(None)),
            delivery: delivery.clone(),
        });
        self.0.push(Arc::downgrade(&slot));
        ObserverChanged { slot }
    }

    pub(super) fn finish_into(&mut self, wakes: &mut ObserverWakes) {
        for weak in self.0.drain(..) {
            if let Some(slot) = weak.upgrade()
                && let Some(task) = slot.finish()
            {
                wakes.push(&slot.delivery, task);
            }
        }
    }
}

impl<I> YukariState<I> {
    pub(crate) fn observer_changed(&mut self) -> ObserverChanged {
        let delivery = self.delivery.as_ref().expect("connection node started");
        self.observations.subscribe(delivery)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        YukariArgs, policy::AddressFilterPolicy, quota::ProbeQuotaConfig, test_support::TestInstant,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
    };

    #[derive(Default)]
    struct Task(AtomicUsize);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn state() -> YukariState<TestInstant> {
        YukariState::new(YukariArgs::entity(
            ProbeQuotaConfig::standard(),
            AddressFilterPolicy::default(),
        ))
    }

    fn poll(wait: &mut ObserverChanged, waker: &Waker) -> Poll<()> {
        Pin::new(wait).poll(&mut Context::from_waker(waker))
    }

    #[test]
    fn observer_reenters_only_after_the_state_lock_is_released() {
        struct Reenter {
            state: Mutex<YukariState<TestInstant>>,
            calls: AtomicUsize,
        }

        impl Wake for Reenter {
            fn wake(self: Arc<Self>) {
                let mut state = self
                    .state
                    .try_lock()
                    .expect("observer reentered under lock");
                let _next = state.observer_changed();
                self.calls.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut state = state();
        let mut wait = state.observer_changed();
        let delivery = state.delivery().clone();
        let task = Arc::new(Reenter {
            state: Mutex::new(state),
            calls: AtomicUsize::new(0),
        });
        assert!(poll(&mut wait, &Waker::from(task.clone())).is_pending());
        delivery.with_loan(|| {
            let mut state = task.state.lock().unwrap();
            state.wake_observers();
            assert_eq!(task.calls.load(Ordering::Relaxed), 0);
        });
        assert_eq!(task.calls.load(Ordering::Relaxed), 1);
        assert!(poll(&mut wait, Waker::noop()).is_ready());
    }

    #[test]
    fn unwinding_a_loan_releases_committed_wakes_and_clears_the_scope() {
        let mut state = state();
        let task = Arc::new(Task::default());
        let waker = Waker::from(task.clone());
        let mut wait = state.observer_changed();
        assert!(poll(&mut wait, &waker).is_pending());

        let delivery = state.delivery().clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            delivery.with_loan(|| {
                state.wake_observers();
                assert_eq!(task.0.load(Ordering::Relaxed), 0);
                panic!("loan");
            });
        }));
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"loan"));
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut wait, &waker).is_ready());

        let mut next = state.observer_changed();
        assert!(poll(&mut next, &waker).is_pending());
        state.wake_observers();
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn notification_before_poll_is_retained_only_for_current_subscribers() {
        let mut state = state();
        let mut earlier = state.observer_changed();
        state.wake_observers();
        let mut later = state.observer_changed();
        assert!(poll(&mut earlier, Waker::noop()).is_ready());
        assert!(poll(&mut later, Waker::noop()).is_pending());
        drop(state);
        assert!(poll(&mut later, Waker::noop()).is_ready());
    }

    #[test]
    fn replacement_and_cancellation_release_the_task_without_an_event() {
        let mut state = state();
        let mut wait = state.observer_changed();
        let register = |wait: &mut ObserverChanged| {
            let task = Arc::new(Task::default());
            let weak = Arc::downgrade(&task);
            assert!(poll(wait, &Waker::from(task)).is_pending());
            assert!(weak.upgrade().is_some());
            weak
        };
        let old = register(&mut wait);
        let current = register(&mut wait);
        assert!(old.upgrade().is_none());
        drop(wait);
        assert!(current.upgrade().is_none());
        let _live = state.observer_changed();
        assert_eq!(state.observations.0.len(), 1);
        state.wake_observers();
        assert!(state.observations.0.is_empty());
    }

    #[test]
    fn cancellation_defers_the_last_task_release_until_the_outer_loan_ends() {
        let mut state = state();
        let delivery = state.delivery().clone();
        let mut wait = state.observer_changed();
        let task = Arc::new(Task::default());
        let weak = Arc::downgrade(&task);
        assert!(poll(&mut wait, &Waker::from(task)).is_pending());

        delivery.with_loan(|| {
            delivery.with_loan(|| drop(wait));
            state.wake_observers();
            assert_eq!(weak.upgrade().unwrap().0.load(Ordering::Relaxed), 0);
        });
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn cancelling_one_wait_on_the_same_task_leaves_the_other_registered() {
        let mut state = state();
        let mut a = state.observer_changed();
        let mut b = state.observer_changed();
        let task = Arc::new(Task::default());
        let waker = Waker::from(Arc::clone(&task));
        assert!(poll(&mut a, &waker).is_pending());
        assert!(poll(&mut b, &waker).is_pending());
        drop(a);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        state.wake_observers();
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut b, &waker).is_ready());
    }

    #[test]
    fn cancellation_beats_a_notifier_that_has_only_upgraded_the_slot() {
        let mut state = state();
        let mut wait = state.observer_changed();
        let task = Arc::new(Task::default());
        let weak = Arc::downgrade(&task);
        assert!(poll(&mut wait, &Waker::from(task)).is_pending());

        // Pause notification between upgrading the weak reference and
        // taking the task. Cancellation must release it even in that gap.
        let notifying = state.observations.0.pop().unwrap().upgrade().unwrap();
        drop(wait);
        assert!(weak.upgrade().is_none());
        assert!(notifying.finish().is_none());
    }

    #[test]
    fn host_callbacks_run_outside_the_slot_lock() {
        struct Check {
            slot: Weak<Slot>,
            unlocked: Arc<AtomicUsize>,
        }

        impl Check {
            fn record(&self) {
                if self.slot.upgrade().unwrap().state.try_lock().is_ok() {
                    self.unlocked.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        impl Wake for Check {
            fn wake(self: Arc<Self>) {
                self.record();
            }
        }

        impl Drop for Check {
            fn drop(&mut self) {
                self.record();
            }
        }

        let mut state = state();
        let unlocked = Arc::new(AtomicUsize::new(0));
        let register = |wait: &mut ObserverChanged| {
            let task = Arc::new(Check {
                slot: Arc::downgrade(&wait.slot),
                unlocked: Arc::clone(&unlocked),
            });
            assert!(poll(wait, &Waker::from(task)).is_pending());
        };
        let mut cancelled = state.observer_changed();
        register(&mut cancelled);
        register(&mut cancelled);
        drop(cancelled);
        let mut notified = state.observer_changed();
        register(&mut notified);
        state.wake_observers();
        assert!(poll(&mut notified, Waker::noop()).is_ready());
        // Replacement, cancellation, wake, and drop of the notified task.
        assert_eq!(unlocked.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn dropping_state_wakes_the_replacement_and_completes_an_unpolled_wait() {
        let mut state = state();
        let mut wait = state.observer_changed();
        let mut unpolled = state.observer_changed();
        let old = Arc::new(Task::default());
        let new = Arc::new(Task::default());
        assert!(poll(&mut wait, &Waker::from(Arc::clone(&old))).is_pending());
        assert!(poll(&mut wait, &Waker::from(Arc::clone(&new))).is_pending());
        drop(state);
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert_eq!(new.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut wait, Waker::noop()).is_ready());
        assert!(poll(&mut unpolled, Waker::noop()).is_ready());
    }

    #[test]
    fn a_panicking_payload_drop_does_not_mask_the_first_panic_or_lose_a_wake() {
        struct Payload(Arc<AtomicUsize>);
        impl Drop for Payload {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
                panic!("payload drop");
            }
        }
        struct Throws(Arc<AtomicUsize>);
        impl Wake for Throws {
            fn wake(self: Arc<Self>) {
                std::panic::panic_any(Payload(Arc::clone(&self.0)));
            }
        }
        struct First;
        impl Wake for First {
            fn wake(self: Arc<Self>) {
                panic!("first wake");
            }
        }

        for unwinding in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let last = Arc::new(Task::default());
            let mut state = state();
            let mut first = state.observer_changed();
            let mut second = state.observer_changed();
            let mut third = state.observer_changed();
            let ordinary = Waker::from(Arc::new(First));
            let throwing = Waker::from(Arc::new(Throws(Arc::clone(&drops))));
            // During an existing unwind, even the first payload must be
            // disposed of under protection.
            let (a, b) = if unwinding {
                (&throwing, &ordinary)
            } else {
                (&ordinary, &throwing)
            };
            assert!(poll(&mut first, a).is_pending());
            assert!(poll(&mut second, b).is_pending());
            assert!(poll(&mut third, &Waker::from(Arc::clone(&last))).is_pending());
            let result = catch_unwind(AssertUnwindSafe(|| {
                let mut wakes = ObserverWakes::default();
                state.collect_observers(&mut wakes);
                if unwinding {
                    panic!("caller");
                }
            }));
            let expected = if unwinding { "caller" } else { "first wake" };
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&expected));
            assert_eq!(drops.load(Ordering::Relaxed), 1);
            assert_eq!(last.0.load(Ordering::Relaxed), 1);
            for wait in [&mut first, &mut second, &mut third] {
                assert!(poll(wait, Waker::noop()).is_ready());
            }
        }
    }

    #[test]
    fn dropping_state_during_tls_teardown_still_wakes_cross_thread_observer() {
        use std::cell::RefCell;
        use std::sync::mpsc;

        thread_local! {
            static HELD_STATE: RefCell<Option<YukariState<TestInstant>>> = const { RefCell::new(None) };
        }

        let task = Arc::new(Task::default());
        let waker = Waker::from(Arc::clone(&task));
        let (tx, rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        let worker = std::thread::spawn(move || {
            let mut held = state();
            let observed = held.observer_changed();
            HELD_STATE.with(|slot| {
                *slot.borrow_mut() = Some(held);
            });
            tx.send(observed).unwrap();
            done_rx.recv().unwrap();
        });

        let mut observed = rx.recv().unwrap();
        assert!(poll(&mut observed, &waker).is_pending());
        done_tx.send(()).unwrap();
        worker
            .join()
            .expect("thread exit must deliver the pending notification");
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(poll(&mut observed, Waker::noop()).is_ready());
    }
}
