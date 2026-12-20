//! A registration belongs to one future, even when several use the same waker.

use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Weak};

use nitori_clock::MonotonicClock;

use super::{Shared, State, lock};

#[derive(Default)]
pub(super) struct Watchers {
    waiting: Vec<(Arc<()>, Waker)>,
    notifications: Vec<Waker>,
}

impl Watchers {
    fn remove(&mut self, key: &Arc<()>) -> Option<Waker> {
        let index = self
            .waiting
            .iter()
            .position(|(id, _)| Arc::ptr_eq(id, key))?;
        Some(self.waiting.remove(index).1)
    }

    pub(super) fn notify(&mut self) {
        // An advance may happen just before the operation registers a new
        // wait. Detach the old wakers now, without waking or dropping them.
        self.notifications
            .extend(self.waiting.drain(..).map(|(_, waker)| waker));
    }

    pub(super) fn take_notifications(&mut self) -> Vec<Waker> {
        core::mem::take(&mut self.notifications)
    }
}

pub(crate) struct Watch<C: MonotonicClock> {
    registration: Option<Registration<C>>,
}

struct Registration<C: MonotonicClock> {
    shared: Weak<Shared<C>>,
    key: Arc<()>,
}

impl<C: MonotonicClock> Watch<C> {
    pub(crate) fn new() -> Self {
        Self { registration: None }
    }

    /// Test readiness and register atomically. User wakers may run arbitrary
    /// code even when cloned or dropped, so do both outside the lock.
    pub(crate) fn poll<T>(
        &mut self,
        shared: &Arc<Shared<C>>,
        cx: &Context<'_>,
        check: impl FnOnce(&mut State) -> Poll<T>,
    ) -> Poll<T> {
        let mut fresh = Some(cx.waker().clone());
        let mut retired = None;
        let poll = shared.with(|state| {
            if let Some(registration) = &self.registration {
                retired = state.watchers.remove(&registration.key);
            }
            match check(state) {
                Poll::Ready(output) => {
                    self.registration = None;
                    Poll::Ready(output)
                }
                Poll::Pending => {
                    let registration = self.registration.get_or_insert_with(|| Registration {
                        shared: Arc::downgrade(shared),
                        key: Arc::new(()),
                    });
                    // The operation is called once, so this is the only take.
                    let waker = fresh.take().expect("the waker of this poll");
                    state
                        .watchers
                        .waiting
                        .push((registration.key.clone(), waker));
                    Poll::Pending
                }
            }
        });
        drop((retired, fresh));
        poll
    }
}

impl<C: MonotonicClock> Drop for Watch<C> {
    fn drop(&mut self) {
        if let Some(registration) = &self.registration
            && let Some(shared) = registration.shared.upgrade()
        {
            // Cancellation does not advance simulated time.
            let retired = lock(&shared.state).watchers.remove(&registration.key);
            drop(retired);
        }
    }
}
