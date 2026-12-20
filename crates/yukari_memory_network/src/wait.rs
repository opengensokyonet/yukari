//! Waiting for the network to change or its clock to reach the next event.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use std::sync::Arc;

use nitori_clock::MonotonicClock;

use crate::network::{Shared, State, Watch};

/// What a look at the network found. While waiting, the next hop or
/// mapping expiry may change the result even without another operation.
pub(crate) enum Step<T> {
    Ready(T),
    Wait(Option<Duration>),
}

pub(crate) struct Wait<C: MonotonicClock> {
    watch: Watch<C>,
    sleeping: Option<(Duration, Pin<Box<C::Sleep>>)>,
}

impl<C: MonotonicClock> Wait<C> {
    pub(crate) fn new() -> Self {
        Self {
            watch: Watch::new(),
            sleeping: None,
        }
    }

    /// Only the synchronous check runs under the network lock. In particular
    /// the clock's sleep is created, polled and dropped outside the lock.
    pub(crate) fn poll<T, E>(
        &mut self,
        shared: &Arc<Shared<C>>,
        cx: &mut Context<'_>,
        mut check: impl FnMut(&mut State) -> Result<Step<T>, E>,
    ) -> Poll<Result<T, E>> {
        loop {
            let mut due = None;
            let result: Poll<Result<T, E>> =
                self.watch.poll(shared, cx, |state| match check(state)? {
                    Step::Ready(value) => Poll::Ready(Ok(value)),
                    Step::Wait(until) => {
                        due = until;
                        Poll::Pending
                    }
                });
            if result.is_ready() {
                self.sleeping = None;
                return result;
            }
            if self.poll_until(shared, due, cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    /// Ready once the network's clock has reached `due`, counted from when
    /// the network was made; pending for good when there is no `due`, or
    /// the clock cannot reach it. Ready, it holds no sleep any more.
    fn poll_until(
        &mut self,
        shared: &Shared<C>,
        due: Option<Duration>,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let at = due.and_then(|due| {
            shared
                .clock
                .checked_add(shared.start, due)
                .map(|at| (due, at))
        });
        let Some((due, at)) = at else {
            self.sleeping = None;
            return Poll::Pending;
        };
        if self.sleeping.as_ref().is_none_or(|(held, _)| *held != due) {
            self.sleeping = Some((due, Box::pin(shared.clock.sleep_until(at))));
        }
        // invariant: set just above
        let (_, sleep) = self.sleeping.as_mut().expect("a sleep");
        if sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.sleeping = None;
        Poll::Ready(())
    }
}
