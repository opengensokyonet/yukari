//! Waiting for a moment of the network's clock.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use nitori_clock::MonotonicClock;

use crate::network::Shared;

/// A sleep on the network's clock that a future of a link or a source keeps
/// between its polls.
pub(crate) struct DueSleep<C: MonotonicClock> {
    sleeping: Option<(Duration, Pin<Box<C::Sleep>>)>,
}

impl<C: MonotonicClock> DueSleep<C> {
    pub(crate) fn new() -> Self {
        Self { sleeping: None }
    }

    /// Ready once the network's clock has reached `due`, counted from when
    /// the network was made; pending for good when there is no `due`, or
    /// the clock cannot reach it. Ready, it holds no sleep any more.
    pub(crate) fn poll_until(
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
