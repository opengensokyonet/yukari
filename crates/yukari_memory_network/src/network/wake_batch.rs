//! Delivery of detached notifications after releasing the state lock.

use core::task::Waker;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

#[derive(Default)]
pub(crate) struct WakeBatch(pub(crate) Vec<Waker>);

impl WakeBatch {
    /// Normal completion propagates the first failure after the last wake.
    pub(crate) fn wake(mut self) {
        if !std::thread::panicking() {
            self.deliver(true);
        }
        // During unwind, leave the whole batch to Drop.
    }

    fn deliver(&mut self, propagate: bool) {
        let mut first = None;
        for task in self.0.drain(..) {
            if let Err(payload) = catch_unwind(|| task.wake()) {
                if propagate && first.is_none() {
                    first = Some(payload);
                } else if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                    // A second payload can itself have a panicking destructor.
                    core::mem::forget(nested);
                }
            }
        }
        if let Some(payload) = first {
            resume_unwind(payload);
        }
    }
}

impl Drop for WakeBatch {
    fn drop(&mut self) {
        self.deliver(false);
    }
}
