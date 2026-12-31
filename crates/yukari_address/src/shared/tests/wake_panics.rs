use super::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    sync::atomic::{AtomicUsize, Ordering},
    task::Wake,
};

// The table drains a HashMap. Count actual deliveries instead of assuming
// any particular waiter goes first.
#[derive(Default)]
struct Throws(AtomicUsize);

impl Wake for Throws {
    fn wake(self: Arc<Self>) {
        panic_any(self.0.fetch_add(1, Ordering::Relaxed));
    }
}

#[test]
fn network_change_wakes_every_waiter_before_resuming_the_first_panic() {
    let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
    let task = Arc::new(Throws::default());
    let waker = Waker::from(task.clone());
    let mut waits = [reader.wait_network_change(0), reader.wait_network_change(0)];
    for wait in &mut waits {
        assert!(poll_once(core::pin::Pin::new(wait), &waker).is_pending());
    }

    let panic = catch_unwind(AssertUnwindSafe(|| writer.notify_network_change())).unwrap_err();
    assert_eq!(panic.downcast_ref::<usize>(), Some(&0));
    assert_eq!(task.0.load(Ordering::Relaxed), 2);
    for wait in &mut waits {
        assert_eq!(
            poll_once(core::pin::Pin::new(wait), Waker::noop()),
            Poll::Ready(Some(1))
        );
    }
}

#[test]
fn last_writer_drop_isolates_wakes_even_during_unwind() {
    for unwind in [false, true] {
        let SharedAddressTable { writer, reader } = shared_address_table::<TestLink>();
        let task = Arc::new(Throws::default());
        let waker = Waker::from(task.clone());
        let mut first = pin!(reader.wait_network_change(0));
        let mut second = pin!(reader.wait_network_change(0));
        assert!(poll_once(first.as_mut(), &waker).is_pending());
        assert!(poll_once(second.as_mut(), &waker).is_pending());

        let result = catch_unwind(AssertUnwindSafe(move || {
            let _writer = writer;
            if unwind {
                panic!("caller");
            }
        }));
        if unwind {
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"caller"));
        } else {
            result.unwrap();
        }
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
        assert_eq!(poll_once(first, Waker::noop()), Poll::Ready(None));
        assert_eq!(poll_once(second, Waker::noop()), Poll::Ready(None));
    }
}
