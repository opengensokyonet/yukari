//! A wake or the last drop of a waker may itself access the same network.

use std::{
    pin::{Pin, pin},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use yukari_address::{ExternalAddressChange, ExternalAddressSource};

use super::{BindingShared, LinkShared, SocketLink, SocketLinkBinding, lock};
use crate::{Attachment, Impairment, IpVersion, Network, RealmAddress, Socket};

struct Lab {
    net: Network<TokioClock>,
    binding: SocketLinkBinding<TokioClock>,
    link: SocketLink<TokioClock>,
    peer: Socket<TokioClock>,
}

impl Lab {
    async fn new() -> Self {
        let net = Network::new(TokioClock, 1);
        let realm = net.add_realm(IpVersion::V4);
        let bind = |ip: &str| {
            let host = net.add_host();
            let address = RealmAddress {
                realm,
                ip: ip.parse().unwrap(),
            };
            net.add_host_address(host, address).unwrap();
            net.bind(host, address, 1000).unwrap()
        };
        let binding = bind("198.51.100.1").into_link_binding();
        let peer = bind("198.51.100.2");
        let link = binding.connect(peer.local_addr()).await.unwrap();
        Self {
            net,
            binding,
            link,
            peer,
        }
    }

    fn send(&self) {
        self.peer.send_to(b"x", self.link.id().local).unwrap();
    }

    fn delay_send(&self, delay: Duration) {
        let attachment = Attachment::Host {
            host: self.peer.host(),
            realm: self.peer.realm(),
        };
        self.net
            .set_impairment(
                attachment,
                Impairment {
                    delay,
                    ..Impairment::default()
                },
            )
            .unwrap();
        self.send();
    }

    fn probe(&self) -> (Waker, Arc<Events>, Weak<Probe>) {
        let binding = self.binding.shared();
        let link = lock(&binding.state).links[&self.peer.local_addr()].clone();
        let events = Arc::<Events>::default();
        let probe = Arc::new(Probe {
            binding: Arc::downgrade(&binding),
            link,
            events: events.clone(),
        });
        let weak = Arc::downgrade(&probe);
        (Waker::from(probe), events, weak)
    }

    fn check_replacement_and_cancel(&self, future: impl Future) {
        let mut future = Box::pin(future);
        let (first, old, old_weak) = self.probe();
        let (second, new, new_weak) = self.probe();
        assert!(poll(future.as_mut(), &first).is_pending());
        drop(first);
        assert!(old_weak.upgrade().is_some());
        assert!(poll(future.as_mut(), &second).is_pending());
        assert!(old_weak.upgrade().is_none(), "old waker retained");
        old.check(0);
        drop(second);
        assert!(new_weak.upgrade().is_some());
        drop(future);
        assert!(new_weak.upgrade().is_none(), "cancelled wait retained");
        new.check(0);
    }
}

#[derive(Default)]
struct Events {
    locked: AtomicBool,
    wakes: AtomicUsize,
}

impl Events {
    fn check(&self, wakes: usize) {
        assert!(!self.locked.load(Ordering::SeqCst), "callback under a lock");
        assert_eq!(self.wakes.load(Ordering::SeqCst), wakes);
    }
}

struct Probe {
    binding: Weak<BindingShared<TokioClock>>,
    link: Weak<LinkShared>,
    events: Arc<Events>,
}

impl Probe {
    fn check_locks(&self) {
        let (Some(binding), Some(link)) = (self.binding.upgrade(), self.link.upgrade()) else {
            return;
        };
        // Never block even when the implementation calls us under a lock.
        if !binding.socket.network().is_unlocked()
            || binding.state.try_lock().is_err()
            || link.queue.try_lock().is_err()
        {
            self.events.locked.store(true, Ordering::SeqCst);
        }
    }
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.check_locks();
        self.events.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.check_locks();
    }
}

fn poll<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

#[tokio::test(start_paused = true)]
async fn last_binding_drop_releases_backlog_and_preserves_delivered_links() {
    let Lab {
        net,
        binding,
        link,
        peer,
    } = Lab::new().await;
    let local = link.id().local;
    let another = |port| {
        net.bind(
            peer.host(),
            RealmAddress {
                realm: peer.realm(),
                ip: peer.local_addr().ip(),
            },
            port,
        )
        .unwrap()
    };
    let accepted_peer = another(1001);
    let waiting_peer = another(1002);
    let shared = binding.shared();
    let last = binding.clone();
    drop(binding);

    accepted_peer.send_to(b"accepted", local).unwrap();
    let Poll::Ready(Ok(accepted)) = poll(pin!(last.accept()), Waker::noop()) else {
        panic!("remaining clone must accept");
    };
    waiting_peer.send_to(b"queued", local).unwrap();
    assert!(poll(pin!(link.recv()), Waker::noop()).is_pending());
    let queued = lock(&shared.state).links[&waiting_peer.local_addr()].clone();
    assert!(queued.upgrade().is_some());

    drop(last);
    assert!(queued.upgrade().is_none());
    assert!(lock(&shared.state).unaccepted.is_empty());

    let receive = |link: &SocketLink<TokioClock>| {
        let Poll::Ready(Ok(datagram)) = poll(pin!(link.recv()), Waker::noop()) else {
            panic!("expected immediate delivery on the live link");
        };
        datagram.payload()[..].to_vec()
    };
    // Pump both unknown and known traffic with no binding handle left.
    waiting_peer.send_to(b"ignored", local).unwrap();
    peer.send_to(b"connected", local).unwrap();
    assert_eq!(receive(&link), b"connected");
    assert!(lock(&shared.state).unaccepted.is_empty());
    assert!(
        !lock(&shared.state)
            .links
            .contains_key(&waiting_peer.local_addr())
    );
    assert_eq!(receive(&accepted), b"accepted");
    accepted_peer.send_to(b"still live", local).unwrap();
    assert_eq!(receive(&accepted), b"still live");
    accepted
        .send(&[OutgoingDatagram {
            payload: b"reply",
            ecn: EcnMarking::NotEct,
        }])
        .await
        .unwrap();
    assert_eq!(
        &accepted_peer.try_recv_from().unwrap().unwrap().payload[..],
        b"reply"
    );
    assert!(poll(pin!(link.ended()), Waker::noop()).is_pending());

    let beside = link
        .connect_beside(waiting_peer.local_addr())
        .unwrap()
        .await
        .unwrap();
    assert!(poll(pin!(beside.recv()), Waker::noop()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn replacing_and_cancelling_each_wait_releases_its_waker() {
    let lab = Lab::new().await;
    lab.check_replacement_and_cancel(lab.peer.recv_from());
    lab.check_replacement_and_cancel(lab.binding.accept());
    lab.check_replacement_and_cancel(lab.link.recv());
    lab.check_replacement_and_cancel(lab.binding.ended());
    lab.check_replacement_and_cancel(lab.link.ended());

    let mut source = lab
        .binding
        .external_address_source(lab.peer.local_addr())
        .unwrap();
    {
        let (waker, events, weak) = lab.probe();
        let mut first = pin!(source.next_change());
        assert!(matches!(
            poll(first.as_mut(), &waker),
            Poll::Ready(Ok(ExternalAddressChange::Observed { .. }))
        ));
        drop(waker);
        assert!(
            weak.upgrade().is_none(),
            "a ready observation retained its waker"
        );
        events.check(0);
    }
    lab.check_replacement_and_cancel(source.next_change());
}

#[tokio::test(start_paused = true)]
async fn cancelling_one_of_two_waits_with_the_same_waker_leaves_the_other_registered() {
    let lab = Lab::new().await;
    let (waker, events, weak) = lab.probe();
    let mut accept = Box::pin(lab.binding.accept());
    let mut recv = pin!(lab.link.recv());
    assert!(poll(accept.as_mut(), &waker).is_pending());
    assert!(poll(recv.as_mut(), &waker).is_pending());
    drop(accept);
    drop(waker);
    lab.send();
    events.check(1);
    assert!(weak.upgrade().is_none());
    assert!(matches!(
        poll(recv.as_mut(), Waker::noop()),
        Poll::Ready(Ok(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn removing_an_address_wakes_outside_the_locks() {
    let lab = Lab::new().await;
    let (waker, events, _) = lab.probe();
    let mut ended = pin!(lab.binding.ended());
    assert!(poll(ended.as_mut(), &waker).is_pending());
    drop(waker);
    let binding = lab.binding.shared();
    lab.net
        .remove_host_address(
            binding.socket.host(),
            RealmAddress {
                realm: binding.socket.realm(),
                ip: binding.local.ip(),
            },
        )
        .unwrap();
    events.check(1);
    assert!(poll(ended.as_mut(), Waker::noop()).is_ready());
}

#[tokio::test(start_paused = true)]
async fn ending_with_a_hop_due_wakes_after_the_binding_is_unlocked() {
    let lab = Lab::new().await;
    let delay = Duration::from_secs(1);
    lab.delay_send(delay);
    let (waker, events, _) = lab.probe();
    let mut ended = pin!(lab.link.ended());
    assert!(poll(ended.as_mut(), &waker).is_pending());
    drop(waker);
    tokio::time::advance(delay).await;
    events.check(0);
    lab.binding.end();
    events.check(1);
    assert_eq!(lab.net.fates().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn advancing_while_accepting_wakes_only_the_already_registered_wait() {
    let lab = Lab::new().await;
    let delay = Duration::from_secs(1);
    lab.delay_send(delay);
    let (old, old_events, _) = lab.probe();
    let mut ended = pin!(lab.binding.ended());
    assert!(poll(ended.as_mut(), &old).is_pending());
    drop(old);
    tokio::time::advance(delay).await;

    // The due datagram is for an existing link, so accept must still wait.
    let (new, new_events, _) = lab.probe();
    let mut accept = pin!(lab.binding.accept());
    assert!(poll(accept.as_mut(), &new).is_pending());
    drop(new);
    old_events.check(1);
    new_events.check(0);
    lab.binding.end();
    new_events.check(1);
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_last_wait_releases_a_task_that_holds_the_network() {
    struct Task {
        _network: Network<TokioClock>,
    }
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            panic!("cancelling a wait must not wake it");
        }
    }

    let lab = Lab::new().await;
    let network = Arc::downgrade(&lab.net.shared);
    let mut ended = Box::pin(lab.binding.ended());
    let task = Waker::from(Arc::new(Task {
        _network: lab.net.clone(),
    }));
    assert!(poll(ended.as_mut(), &task).is_pending());
    drop((task, lab));
    assert!(network.upgrade().is_some());
    drop(ended);
    assert!(network.upgrade().is_none(), "the network retained the task");
}

struct Panics(&'static str);

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        std::panic::panic_any(self.0);
    }
}

#[tokio::test(start_paused = true)]
async fn send_wakes_remaining_watchers_before_resuming_the_first_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let lab = Lab::new().await;
    let mut first = pin!(lab.link.ended());
    let mut second = pin!(lab.binding.ended());
    let mut recv = pin!(lab.link.recv());
    let (last, events, _) = lab.probe();
    assert!(poll(first.as_mut(), &Waker::from(Arc::new(Panics("first")))).is_pending());
    assert!(poll(second.as_mut(), &Waker::from(Arc::new(Panics("second")))).is_pending());
    assert!(poll(recv.as_mut(), &last).is_pending());

    let panic = catch_unwind(AssertUnwindSafe(|| lab.send())).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"first"));
    events.check(1);
    assert!(matches!(
        poll(recv.as_mut(), Waker::noop()),
        Poll::Ready(Ok(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn dropping_socket_with_a_due_hop_isolates_wakes_even_during_unwind() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    for unwind in [false, true] {
        let lab = Lab::new().await;
        let delay = Duration::from_secs(1);
        lab.delay_send(delay);
        let (last, events, _) = lab.probe();
        let mut first = pin!(lab.binding.ended());
        let mut second = pin!(lab.link.ended());
        assert!(poll(first.as_mut(), &Waker::from(Arc::new(Panics("wake")))).is_pending());
        assert!(poll(second.as_mut(), &last).is_pending());
        tokio::time::advance(delay).await;
        events.check(0);

        let peer = lab.peer;
        let result = catch_unwind(AssertUnwindSafe(move || {
            let _socket = peer;
            if unwind {
                panic!("caller");
            }
        }));
        if unwind {
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"caller"));
        } else {
            result.unwrap();
        }
        events.check(1);
        assert_eq!(lab.net.fates().len(), 1);
    }
}
