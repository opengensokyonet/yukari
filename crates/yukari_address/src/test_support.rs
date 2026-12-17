use core::{
    future::{Future, Pending, pending},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

use sakuya_link::{BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, SendAcceptance};

#[derive(Clone)]
pub(crate) struct TestLink {
    id: LinkId<SocketAddr, SocketAddr>,
}

impl Link for TestLink {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = !;
    type Recv<'a> = Pending<Result<sakuya_link::ReceivedDatagram<Box<[u8]>, Self>, !>>;
    type Ended = Pending<!>;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<SocketAddr, SocketAddr> {
        &self.id
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(MIN_DATAGRAM_SIZE)
    }

    fn recv(&self) -> Self::Recv<'_> {
        pending()
    }

    fn ended(&self) -> Self::Ended {
        pending()
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        pending()
    }

    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        pending()
    }
}

#[allow(dead_code)]
pub(crate) fn test_link_id(local: SocketAddr, peer: SocketAddr) -> LinkId<SocketAddr, SocketAddr> {
    LinkId::new::<TestLink>(local, peer, &BindingId::new())
}

pub(crate) fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

#[derive(Default)]
pub(crate) struct WakeCounter {
    count: AtomicUsize,
}

impl WakeCounter {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn waker(self: &Arc<Self>) -> Waker {
        Waker::from(Arc::clone(self))
    }

    pub(crate) fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.count.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.count.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) fn poll_once<F: Future>(fut: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    let mut cx = Context::from_waker(waker);
    fut.poll(&mut cx)
}
