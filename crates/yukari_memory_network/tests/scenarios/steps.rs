//! What the scenarios share besides the topologies: the gateways they use,
//! and ways to send and to read what sockets and links got.

use std::{
    future::Future,
    net::SocketAddr,
    ops::Deref,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
pub use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use yukari_memory_network::{
    Datagram, DatagramOutcome, FilteringBehavior, GatewayBehavior, MappingRefresh, RealmId,
    SocketLink, Translation,
};

use crate::common::{Lab, TIMEOUT, TestLinkBinding, TestNetwork, TestSocket};

/// A stateful firewall that does not translate.
pub fn firewall(filtering: FilteringBehavior) -> GatewayBehavior {
    GatewayBehavior {
        translation: Translation::None,
        filtering,
        refresh: MappingRefresh::OutboundOnly,
        mapping_timeout: TIMEOUT,
        filtering_timeout: TIMEOUT,
    }
}

/// The datagram the socket has due, which it must have.
pub fn received(socket: &TestSocket) -> Datagram {
    socket
        .try_recv_from()
        .expect("the socket is bound")
        .expect("a datagram is due")
}

pub fn assert_silent(socket: &TestSocket) {
    let datagram = socket.try_recv_from().expect("the socket is bound");
    assert_eq!(datagram, None, "no datagram is due");
}

/// How the datagram sent last ended.
pub fn last_outcome(net: &TestNetwork) -> DatagramOutcome {
    net.fates().last().expect("a fate").outcome
}

pub type TestLink = SocketLink<TokioClock>;

/// How long a test waits for something that must not come: the clock is
/// paused, so it only moves the clock on.
pub const QUIET: Duration = Duration::from_secs(1);

/// What `future` gives if it is ready at once.
pub fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Whether `future` is still not ready after [`QUIET`].
pub async fn stays_pending<F: Future>(future: F) -> bool {
    tokio::time::timeout(QUIET, future).await.is_err()
}

/// A link binding with the address its socket was bound at, which the
/// binding does not tell: its links have it as their local end.
pub struct BoundLinkBinding {
    pub binding: TestLinkBinding,
    pub local: SocketAddr,
}

impl Deref for BoundLinkBinding {
    type Target = TestLinkBinding;

    fn deref(&self) -> &TestLinkBinding {
        &self.binding
    }
}

/// A socket as a link binding, with the socket's address.
pub trait IntoBoundLinkBinding {
    fn into_bound(self) -> BoundLinkBinding;
}

impl IntoBoundLinkBinding for TestSocket {
    fn into_bound(self) -> BoundLinkBinding {
        let local = self.local_addr();
        BoundLinkBinding {
            binding: self.into_link_binding(),
            local,
        }
    }
}

/// A link binding of a socket at `local` on a new host that has its IP
/// address in `realm`.
pub fn link_binding(lab: &Lab, realm: RealmId, local: &str) -> BoundLinkBinding {
    lab.socket(realm, local).into_bound()
}

/// The link taken next, which the binding must give at once.
pub fn accepted(binding: &TestLinkBinding) -> TestLink {
    now_or_never(binding.accept())
        .expect("a link is waiting")
        .expect("the binding takes links")
}

/// Sends one datagram on the link, which must take it.
pub async fn send_on(link: &TestLink, payload: &[u8]) {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    let acceptance = link.send(&batch).await.expect("the link takes it");
    assert_eq!(acceptance.count.get(), 1);
}

/// The payload of the next datagram of the link, which must be due.
pub async fn received_on(link: &TestLink) -> Vec<u8> {
    let datagram = tokio::time::timeout(QUIET, link.recv())
        .await
        .expect("a datagram comes")
        .expect("the link receives");
    datagram.payload()[..].to_vec()
}

pub(super) fn with_flowinfo(address: SocketAddr, flowinfo: u32) -> SocketAddr {
    let SocketAddr::V6(mut v6) = address else {
        panic!("expected an IPv6 address");
    };
    v6.set_flowinfo(flowinfo);
    SocketAddr::V6(v6)
}
