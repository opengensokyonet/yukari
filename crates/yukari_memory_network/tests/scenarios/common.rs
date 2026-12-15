//! What the scenarios share: a way to build topologies and to read what
//! sockets got.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
pub use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use yukari_memory_network::{
    Datagram, FilteringBehavior, GatewayBehavior, GatewayId, Hairpinning, HostId, IpVersion,
    MappingBehavior, MappingRefresh, Network, Outcome, PortAllocation, RealmId, Socket, SocketLink,
    SocketLinkBinding, Translation,
};

pub type TestNetwork = Network<TokioClock>;
pub type TestSocket = Socket<TokioClock>;

pub const TIMEOUT: Duration = Duration::from_secs(60);

pub fn ip(text: &str) -> IpAddr {
    text.parse().expect("an IP address")
}

pub fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a socket address")
}

/// A NAT that gives mappings and filters as told, and holds them for
/// [`TIMEOUT`] after an outbound datagram, with hairpinning.
pub fn nat(
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
    port_allocation: PortAllocation,
) -> GatewayBehavior {
    GatewayBehavior {
        translation: Translation::Nat44 {
            mapping,
            port_allocation,
            hairpinning: Hairpinning::Supported,
        },
        filtering,
        refresh: MappingRefresh::OutboundOnly,
        mapping_timeout: TIMEOUT,
        filtering_timeout: TIMEOUT,
    }
}

/// A NAT as a home router is: one mapping for an inside endpoint, filtering
/// by address and port, preserved ports.
pub fn home_router() -> GatewayBehavior {
    nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAllocation::Preserving,
    )
}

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

/// A network with the public IPv4 network as its root realm.
pub struct Lab {
    pub net: TestNetwork,
    pub internet: RealmId,
}

impl Lab {
    pub fn new(seed: u64) -> Self {
        let net = Network::new(TokioClock, seed);
        let internet = net.add_realm(IpVersion::V4);
        Self { net, internet }
    }

    /// A new IPv4 realm behind a gateway with `external` in `outer`.
    pub fn nat_behind(
        &self,
        outer: RealmId,
        external: &str,
        behavior: GatewayBehavior,
    ) -> (GatewayId, RealmId) {
        let inside = self.net.add_realm(IpVersion::V4);
        let gateway = self
            .net
            .add_gateway(inside, outer, ip(external), behavior)
            .expect("a gateway");
        (gateway, inside)
    }

    /// A new host with the address `at` in `realm`.
    pub fn host(&self, realm: RealmId, at: &str) -> HostId {
        let host = self.net.add_host();
        self.net
            .add_host_address(
                host,
                yukari_memory_network::RealmAddress { realm, ip: ip(at) },
            )
            .expect("an address");
        host
    }

    pub fn bind(&self, host: HostId, realm: RealmId, local: &str) -> TestSocket {
        self.net.bind(host, realm, addr(local)).expect("a socket")
    }

    /// A socket at `local` on a new host that has its IP address in `realm`.
    pub fn socket(&self, realm: RealmId, local: &str) -> TestSocket {
        let host = self.host(realm, &addr(local).ip().to_string());
        self.bind(host, realm, local)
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
pub fn last_outcome(net: &TestNetwork) -> Outcome {
    net.fates().last().expect("a fate").outcome
}

pub type TestLinkBinding = SocketLinkBinding<TokioClock>;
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

/// A link binding of a socket at `local` on a new host that has its IP
/// address in `realm`.
pub fn link_binding(lab: &Lab, realm: RealmId, local: &str) -> TestLinkBinding {
    lab.socket(realm, local).into_link_binding()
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
