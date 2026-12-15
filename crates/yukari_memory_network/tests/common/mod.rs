//! What both test targets, the scenarios and the end-to-end tests, share: a
//! way to build topologies.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use nitori_clock_tokio::TokioClock;
use yukari_memory_network::{
    FilteringBehavior, Forwarder, GatewayBehavior, GatewayId, Hairpinning, HostId, IpVersion,
    MappingBehavior, MappingRefresh, Network, PortAllocation, RealmAddress, RealmId, Socket,
    SocketLinkBinding, Translation,
};

pub type TestNetwork = Network<TokioClock>;
pub type TestSocket = Socket<TokioClock>;
pub type TestForwarder = Forwarder<TokioClock>;
pub type TestLinkBinding = SocketLinkBinding<TokioClock>;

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
            .add_host_address(host, RealmAddress { realm, ip: ip(at) })
            .expect("an address");
        host
    }

    pub fn bind(&self, host: HostId, realm: RealmId, local: &str) -> TestSocket {
        let local = addr(local);
        let address = RealmAddress {
            realm,
            ip: local.ip(),
        };
        self.net
            .bind(host, address, local.port())
            .expect("a socket")
    }

    pub fn bind_forwarder(&self, host: HostId, realm: RealmId, local: &str) -> TestForwarder {
        let local = addr(local);
        let address = RealmAddress {
            realm,
            ip: local.ip(),
        };
        self.net
            .bind_forwarder(host, address, local.port())
            .expect("a forwarder")
    }

    /// A socket at `local` on a new host that has its IP address in `realm`.
    pub fn socket(&self, realm: RealmId, local: &str) -> TestSocket {
        let host = self.host(realm, &addr(local).ip().to_string());
        self.bind(host, realm, local)
    }
}
