//! Fates that are impractical to reach through the public interface of a
//! network: a gateway with every port taken (one socket for each of the
//! 64512 ports of a NAT, each sending once), and forwarders that send to each
//! other (which takes mappings that expire and ports that are reused in a
//! contrived order).

use core::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use nitori_clock_tokio::TokioClock;

use super::super::{Origin, PortOwner};
use crate::{
    DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior, Hairpinning, IpVersion,
    MappingBehavior, MappingRefresh, Network, PortAssignment, RealmAddress, Translation,
    forwarder::ForwarderState,
};

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a socket address")
}

fn address(realm: crate::RealmId, ip: &str) -> RealmAddress {
    RealmAddress {
        realm,
        ip: ip.parse().expect("an address"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_nat_with_no_external_port_left_drops_the_datagram_for_it() {
    let net = Network::new(TokioClock, 1);
    let internet = net.add_realm(IpVersion::V4);
    let home = net.add_realm(IpVersion::V4);
    let gateway = net
        .add_gateway(
            home,
            internet,
            "203.0.113.7".parse().expect("an address"),
            GatewayBehavior {
                translation: Translation::Nat44 {
                    mapping: MappingBehavior::EndpointIndependent,
                    port_assignment: PortAssignment::Sequential,
                    hairpinning: Hairpinning::Supported,
                },
                filtering: FilteringBehavior::EndpointIndependent,
                refresh: MappingRefresh::OutboundOnly,
                mapping_timeout: Duration::from_secs(60),
                filtering_timeout: Duration::from_secs(60),
            },
        )
        .expect("a gateway");
    let client_host = net.add_host();
    net.add_host_address(
        client_host,
        RealmAddress {
            realm: home,
            ip: "192.168.1.10".parse().expect("an address"),
        },
    )
    .expect("an address");
    let server_host = net.add_host();
    net.add_host_address(
        server_host,
        RealmAddress {
            realm: internet,
            ip: "198.51.100.1".parse().expect("an address"),
        },
    )
    .expect("an address");
    let server = net
        .bind(server_host, address(internet, "198.51.100.1"), 1000)
        .expect("a socket");
    let client = net
        .bind(client_host, address(home, "192.168.1.10"), 40000)
        .expect("a socket");
    {
        let mut state = net.shared.lock();
        let now = state.now;
        state
            .gateway_mut(gateway)
            .expect("a gateway")
            .hold_every_external_port(now);
    }
    client.send_to(b"x", server.local_addr()).expect("sent");
    assert_eq!(server.try_recv_from().expect("bound"), None);
    let fates = net.fates();
    assert_eq!(fates.len(), 1);
    assert_eq!(
        fates[0].outcome,
        DatagramOutcome::Dropped(DropCause::PortsExhausted)
    );
}

#[tokio::test(start_paused = true)]
async fn forwarders_that_send_to_each_other_stop_at_the_limit() {
    let net = Network::new(TokioClock, 1);
    let internet = net.add_realm(IpVersion::V4);
    let first_host = net.add_host();
    let second_host = net.add_host();
    for (host, ip) in [(first_host, "192.0.2.1"), (second_host, "192.0.2.2")] {
        net.add_host_address(
            host,
            RealmAddress {
                realm: internet,
                ip: ip.parse().expect("an address"),
            },
        )
        .expect("an address");
    }
    let first_at = addr("192.0.2.1:443");
    let second_at = addr("192.0.2.2:443");
    let _first = net
        .bind_forwarder(first_host, address(internet, "192.0.2.1"), 443)
        .expect("a forwarder");
    let _second = net
        .bind_forwarder(second_host, address(internet, "192.0.2.2"), 443)
        .expect("a forwarder");
    {
        // each has the other as its entity and as its client, which the
        // datagrams that can be sent bring about only by a contrived
        // reuse of expired mappings
        let mut state = net.shared.lock();
        for (at, other) in [(first_at, second_at), (second_at, first_at)] {
            let entry = state.ports.get_mut(&(internet, at)).expect("a forwarder");
            entry.owner = PortOwner::Forwarder(ForwarderState::with_sides(other, other));
        }
        // a datagram of the second one's address to the first one
        state.send(
            Origin {
                host: second_host,
                realm: internet,
            },
            second_at,
            first_at,
            Bytes::from_static(b"round"),
        );
    }
    let fates = net.fates();
    let delivered = fates
        .iter()
        .filter(|fate| matches!(fate.outcome, DatagramOutcome::Delivered { .. }))
        .count();
    assert_eq!(delivered, 17, "the sent one and the 16 sent on");
    assert_eq!(fates.len(), 18);
    assert_eq!(
        fates.last().expect("a fate").outcome,
        DatagramOutcome::Dropped(DropCause::ForwardLimitExceeded)
    );
}
