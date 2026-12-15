//! A home router behind a carrier NAT.

use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, MappingBehavior, PortAssignment,
};

use crate::{common::*, scenarios::steps::*};

struct Nested {
    lab: Lab,
    /// The carrier's inside realm.
    carrier_realm: yukari_memory_network::RealmId,
    /// A socket of the client behind both NATs.
    client: TestSocket,
    server: TestSocket,
}

/// A client at 192.168.1.10:40000 behind a home router (100.64.0.2 in the
/// carrier's realm) behind a carrier NAT (203.0.113.7), and a server in the
/// public network. Another host in the carrier's realm has the carrier's
/// first mapping, so that the two NATs' ports differ.
fn nested() -> Nested {
    let lab = Lab::new(1);
    let carrier = nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Sequential,
    );
    let (_, carrier_realm) = lab.nat_behind(lab.internet, "203.0.113.7", carrier);
    let home = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Sequential,
    );
    let (_, home_realm) = lab.nat_behind(carrier_realm, "100.64.0.2", home);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let neighbor = lab.socket(carrier_realm, "100.64.0.9:5000");
    neighbor
        .send_to(b"first", server.local_addr())
        .expect("sent");
    assert_eq!(received(&server).source, addr("203.0.113.7:1024"));
    let client = lab.socket(home_realm, "192.168.1.10:40000");
    Nested {
        lab,
        carrier_realm,
        client,
        server,
    }
}

#[tokio::test(start_paused = true)]
async fn the_server_sees_the_carriers_address_and_the_carriers_port() {
    let Nested { client, server, .. } = nested();
    client.send_to(b"out", server.local_addr()).expect("sent");
    // the home router maps to 100.64.0.2:1024, the carrier then to :1025
    assert_eq!(received(&server).source, addr("203.0.113.7:1025"));
}

#[tokio::test(start_paused = true)]
async fn a_reply_to_the_external_address_goes_in_through_both_nats() {
    let Nested {
        lab,
        client,
        server,
        ..
    } = nested();
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    server.send_to(b"in", external).expect("sent");
    let datagram = received(&client);
    assert_eq!(datagram.payload, &b"in"[..]);
    assert_eq!(datagram.source, server.local_addr());
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Delivered {
            source_seen: server.local_addr(),
            destination_seen: client.local_addr(),
        }
    );
}

#[tokio::test(start_paused = true)]
async fn the_outer_nat_filters_what_the_inner_one_would_let_in() {
    let Nested {
        lab,
        client,
        server,
        ..
    } = nested();
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    let stranger = lab.socket(lab.internet, "198.51.100.2:1000");
    stranger.send_to(b"in", external).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Filtered)
    );
}

#[tokio::test(start_paused = true)]
async fn the_inner_nat_is_where_a_neighbor_of_the_carrier_reaches_the_client() {
    // a host in the carrier's realm sees the home router's address, not the
    // client's
    let Nested {
        lab,
        carrier_realm,
        client,
        server,
    } = nested();
    client.send_to(b"out", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, addr("203.0.113.7:1025"));
    let neighbor = lab.socket(carrier_realm, "100.64.0.10:6000");
    neighbor
        .send_to(b"hello", addr("100.64.0.2:1024"))
        .expect("sent");
    assert_eq!(received(&client).source, addr("100.64.0.10:6000"));
}

#[tokio::test(start_paused = true)]
async fn private_addresses_are_not_routable_from_outside() {
    let Nested { lab, server, .. } = nested();
    for private in ["100.64.0.2:1024", "192.168.1.10:40000"] {
        server.send_to(b"in", addr(private)).expect("sent");
        assert_eq!(
            last_outcome(&lab.net),
            DatagramOutcome::Dropped(DropCause::NoRoute),
            "{private}"
        );
    }
}
