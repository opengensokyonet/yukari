//! A network that changes while it runs.

use yukari_memory_network::{
    AddressRemovedError, DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior,
    MappingBehavior, PortAssignment, RealmAddress, RecvError, SendError,
};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn a_host_that_loses_its_address_stops_and_a_new_address_is_reachable() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let socket = lab.bind(host, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let old = RealmAddress {
        realm: lab.internet,
        ip: ip("198.51.100.1"),
    };
    peer.send_to(b"1", socket.local_addr()).expect("sent");
    lab.net.remove_host_address(host, old).expect("removed");
    assert_eq!(
        socket.try_recv_from(),
        Err(RecvError::AddressRemoved {
            source: AddressRemovedError
        })
    );
    assert_eq!(
        socket.send_to(b"x", peer.local_addr()),
        Err(SendError::AddressRemoved {
            source: AddressRemovedError
        })
    );
    peer.send_to(b"2", addr("198.51.100.1:1000")).expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
    // the host comes back under another address, in the same realm
    lab.net
        .add_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: ip("198.51.100.9"),
            },
        )
        .expect("added");
    let moved = lab.bind(host, lab.internet, "198.51.100.9:1000");
    peer.send_to(b"3", moved.local_addr()).expect("sent");
    assert_eq!(received(&moved).payload, &b"3"[..]);
}

#[tokio::test(start_paused = true)]
async fn a_recv_from_that_waits_returns_when_the_address_is_removed() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let socket = lab.bind(host, lab.internet, "198.51.100.1:1000");
    let address = RealmAddress {
        realm: lab.internet,
        ip: ip("198.51.100.1"),
    };
    let (received, ()) = tokio::join!(
        async { tokio::time::timeout(TIMEOUT, socket.recv_from()).await },
        async {
            tokio::task::yield_now().await;
            lab.net.remove_host_address(host, address).expect("removed");
        }
    );
    assert_eq!(
        received,
        Ok(Err(RecvError::AddressRemoved {
            source: AddressRemovedError
        }))
    );
}

#[tokio::test(start_paused = true)]
async fn a_restarted_gateway_forgets_its_mappings() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = lab.socket(home, "192.168.1.10:40000");
    client.send_to(b"out", server.local_addr()).expect("sent");
    let external = received(&server).source;
    lab.net.restart_gateway(gateway).expect("restarted");
    server.send_to(b"in", external).expect("sent");
    assert_silent(&client);
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoMapping)
    );
    client.send_to(b"again", server.local_addr()).expect("sent");
    assert_eq!(
        received(&server).source,
        external,
        "preserved port, new mapping"
    );
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_changes_its_behavior_applies_it_to_new_mappings() {
    let lab = Lab::new(1);
    let eim = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Sequential,
    );
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", eim);
    let first = lab.socket(lab.internet, "198.51.100.1:1000");
    let second = lab.socket(lab.internet, "198.51.100.2:1000");
    let client = lab.socket(home, "192.168.1.10:40000");
    client.send_to(b"1", first.local_addr()).expect("sent");
    client.send_to(b"2", second.local_addr()).expect("sent");
    assert_eq!(received(&first).source, received(&second).source);
    let apdm = GatewayBehavior {
        translation: yukari_memory_network::Translation::Nat44 {
            mapping: MappingBehavior::AddressAndPortDependent,
            port_assignment: PortAssignment::Sequential,
            hairpinning: yukari_memory_network::Hairpinning::Supported,
        },
        ..eim
    };
    lab.net
        .set_gateway_behavior(gateway, apdm)
        .expect("changed");
    client.send_to(b"3", first.local_addr()).expect("sent");
    client.send_to(b"4", second.local_addr()).expect("sent");
    assert_ne!(received(&first).source, received(&second).source);
}

#[tokio::test(start_paused = true)]
async fn a_host_that_moves_to_another_realm_gets_another_source() {
    // a phone leaves one NAT for another: a socket on its new address
    let lab = Lab::new(1);
    let (_, wifi) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let (_, mobile) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let phone = lab.host(wifi, "192.168.1.10");
    let on_wifi = lab.bind(phone, wifi, "192.168.1.10:40000");
    on_wifi.send_to(b"1", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source.ip(), ip("203.0.113.7"));
    lab.net
        .remove_host_address(
            phone,
            RealmAddress {
                realm: wifi,
                ip: ip("192.168.1.10"),
            },
        )
        .expect("removed");
    lab.net
        .add_host_address(
            phone,
            RealmAddress {
                realm: mobile,
                ip: ip("10.0.0.5"),
            },
        )
        .expect("added");
    let on_mobile = lab.bind(phone, mobile, "10.0.0.5:40000");
    on_mobile.send_to(b"2", server.local_addr()).expect("sent");
    assert_eq!(received(&server).source, addr("203.0.113.8:40000"));
}
