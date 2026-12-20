//! What a datagram meets on its way, it meets when it gets there, not when
//! it was sent.

use std::time::Duration;

use tokio::time::{Instant, advance};
use yukari_address::{ExternalAddressChange, ExternalAddressSource};
use yukari_memory_network::{
    Attachment, DatagramOutcome, DropCause, FORWARDER_REGISTRATION_PAYLOAD, FilteringBehavior,
    Impairment, MappingBehavior, PortAssignment, RealmAddress,
};

use crate::{common::*, scenarios::steps::*};

const MILLISECOND: Duration = Duration::from_millis(1);

fn delay(delay: Duration) -> Impairment {
    Impairment {
        delay,
        ..Impairment::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_datagram_has_its_fate_when_it_arrives() {
    let lab = Lab::new(1);
    let a_host = lab.host(lab.internet, "198.51.100.1");
    let b_host = lab.host(lab.internet, "198.51.100.2");
    let a = lab.bind(a_host, lab.internet, "198.51.100.1:1000");
    let b = lab.bind(b_host, lab.internet, "198.51.100.2:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: b_host,
                realm: lab.internet,
            },
            delay(30 * MILLISECOND),
        )
        .expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    assert!(lab.net.fates().is_empty(), "on its way");
    advance(29 * MILLISECOND).await;
    assert!(lab.net.fates().is_empty(), "still on its way");
    advance(MILLISECOND).await;
    let fates = lab.net.fates();
    assert_eq!(fates.len(), 1);
    assert_eq!(fates[0].sent_at, Duration::ZERO);
    assert!(matches!(
        fates[0].outcome,
        DatagramOutcome::Delivered { .. }
    ));
    assert_eq!(received(&b).payload, &b"x"[..]);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_whose_socket_is_gone_when_it_arrives_has_no_route() {
    let lab = Lab::new(1);
    let a_host = lab.host(lab.internet, "198.51.100.1");
    let b_host = lab.host(lab.internet, "198.51.100.2");
    let a = lab.bind(a_host, lab.internet, "198.51.100.1:1000");
    let b = lab.bind(b_host, lab.internet, "198.51.100.2:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: a_host,
                realm: lab.internet,
            },
            delay(50 * MILLISECOND),
        )
        .expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    advance(10 * MILLISECOND).await;
    drop(b);
    advance(100 * MILLISECOND).await;
    let fates = lab.net.fates();
    assert_eq!(fates.len(), 1);
    assert_eq!(
        fates[0].outcome,
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}

#[tokio::test(start_paused = true)]
async fn datagrams_in_flight_use_the_listener_at_arrival_after_end() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let bind = || {
        lab.bind(host, lab.internet, "198.51.100.1:1000")
            .into_bound()
    };
    let old = bind();
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host,
                realm: lab.internet,
            },
            delay(50 * MILLISECOND),
        )
        .expect("a connection");

    peer.send_to(b"no listener", old.local).unwrap();
    advance(20 * MILLISECOND).await;
    peer.send_to(b"new listener", old.local).unwrap();
    assert!(lab.net.fates().is_empty());
    old.end();
    advance(30 * MILLISECOND).await;
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );

    let new = bind();
    advance(20 * MILLISECOND).await;
    assert!(matches!(
        last_outcome(&lab.net),
        DatagramOutcome::Delivered { .. }
    ));
    assert_eq!(received_on(&accepted(&new)).await, b"new listener");
}

#[tokio::test(start_paused = true)]
async fn a_datagram_whose_address_is_gone_when_it_arrives_has_no_route() {
    let lab = Lab::new(1);
    let a_host = lab.host(lab.internet, "198.51.100.1");
    let b_host = lab.host(lab.internet, "198.51.100.2");
    let a = lab.bind(a_host, lab.internet, "198.51.100.1:1000");
    let b = lab.bind(b_host, lab.internet, "198.51.100.2:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: a_host,
                realm: lab.internet,
            },
            delay(50 * MILLISECOND),
        )
        .expect("a connection");
    a.send_to(b"x", b.local_addr()).expect("sent");
    advance(10 * MILLISECOND).await;
    lab.net
        .remove_host_address(
            b_host,
            RealmAddress {
                realm: lab.internet,
                ip: ip("198.51.100.2"),
            },
        )
        .expect("an address of the host");
    advance(100 * MILLISECOND).await;
    let fates = lab.net.fates();
    assert_eq!(fates.len(), 1);
    assert_eq!(
        fates[0].outcome,
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_is_down_when_the_datagram_gets_to_it_drops_it() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client_host = lab.host(home, "192.168.1.10");
    let client = lab.bind(client_host, home, "192.168.1.10:40000");
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: client_host,
                realm: home,
            },
            delay(10 * MILLISECOND),
        )
        .expect("a connection");
    client.send_to(b"x", server.local_addr()).expect("sent");
    // the datagram is still on the client's connection, and gets to the
    // gateway's after the gateway's has gone down
    advance(5 * MILLISECOND).await;
    lab.net
        .set_connected(Attachment::GatewayUplink(gateway), false)
        .expect("a connection");
    advance(20 * MILLISECOND).await;
    let fates = lab.net.fates();
    assert_eq!(fates.len(), 1);
    assert_eq!(
        fates[0].outcome,
        DatagramOutcome::Dropped(DropCause::Disconnected)
    );
    assert_silent(&server);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_is_up_again_when_the_datagram_gets_to_it_carries_it() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client_host = lab.host(home, "192.168.1.10");
    let client = lab.bind(client_host, home, "192.168.1.10:40000");
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    lab.net
        .set_impairment(
            Attachment::Host {
                host: client_host,
                realm: home,
            },
            delay(10 * MILLISECOND),
        )
        .expect("a connection");
    let uplink = Attachment::GatewayUplink(gateway);
    lab.net.set_connected(uplink, false).expect("a connection");
    client.send_to(b"x", server.local_addr()).expect("sent");
    advance(5 * MILLISECOND).await;
    lab.net.set_connected(uplink, true).expect("a connection");
    advance(20 * MILLISECOND).await;
    assert_eq!(received(&server).payload, &b"x"[..]);
}

#[tokio::test(start_paused = true)]
async fn a_forwarder_learns_a_side_when_the_datagram_gets_to_it() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "192.0.2.1");
    let forwarder = lab.bind_forwarder(host, lab.internet, "192.0.2.1:443");
    lab.net
        .set_impairment(
            Attachment::Host {
                host,
                realm: lab.internet,
            },
            delay(50 * MILLISECOND),
        )
        .expect("a connection");
    let entity = lab.socket(lab.internet, "198.51.100.1:1000");
    let client = lab.socket(lab.internet, "198.51.100.2:1000");
    entity
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder.local_addr())
        .expect("sent");
    advance(49 * MILLISECOND).await;
    assert_eq!(forwarder.entity(), None);
    advance(MILLISECOND).await;
    assert_eq!(forwarder.entity(), Some(entity.local_addr()));

    // what it sends on leaves when it got there, and takes the connection
    // again
    client
        .send_to(b"to the entity", forwarder.local_addr())
        .expect("sent");
    advance(49 * MILLISECOND).await;
    assert_eq!(forwarder.client(), None);
    advance(MILLISECOND).await;
    assert_eq!(forwarder.client(), Some(client.local_addr()));
    advance(49 * MILLISECOND).await;
    assert_silent(&entity);
    advance(MILLISECOND).await;
    assert_eq!(received(&entity).payload, &b"to the entity"[..]);
    let onward = lab
        .net
        .fates()
        .into_iter()
        .find(|fate| fate.source == forwarder.local_addr())
        .expect("the datagram it sent on");
    assert_eq!(onward.sent_at, 100 * MILLISECOND);
}

#[tokio::test(start_paused = true)]
async fn the_source_of_an_external_address_sees_a_mapping_when_the_datagram_gets_to_the_nat() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client_host = lab.host(home, "192.168.1.10");
    let client = lab
        .bind(client_host, home, "192.168.1.10:40000")
        .into_bound();
    lab.net
        .set_impairment(
            Attachment::Host {
                host: client_host,
                realm: home,
            },
            delay(40 * MILLISECOND),
        )
        .expect("a connection");
    let mut source = client
        .external_address_source(server.local)
        .expect("a source");
    let link = client.connect(server.local).await.expect("a link");
    send_on(&link, b"x").await;
    let sent_at = Instant::now();
    assert!(
        tokio::time::timeout(20 * MILLISECOND, source.next_change())
            .await
            .is_err(),
        "the datagram is not at the NAT yet"
    );
    let change = source.next_change().await.expect("the source goes on");
    assert_eq!(sent_at.elapsed(), 40 * MILLISECOND);
    assert_eq!(
        change,
        ExternalAddressChange::Observed {
            local: addr("192.168.1.10:40000"),
            external: addr("203.0.113.7:40000"),
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_datagram_the_uplink_drops_has_still_made_its_mapping_and_permit_at_the_nat() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let peer = lab.socket(lab.internet, "198.51.100.1:1000");
    let uplink = Attachment::GatewayUplink(gateway);
    // out through the NAT, and lost on the connection beyond it
    lab.net.set_connected(uplink, false).expect("a connection");
    client.send_to(b"knock", peer.local_addr()).expect("sent");
    assert_eq!(
        lab.net.fates().last().map(|fate| fate.outcome),
        Some(DatagramOutcome::Dropped(DropCause::Disconnected))
    );
    assert_silent(&peer);
    lab.net.set_connected(uplink, true).expect("a connection");
    // the NAT has the mapping, and the permit for the peer, that the knock
    // made on its way out
    peer.send_to(b"reply", addr("203.0.113.7:40000"))
        .expect("sent");
    let reply = received(&client);
    assert_eq!(reply.payload, &b"reply"[..]);
    assert_eq!(reply.source, peer.local_addr());
}

#[tokio::test(start_paused = true)]
async fn the_permit_is_made_when_the_datagram_leaves_the_nat_not_when_the_uplink_has_carried_it() {
    let lab = Lab::new(1);
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let client = lab.socket(home, "192.168.1.10:40000");
    let earlier = lab.socket(lab.internet, "198.51.100.2:1000");
    let peer = lab.socket(lab.internet, "198.51.100.1:1000");
    // a mapping, which a datagram to another peer made
    client
        .send_to(b"hello", earlier.local_addr())
        .expect("sent");
    received(&earlier);
    lab.net
        .set_impairment(Attachment::GatewayUplink(gateway), delay(50 * MILLISECOND))
        .expect("a connection");
    // the peer's datagram is at the NAT at 50 ms; the client's, which leaves
    // the NAT at 10 ms, makes the permit then, and gets to the peer at 60 ms
    peer.send_to(b"reply", addr("203.0.113.7:40000"))
        .expect("sent");
    advance(10 * MILLISECOND).await;
    client.send_to(b"to peer", peer.local_addr()).expect("sent");
    advance(40 * MILLISECOND).await;
    assert_eq!(received(&client).payload, &b"reply"[..]);
    assert_silent(&peer);
    advance(10 * MILLISECOND).await;
    assert_eq!(received(&peer).payload, &b"to peer"[..]);
}

#[tokio::test(start_paused = true)]
async fn a_loop_through_the_nat_does_not_cross_its_uplink() {
    let lab = Lab::new(1);
    let behavior = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Sequential,
    );
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", behavior);
    let server = lab.socket(lab.internet, "198.51.100.1:1000");
    let first = lab.socket(home, "192.168.1.10:40000");
    let second = lab.socket(home, "192.168.1.11:40000");
    second.send_to(b"out", server.local_addr()).expect("sent");
    let second_external = received(&server).source;
    let uplink = Attachment::GatewayUplink(gateway);
    // a connection that is slow, and then one that is down, carries nothing
    // of what stays inside the NAT
    lab.net
        .set_impairment(uplink, delay(50 * MILLISECOND))
        .expect("a connection");
    first.send_to(b"slow", second_external).expect("sent");
    assert_eq!(received(&second).payload, &b"slow"[..]);
    lab.net.set_connected(uplink, false).expect("a connection");
    first.send_to(b"down", second_external).expect("sent");
    assert_eq!(received(&second).payload, &b"down"[..]);
    let outcomes: Vec<_> = lab.net.fates().iter().map(|fate| fate.outcome).collect();
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, DatagramOutcome::Delivered { .. })),
        "{outcomes:?}"
    );
}
