//! Links between sockets that datagrams reach through gateways.

use std::time::Duration;

use yukari_memory_network::{
    Attachment, DatagramOutcome, DropCause, FilteringBehavior, Impairment, MappingBehavior,
    PortAssignment,
};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn a_client_behind_a_nat_and_a_server_talk_over_links() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let to_server = client
        .connect(*server.local())
        .await
        .expect("a link to the server");
    send_on(&to_server, b"hello").await;
    let at_server = accepted(&server);
    assert_eq!(at_server.id().local, addr("198.51.100.1:1000"));
    assert_eq!(
        at_server.id().peer,
        addr("203.0.113.7:40000"),
        "the peer is the address the NAT gives"
    );
    assert_eq!(received_on(&at_server).await, b"hello");
    send_on(&at_server, b"reply").await;
    assert_eq!(received_on(&to_server).await, b"reply");
    assert_eq!(to_server.id().local, addr("192.168.1.10:40000"));
    assert_eq!(to_server.id().peer, addr("198.51.100.1:1000"));
}

#[tokio::test(start_paused = true)]
async fn a_nat_that_filters_keeps_out_a_peer_the_client_did_not_send_to() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let stranger = lab.socket(lab.internet, "198.51.100.2:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let to_server = client.connect(*server.local()).await.expect("a link");
    send_on(&to_server, b"out").await;
    stranger
        .send_to(b"in", addr("203.0.113.7:40000"))
        .expect("sent");
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::Filtered)
    );
    assert!(stays_pending(client.accept()).await, "no new link");
    assert!(stays_pending(to_server.recv()).await, "nothing to receive");
}

#[tokio::test(start_paused = true)]
async fn a_nat_that_does_not_filter_lets_a_new_peer_in_as_a_new_link() {
    let lab = Lab::new(1);
    let open = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::EndpointIndependent,
        PortAssignment::Preserving,
    );
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", open);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let stranger = lab.socket(lab.internet, "198.51.100.2:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let to_server = client.connect(*server.local()).await.expect("a link");
    send_on(&to_server, b"out").await;
    stranger
        .send_to(b"in", addr("203.0.113.7:40000"))
        .expect("sent");
    let from_stranger = accepted(&client);
    assert_eq!(from_stranger.id().peer, addr("198.51.100.2:1000"));
    assert_eq!(from_stranger.id().local, addr("192.168.1.10:40000"));
    assert_ne!(from_stranger.id(), to_server.id());
    assert_eq!(received_on(&from_stranger).await, b"in");
}

#[tokio::test(start_paused = true)]
async fn the_link_of_a_peer_follows_its_address_across_an_expired_mapping() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let to_server = client.connect(*server.local()).await.expect("a link");
    send_on(&to_server, b"one").await;
    let at_server = accepted(&server);
    assert_eq!(received_on(&at_server).await, b"one");
    tokio::time::advance(TIMEOUT).await;
    send_on(&at_server, b"late").await;
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoMapping)
    );
    // the preserved port gives the same external address again
    send_on(&to_server, b"two").await;
    assert_eq!(received_on(&at_server).await, b"two");
    assert!(stays_pending(server.accept()).await, "the link is the same");
}

#[tokio::test(start_paused = true)]
async fn a_new_external_port_is_a_new_peer_and_so_a_new_link() {
    let lab = Lab::new(1);
    let renumbering = nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Sequential,
    );
    let (gateway, home) = lab.nat_behind(lab.internet, "203.0.113.7", renumbering);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let client = link_binding(&lab, home, "192.168.1.10:40000");
    let to_server = client.connect(*server.local()).await.expect("a link");
    send_on(&to_server, b"one").await;
    let first = accepted(&server);
    assert_eq!(first.id().peer, addr("203.0.113.7:1024"));
    lab.net.restart_gateway(gateway).expect("restarted");
    send_on(&to_server, b"two").await;
    let second = accepted(&server);
    assert_eq!(second.id().peer, addr("203.0.113.7:1025"));
    assert_ne!(first.id(), second.id());
    assert_eq!(received_on(&first).await, b"one");
    assert_eq!(received_on(&second).await, b"two");
}

#[tokio::test(start_paused = true)]
async fn a_datagram_is_received_once_the_delay_of_the_connections_has_passed() {
    let lab = Lab::new(1);
    let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let server_host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(server_host, lab.internet, "198.51.100.1:1000")
        .into_link_binding();
    let client_host = lab.host(home, "192.168.1.10");
    let client = lab
        .bind(client_host, home, "192.168.1.10:40000")
        .into_link_binding();
    lab.net
        .set_impairment(
            Attachment::Host {
                host: server_host,
                realm: lab.internet,
            },
            Impairment {
                delay: Duration::from_millis(30),
                loss: None,
                max_payload: None,
            },
        )
        .expect("a connection");
    let to_server = client.connect(*server.local()).await.expect("a link");
    let sent_at = tokio::time::Instant::now();
    send_on(&to_server, b"slow").await;
    let at_server = tokio::time::timeout(QUIET, server.accept())
        .await
        .expect("the datagram comes")
        .expect("the binding takes links");
    assert_eq!(sent_at.elapsed(), Duration::from_millis(30));
    assert_eq!(received_on(&at_server).await, b"slow");
    assert_eq!(sent_at.elapsed(), Duration::from_millis(30));
}
