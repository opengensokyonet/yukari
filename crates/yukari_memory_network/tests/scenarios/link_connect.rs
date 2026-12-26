//! How a binding sets up links on request, and how the two ways meet.

use yukari_memory_network::{AddressVersionMismatchError, IpVersion, SocketLinkConnectError};

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn a_connected_link_has_the_binding_and_the_two_ends() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = addr("198.51.100.2:1000");
    let link = client.connect(server).await.expect("a link");
    assert_eq!(link.id().binding, *client.id());
    assert_eq!(link.id().local, client.local);
    assert_eq!(link.id().peer, server);
}

#[tokio::test(start_paused = true)]
async fn connecting_twice_to_a_peer_gives_clones_of_one_link() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = addr("198.51.100.2:1000");
    let first = client.connect(server).await.expect("a link");
    let second = client.connect(server).await.expect("a link");
    assert_eq!(first.id(), second.id());
    let other = client
        .connect(addr("198.51.100.3:1000"))
        .await
        .expect("a link");
    assert_ne!(first.id(), other.id());
}

#[tokio::test(start_paused = true)]
async fn dropping_every_clone_ends_the_link_and_connecting_makes_a_new_one() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = addr("198.51.100.2:1000");
    let first = client.connect(server).await.expect("a link");
    let clone = first.clone();
    let first_id = first.id().clone();
    drop(first);
    assert_eq!(
        *client.connect(server).await.expect("a link").id(),
        first_id
    );
    drop(clone);
    let again = client.connect(server).await.expect("a link");
    assert_ne!(*again.id(), first_id);
}

#[tokio::test(start_paused = true)]
async fn connecting_to_a_peer_with_a_live_accepted_link_gives_that_link() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"hi", server.local).expect("sent");
    let accepted_link = accepted(&server);
    let connected = server.connect(peer.local_addr()).await.expect("a link");
    assert_eq!(connected.id(), accepted_link.id());
    assert_eq!(received_on(&connected).await, b"hi");
}

#[tokio::test(start_paused = true)]
async fn a_datagram_due_before_connecting_made_the_link_that_connecting_gives() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"hi", server.local).expect("sent");
    let connected = server.connect(peer.local_addr()).await.expect("a link");
    assert_eq!(connected.id().peer, peer.local_addr());
    assert_eq!(received_on(&connected).await, b"hi");
}

#[tokio::test(start_paused = true)]
async fn a_link_that_connecting_took_from_the_waiting_is_not_accepted_later() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"hi", server.local).expect("sent");
    let connected = server.connect(peer.local_addr()).await.expect("a link");
    assert!(now_or_never(server.accept()).is_none(), "taken already");
    drop(connected);
}

#[tokio::test(start_paused = true)]
async fn a_link_that_connecting_took_from_the_waiting_ends_with_its_clones() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"old", server.local).expect("sent");
    let connected = server.connect(peer.local_addr()).await.expect("a link");
    drop(connected);
    // the peer's next datagram makes a new link, which has nothing of the
    // old one
    peer.send_to(b"new", server.local).expect("sent");
    let link = accepted(&server);
    assert_eq!(received_on(&link).await, b"new");
    assert!(now_or_never(server.accept()).is_none(), "one link only");
}

#[tokio::test(start_paused = true)]
async fn a_peer_of_another_ip_version_is_refused() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = addr("[2001:db8::1]:1000");
    let refused = client.connect(peer).await.expect_err("another version");
    assert_eq!(
        refused,
        SocketLinkConnectError::VersionMismatch {
            source: AddressVersionMismatchError {
                address: peer.ip(),
                realm_version: IpVersion::V4
            }
        }
    );
}

#[tokio::test(start_paused = true)]
async fn ipv6_flowinfo_does_not_split_a_link_or_its_replies() {
    let lab = Lab::new(1);
    let realm = lab.net.add_realm(IpVersion::V6);
    let client = link_binding(&lab, realm, "[2001:db8::1]:1000");
    let server = lab.socket(realm, "[2001:db8::2]:1000");
    let peer = with_flowinfo(server.local_addr(), 42);
    let link = client.connect(peer).await.expect("a link");
    let again = client.connect(server.local_addr()).await.expect("a link");
    assert_eq!(link.id(), again.id());
    send_on(&link, b"hi").await;
    assert_eq!(received(&server).source, client.local);
    assert_eq!(lab.net.fates()[0].destination, peer);
    server.send_to(b"reply", client.local).expect("sent");
    assert_eq!(received_on(&link).await, b"reply");
    assert!(now_or_never(client.accept()).is_none());
}
