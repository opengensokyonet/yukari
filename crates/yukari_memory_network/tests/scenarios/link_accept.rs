//! How a binding takes new links as peers appear.

use yukari_memory_network::SOCKET_LINK_ACCEPT_BACKLOG;

use crate::{common::*, scenarios::steps::*};

#[tokio::test(start_paused = true)]
async fn a_datagram_from_a_new_peer_makes_a_link_that_receives_it_once() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    assert!(now_or_never(server.accept()).is_none(), "no peer yet");
    peer.send_to(b"first", *server.local()).expect("sent");
    let link = accepted(&server);
    assert_eq!(link.id().peer, peer.local_addr());
    assert_eq!(link.id().binding, *server.id());
    // accept does not deliver the datagram: the link's recv does, once
    assert_eq!(received_on(&link).await, b"first");
    assert!(stays_pending(link.recv()).await);
}

#[tokio::test(start_paused = true)]
async fn a_pending_accept_wakes_when_a_datagram_comes() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let (link, ()) = tokio::join!(server.accept(), async {
        tokio::task::yield_now().await;
        peer.send_to(b"x", *server.local()).expect("sent");
    });
    assert_eq!(link.expect("a link").id().peer, peer.local_addr());
}

#[tokio::test(start_paused = true)]
async fn later_datagrams_of_a_peer_go_to_its_link_and_make_no_new_one() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let other = lab.socket(lab.internet, "198.51.100.3:1000");
    for payload in [&b"a"[..], b"b"] {
        peer.send_to(payload, *server.local()).expect("sent");
    }
    other.send_to(b"c", *server.local()).expect("sent");
    peer.send_to(b"d", *server.local()).expect("sent");
    let first = accepted(&server);
    let second = accepted(&server);
    assert_eq!(first.id().peer, peer.local_addr());
    assert_eq!(second.id().peer, other.local_addr());
    assert!(now_or_never(server.accept()).is_none(), "two links only");
    assert_eq!(received_on(&second).await, b"c");
    for expected in [&b"a"[..], b"b", b"d"] {
        assert_eq!(received_on(&first).await, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_datagram_of_a_peer_whose_links_are_all_dropped_makes_a_new_link() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"one", *server.local()).expect("sent");
    let first = accepted(&server);
    let first_id = first.id().clone();
    drop(first);
    peer.send_to(b"two", *server.local()).expect("sent");
    let second = accepted(&server);
    assert_ne!(*second.id(), first_id);
    assert_eq!(received_on(&second).await, b"two");
}

#[tokio::test(start_paused = true)]
async fn the_binding_holds_a_bounded_number_of_links_nobody_took() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peers: Vec<_> = (0..SOCKET_LINK_ACCEPT_BACKLOG + 4)
        .map(|index| lab.socket(lab.internet, &format!("198.51.100.{}:1000", 10 + index)))
        .collect();
    for peer in &peers {
        peer.send_to(b"x", *server.local()).expect("sent");
    }
    let mut taken = Vec::new();
    while let Some(link) = now_or_never(server.accept()) {
        taken.push(link.expect("a link").id().peer);
    }
    let expected: Vec<_> = peers
        .iter()
        .take(SOCKET_LINK_ACCEPT_BACKLOG)
        .map(|peer| peer.local_addr())
        .collect();
    assert_eq!(taken, expected, "the first peers' links, in order");
    // room again: a peer that was dropped can come once more
    peers[SOCKET_LINK_ACCEPT_BACKLOG]
        .send_to(b"again", *server.local())
        .expect("sent");
    assert_eq!(
        accepted(&server).id().peer,
        peers[SOCKET_LINK_ACCEPT_BACKLOG].local_addr()
    );
}

#[tokio::test(start_paused = true)]
async fn the_datagrams_of_a_peer_with_a_link_are_kept_when_the_backlog_is_full() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let known = lab.socket(lab.internet, "198.51.100.2:1000");
    known.send_to(b"first", *server.local()).expect("sent");
    let link = accepted(&server);
    let crowd: Vec<_> = (0..SOCKET_LINK_ACCEPT_BACKLOG + 1)
        .map(|index| lab.socket(lab.internet, &format!("198.51.100.{}:1000", 10 + index)))
        .collect();
    for peer in &crowd {
        peer.send_to(b"x", *server.local()).expect("sent");
    }
    known.send_to(b"second", *server.local()).expect("sent");
    assert_eq!(received_on(&link).await, b"first");
    assert_eq!(received_on(&link).await, b"second");
}

#[tokio::test(start_paused = true)]
async fn connecting_before_a_datagram_comes_gives_the_link_that_receives_it() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let link = server.connect(peer.local_addr()).await.expect("a link");
    peer.send_to(b"hi", *server.local()).expect("sent");
    assert_eq!(received_on(&link).await, b"hi");
    assert!(
        stays_pending(server.accept()).await,
        "a link that was connected is not a new one"
    );
}
