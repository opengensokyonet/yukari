//! How a binding ends, when its holder ends it or its address is removed,
//! and the link that a link gets beside it.

use yukari_address::ExternalAddressSource;
use yukari_memory_network::{
    AddressRemovedError, BindingEndedError, DatagramOutcome, DropCause, ExternalAddressWatchError,
    RealmAddress, SocketLinkConnectError, SocketLinkSendError,
};

use crate::{common::*, scenarios::steps::*};

const REQUESTED: BindingEndedError = BindingEndedError::Requested;
const ADDRESS_REMOVED: BindingEndedError = BindingEndedError::AddressRemoved {
    source: AddressRemovedError,
};

fn remove_address(lab: &Lab, host: yukari_memory_network::HostId, ip_text: &str) {
    lab.net
        .remove_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: ip(ip_text),
            },
        )
        .expect("removed");
}

#[tokio::test(start_paused = true)]
async fn ending_the_binding_ends_its_links_accepts_and_connects() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"waiting", server.local).expect("sent");
    let taken = {
        let other = lab.socket(lab.internet, "198.51.100.4:1000");
        other.send_to(b"taken", server.local).expect("sent");
        accepted(&server)
    };
    let connected = server
        .connect(addr("198.51.100.3:1000"))
        .await
        .expect("a link");
    let ended = server.ended();
    assert!(now_or_never(server.ended()).is_none(), "not yet");
    assert!(now_or_never(taken.ended()).is_none(), "not yet");

    server.end();

    assert_eq!(ended.await, REQUESTED);
    assert_eq!(server.ended().await, REQUESTED);
    assert_eq!(taken.ended().await, REQUESTED);
    assert_eq!(connected.ended().await, REQUESTED);
    assert_eq!(connected.recv().await.map(|_| ()), Err(REQUESTED));
    assert_eq!(
        server.accept().await.map(|_| ()),
        Err(REQUESTED),
        "the link that was waiting is not given"
    );
    assert_eq!(
        server.connect(addr("198.51.100.3:1000")).await.map(|_| ()),
        Err(SocketLinkConnectError::Ended { source: REQUESTED })
    );
    let payloads = [vec![1]];
    assert_eq!(
        connected
            .send(&[OutgoingDatagram {
                payload: &payloads[0],
                ecn: EcnMarking::NotEct,
            }])
            .await
            .map(|_| ()),
        Err(SocketLinkSendError::Ended { source: REQUESTED })
    );
}

#[tokio::test(start_paused = true)]
async fn ending_releases_the_port_while_every_kind_of_old_handle_survives() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let bind = || {
        lab.bind(host, lab.internet, "198.51.100.1:1000")
            .into_bound()
    };
    let old = bind();
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let other = lab.socket(lab.internet, "198.51.100.3:1000");
    let clone = old.binding.clone();
    let mut source = old.external_address_source(peer.local_addr()).unwrap();
    let mut ended = Box::pin(old.ended());
    assert!(now_or_never(ended.as_mut()).is_none());

    // Leave a datagram on a live link, a link waiting for accept and a
    // datagram still in the socket queue.
    peer.send_to(b"queued", old.local).unwrap();
    other.send_to(b"waiting", old.local).unwrap();
    let link = accepted(&old);
    peer.send_to(b"unread", old.local).unwrap();
    old.end();
    peer.send_to(b"no listener", old.local).unwrap();
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );

    let new = bind();
    clone.end();
    assert_eq!(now_or_never(ended), Some(REQUESTED));
    assert_eq!(
        now_or_never(source.next_change()),
        Some(Err(ExternalAddressWatchError::BindingEnded {
            source: REQUESTED,
        }))
    );
    assert_eq!(link.recv().await.map(|_| ()), Err(REQUESTED));
    assert_eq!(old.accept().await.map(|_| ()), Err(REQUESTED));
    assert!(now_or_never(new.accept()).is_none());
    peer.send_to(b"replacement", new.local).unwrap();
    let replacement = accepted(&new);
    assert_eq!(received_on(&replacement).await, b"replacement");
    drop((source, clone, old, link));
    peer.send_to(b"still listening", new.local).unwrap();
    assert_eq!(received_on(&replacement).await, b"still listening");
}

#[tokio::test(start_paused = true)]
async fn ending_twice_keeps_the_first_reason() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    server.end();
    server.end();
    assert_eq!(server.ended().await, REQUESTED);
    // the address removed after the end does not change why it ended
    remove_address(&lab, host, "198.51.100.1");
    assert_eq!(server.ended().await, REQUESTED);
}

#[tokio::test(start_paused = true)]
async fn ending_after_the_address_was_removed_keeps_the_removal_as_the_reason() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    let mut source = server
        .external_address_source(addr("198.51.100.2:1000"))
        .unwrap();
    remove_address(&lab, host, "198.51.100.1");
    lab.net
        .add_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: server.local.ip(),
            },
        )
        .expect("restored");
    let replacement = lab.bind(host, lab.internet, "198.51.100.1:1000");
    server.end();
    assert_eq!(server.ended().await, ADDRESS_REMOVED);
    assert_eq!(
        now_or_never(source.next_change()),
        Some(Err(ExternalAddressWatchError::BindingEnded {
            source: ADDRESS_REMOVED,
        }))
    );
    drop((source, server));
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"new", replacement.local_addr()).unwrap();
    assert_eq!(received(&replacement).payload, &b"new"[..]);
}

#[tokio::test(start_paused = true)]
async fn removing_the_address_ends_the_binding_with_the_removal_as_the_reason() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    let ended = server.ended();
    assert!(now_or_never(server.ended()).is_none(), "not yet");
    remove_address(&lab, host, "198.51.100.1");
    assert_eq!(ended.await, ADDRESS_REMOVED);
    assert_eq!(server.ended().await, ADDRESS_REMOVED);
    assert_eq!(
        server.connect(addr("198.51.100.3:1000")).await.map(|_| ()),
        Err(SocketLinkConnectError::Ended {
            source: ADDRESS_REMOVED
        })
    );
}

#[tokio::test(start_paused = true)]
async fn what_waits_on_the_binding_wakes_when_its_holder_ends_it() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let link = server
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    let (accepted, received, link_ended, binding_ended, ending) = tokio::join!(
        async { server.accept().await.map(|_| ()) },
        async { link.recv().await.map(|_| ()) },
        link.ended(),
        server.ended(),
        async {
            tokio::task::yield_now().await;
            server.end();
        }
    );
    assert_eq!(accepted, Err(REQUESTED));
    assert_eq!(received, Err(REQUESTED));
    assert_eq!(link_ended, REQUESTED);
    assert_eq!(binding_ended, REQUESTED);
    let () = ending;
}

#[tokio::test(start_paused = true)]
async fn dropping_the_binding_does_not_end_it() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let link = server
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    let ended = link.ended();
    drop(server);
    assert!(stays_pending(ended).await, "the link goes on");
    send_on(&link, b"still sends").await;
}

#[tokio::test(start_paused = true)]
async fn a_link_beside_has_the_same_local_end_and_the_given_peer() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let first = link_binding(&lab, lab.internet, "198.51.100.2:1000");
    let second = link_binding(&lab, lab.internet, "198.51.100.3:1000");
    let link = client.connect(first.local).await.expect("a link");
    let beside = link
        .connect_beside(second.local)
        .expect("a link can be got beside")
        .await
        .expect("a link");
    assert_eq!(beside.id().binding, *client.id());
    assert_eq!(beside.id().local, client.local);
    assert_eq!(beside.id().peer, second.local);
    send_on(&beside, b"to the second").await;
    let at_second = accepted(&second);
    assert_eq!(received_on(&at_second).await, b"to the second");
    assert!(
        now_or_never(first.accept()).is_none(),
        "nothing went to the first"
    );
    // what the second sends back is received on the link beside
    send_on(&at_second, b"back").await;
    assert_eq!(received_on(&beside).await, b"back");
}

#[tokio::test(start_paused = true)]
async fn a_link_beside_to_the_same_peer_is_that_link() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = addr("198.51.100.2:1000");
    let link = client.connect(server).await.expect("a link");
    let again = link
        .connect_beside(server)
        .expect("a link can be got beside")
        .await
        .expect("a link");
    assert_eq!(again.id(), link.id());
    let from_binding = client.connect(server).await.expect("a link");
    assert_eq!(from_binding.id(), link.id());
    // a link that the binding gives later for another peer is got beside too
    let other = addr("198.51.100.3:1000");
    let beside = link
        .connect_beside(other)
        .expect("a link can be got beside")
        .await
        .expect("a link");
    let from_binding = client.connect(other).await.expect("a link");
    assert_eq!(beside.id(), from_binding.id());
}

#[tokio::test(start_paused = true)]
async fn a_link_beside_to_a_peer_that_sent_first_takes_it_from_the_waiting() {
    let lab = Lab::new(1);
    let server = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    let known = lab.socket(lab.internet, "198.51.100.3:1000");
    known.send_to(b"first", server.local).expect("sent");
    let link = accepted(&server);
    peer.send_to(b"hi", server.local).expect("sent");
    let beside = link
        .connect_beside(peer.local_addr())
        .expect("a link can be got beside")
        .await
        .expect("a link");
    assert_eq!(received_on(&beside).await, b"hi");
    assert!(
        now_or_never(server.accept()).is_none(),
        "taken, not waiting"
    );
}

#[tokio::test(start_paused = true)]
async fn no_link_can_be_got_beside_a_link_to_a_peer_of_another_ip_version() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let link = client
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    assert!(link.connect_beside(addr("[2001:db8::1]:1000")).is_none());
}

#[tokio::test(start_paused = true)]
async fn no_link_can_be_got_beside_a_link_of_an_ended_binding() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let ended_by_holder = link_binding(&lab, lab.internet, "198.51.100.5:1000");
    let by_holder = ended_by_holder
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    let removed = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_bound();
    let by_removal = removed
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    assert!(
        by_holder
            .connect_beside(addr("198.51.100.3:1000"))
            .is_some()
    );

    ended_by_holder.end();
    remove_address(&lab, host, "198.51.100.1");

    assert!(
        by_holder
            .connect_beside(addr("198.51.100.3:1000"))
            .is_none()
    );
    assert!(
        by_removal
            .connect_beside(addr("198.51.100.3:1000"))
            .is_none()
    );
}
