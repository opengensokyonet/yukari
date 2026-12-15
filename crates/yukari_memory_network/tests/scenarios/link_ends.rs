//! Sending, the size limit, and how a link ends.

use sakuya_link::MIN_DATAGRAM_SIZE;
use yukari_memory_network::{
    AddressRemovedError, DatagramOutcome, DropCause, RealmAddress, RecvError,
    SOCKET_LINK_MAX_DATAGRAM_SIZE, SocketLinkSendError,
};

use crate::{common::*, scenarios::steps::*};

fn batch<'a>(payloads: &'a [Vec<u8>]) -> Vec<OutgoingDatagram<'a>> {
    payloads
        .iter()
        .map(|payload| OutgoingDatagram {
            payload,
            ecn: EcnMarking::NotEct,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_batch_is_sent_in_order_and_accepted_as_a_whole() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = link_binding(&lab, lab.internet, "198.51.100.2:1000");
    let link = client.connect(*server.local()).await.expect("a link");
    let payloads = [b"a".to_vec(), b"b".to_vec(), Vec::new()];
    let acceptance = link.send(&batch(&payloads)).await.expect("accepted");
    assert_eq!(acceptance.count.get(), 3);
    let at_server = accepted(&server);
    for expected in [&b"a"[..], b"b", b""] {
        assert_eq!(received_on(&at_server).await, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_is_accepted_up_to_the_first_datagram_over_the_limit() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = link_binding(&lab, lab.internet, "198.51.100.2:1000");
    let link = client.connect(*server.local()).await.expect("a link");
    assert_eq!(link.max_datagram_size(), Ok(SOCKET_LINK_MAX_DATAGRAM_SIZE));
    let payloads = [
        vec![1; SOCKET_LINK_MAX_DATAGRAM_SIZE],
        vec![2; SOCKET_LINK_MAX_DATAGRAM_SIZE + 1],
        vec![3],
    ];
    let acceptance = link.send(&batch(&payloads)).await.expect("accepted");
    assert_eq!(acceptance.count.get(), 1);
    let error = link
        .send(&batch(&payloads[1..]))
        .await
        .expect_err("given up");
    assert_eq!(
        error,
        SocketLinkSendError::TooLarge {
            size: SOCKET_LINK_MAX_DATAGRAM_SIZE + 1,
            limit: SOCKET_LINK_MAX_DATAGRAM_SIZE
        }
    );
}

#[tokio::test(start_paused = true)]
async fn the_acceptance_is_stamped_with_the_clock() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let link = client
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    let before = tokio::time::Instant::now().into_std();
    tokio::time::advance(QUIET).await;
    let payloads = [vec![0]];
    let acceptance = link.send(&batch(&payloads)).await.expect("accepted");
    assert_eq!(
        acceptance.at,
        before + QUIET,
        "an instant of the network's clock"
    );
}

#[tokio::test(start_paused = true)]
async fn a_link_has_the_facts_of_a_network_in_memory() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let server = link_binding(&lab, lab.internet, "198.51.100.2:1000");
    let link = client.connect(*server.local()).await.expect("a link");
    assert!(!link.may_mark_ecn());
    assert_eq!(link.datagram_size_conclusion(), MIN_DATAGRAM_SIZE);
    link.record_datagram_size_confirmed(1400);
    let clone = link.clone();
    assert_eq!(clone.datagram_size_conclusion(), 1400);
    clone.record_datagram_size_lowered(100);
    assert_eq!(link.datagram_size_conclusion(), MIN_DATAGRAM_SIZE);
    assert!(stays_pending(link.max_datagram_size_changed()).await);
    send_on(&link, b"x").await;
    let at_server = accepted(&server);
    let datagram = at_server.recv().await.expect("a datagram");
    assert_eq!(datagram.arrival().ecn(), None);
    assert_eq!(datagram.link().id(), at_server.id());
}

#[tokio::test(start_paused = true)]
async fn a_datagram_that_the_network_drops_is_not_received() {
    let lab = Lab::new(1);
    let client = link_binding(&lab, lab.internet, "198.51.100.1:1000");
    let link = client
        .connect(addr("198.51.100.99:1000"))
        .await
        .expect("a link");
    send_on(&link, b"nowhere").await;
    assert_eq!(
        last_outcome(&lab.net),
        DatagramOutcome::Dropped(DropCause::NoRoute)
    );
}

#[tokio::test(start_paused = true)]
async fn removing_the_sockets_address_ends_its_links_and_binding() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_link_binding();
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"before", *server.local()).expect("sent");
    let link = accepted(&server);
    let other = server
        .connect(addr("198.51.100.3:1000"))
        .await
        .expect("a link");
    let ended = link.ended();
    assert!(now_or_never(link.ended()).is_none(), "not yet");
    lab.net
        .remove_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: ip("198.51.100.1"),
            },
        )
        .expect("removed");
    assert_eq!(
        ended.await,
        RecvError::AddressRemoved {
            source: AddressRemovedError
        }
    );
    assert_eq!(
        link.ended().await,
        RecvError::AddressRemoved {
            source: AddressRemovedError
        }
    );
    assert_eq!(
        other.recv().await.map(|_| ()),
        Err(RecvError::AddressRemoved {
            source: AddressRemovedError
        })
    );
    assert_eq!(
        server.accept().await.map(|_| ()),
        Err(RecvError::AddressRemoved {
            source: AddressRemovedError
        })
    );
    let payloads = [vec![1]];
    assert_eq!(
        link.send(&batch(&payloads)).await.map(|_| ()),
        Err(SocketLinkSendError::AddressRemoved {
            source: AddressRemovedError
        })
    );
}

#[tokio::test(start_paused = true)]
async fn a_datagram_that_came_before_the_removal_is_not_received_after_it() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_link_binding();
    let peer = lab.socket(lab.internet, "198.51.100.2:1000");
    peer.send_to(b"1", *server.local()).expect("sent");
    peer.send_to(b"2", *server.local()).expect("sent");
    let link = accepted(&server);
    let clone = link.clone();
    // the first is received, and the second is on the link by then
    assert_eq!(received_on(&link).await, b"1");
    lab.net
        .remove_host_address(
            host,
            RealmAddress {
                realm: lab.internet,
                ip: ip("198.51.100.1"),
            },
        )
        .expect("removed");
    let removed = Err(RecvError::AddressRemoved {
        source: AddressRemovedError,
    });
    assert_eq!(link.recv().await.map(|_| ()), removed);
    assert_eq!(clone.recv().await.map(|_| ()), removed);
}

#[tokio::test(start_paused = true)]
async fn a_pending_recv_and_a_pending_ended_wake_when_the_address_is_removed() {
    let lab = Lab::new(1);
    let host = lab.host(lab.internet, "198.51.100.1");
    let server = lab
        .bind(host, lab.internet, "198.51.100.1:1000")
        .into_link_binding();
    let link = server
        .connect(addr("198.51.100.2:1000"))
        .await
        .expect("a link");
    let remove = || {
        lab.net
            .remove_host_address(
                host,
                RealmAddress {
                    realm: lab.internet,
                    ip: ip("198.51.100.1"),
                },
            )
            .expect("removed");
    };
    let (received, ended, removal) = tokio::join!(
        async { link.recv().await.map(|_| ()) },
        link.ended(),
        async {
            tokio::task::yield_now().await;
            remove();
        }
    );
    assert_eq!(
        received,
        Err(RecvError::AddressRemoved {
            source: AddressRemovedError
        })
    );
    assert_eq!(
        ended,
        RecvError::AddressRemoved {
            source: AddressRemovedError
        }
    );
    let () = removal;
}
