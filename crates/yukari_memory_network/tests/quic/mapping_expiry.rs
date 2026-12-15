//! What a connection through the forwarder meets when the routers' mappings
//! time out for want of traffic.
//!
//! The routers hold a mapping for [`MAPPING_TIMEOUT`] after the last
//! datagram the inside sent out (RFC 4787 section 4.3, outbound refresh
//! only), shorter than the idle timeout of the connections: a connection that
//! is silent for that long has no path through the forwarder, though it has
//! not ended.

use core::time::Duration;

use yukari_memory_network::DropReason;

use super::{
    scene::{Scene, delivered_to, dropped},
    support::{Closed, DEADLINE, IDLE_TIMEOUT, run},
    world::{CLIENT_EXTERNAL, MAPPING_TIMEOUT, SERVER_EXTERNAL},
};
use crate::common::addr;

/// How long a request that cannot arrive is given.
const GIVE_UP: Duration = Duration::from_secs(5);

#[test]
fn after_the_mapping_timeout_a_request_of_the_client_is_lost_at_the_servers_router() {
    run(async {
        let scene = Scene::with_routers().await;
        tokio::time::sleep(MAPPING_TIMEOUT).await;

        let answer = scene.connection.client.ask_for(b"late", GIVE_UP).await;
        assert_eq!(answer, None, "no answer comes");

        // The client's router makes a new mapping for the request, which
        // reaches the forwarder, which sends it on to the server's address;
        // the server's router holds no mapping for that port any more.
        let fates = scene.fates();
        let server_external = addr(SERVER_EXTERNAL);
        let lost = dropped(&fates);
        assert!(!lost.is_empty());
        for (fate, reason) in &lost {
            assert_eq!(fate.destination, server_external, "{fate:?}");
            assert_eq!(*reason, DropReason::NoMapping, "{fate:?}");
        }
        assert_eq!(delivered_to(&fates, server_external), 0);
        assert_eq!(delivered_to(&fates, addr(CLIENT_EXTERNAL)), 0);
        assert!(scene.connection.client.closed().is_none());
        assert!(scene.connection.server.closed().is_none());
    });
}

#[test]
fn after_the_mapping_timeout_a_request_of_the_server_is_lost_at_the_clients_router() {
    run(async {
        let scene = Scene::with_routers().await;
        tokio::time::sleep(MAPPING_TIMEOUT).await;

        let answer = scene.connection.server.ask_for(b"late", GIVE_UP).await;
        assert_eq!(answer, None, "no answer comes");

        let fates = scene.fates();
        let client_external = addr(CLIENT_EXTERNAL);
        let lost = dropped(&fates);
        assert!(!lost.is_empty());
        for (fate, reason) in &lost {
            assert_eq!(fate.destination, client_external, "{fate:?}");
            assert_eq!(*reason, DropReason::NoMapping, "{fate:?}");
        }
        assert_eq!(delivered_to(&fates, client_external), 0);
        assert_eq!(delivered_to(&fates, addr(SERVER_EXTERNAL)), 0);
    });
}

#[test]
fn a_connection_that_stays_without_a_path_ends_by_its_idle_timeout() {
    run(async {
        let scene = Scene::with_routers().await;
        tokio::time::sleep(MAPPING_TIMEOUT).await;
        let request = scene.connection.client.ask_later(b"late");

        // Both sides give the connection up after their idle timeout, which
        // each takes from the last datagram it received or the first it sent
        // after that: the client's request ends in the error of the layer.
        let deadline = IDLE_TIMEOUT * 2;
        let client = scene.connection.client.closed_within(deadline).await;
        let server = scene.connection.server.closed_within(deadline).await;
        assert_eq!(client, Some(Closed::IdleTimeout));
        assert_eq!(server, Some(Closed::IdleTimeout));
        let answer = request.await.expect("the application answers");
        assert!(answer.is_err(), "{answer:?}");
    });
}

#[test]
fn the_path_comes_back_when_the_other_side_sends_too() {
    run(async {
        let scene = Scene::with_routers().await;
        tokio::time::sleep(MAPPING_TIMEOUT).await;
        let Scene { connection, .. } = &scene;

        // The client's request makes its router's mapping afresh, and the
        // server's router drops what the forwarder sends on.
        let mut request = connection.client.ask_later(b"late");
        tokio::time::sleep(GIVE_UP).await;
        assert!(request.try_recv().is_err(), "no answer yet");

        // The server's request makes its router's mapping afresh: it reaches
        // the client, whose router has the filter of the client's request.
        assert_eq!(connection.server.ask(b"back").await, b"echo:back");
        let answer = tokio::time::timeout(DEADLINE, request)
            .await
            .expect("the client's request is answered after a retransmission")
            .expect("the application answers");
        assert_eq!(answer.unwrap(), b"echo:late");
        assert!(connection.client.closed().is_none());
    });
}

#[test]
fn traffic_within_the_timeout_keeps_the_path_beyond_the_idle_timeout() {
    run(async {
        let scene = Scene::with_routers().await;
        let step = MAPPING_TIMEOUT / 2;
        let rounds = (IDLE_TIMEOUT.as_secs() * 2 / step.as_secs()) as usize;
        for round in 0..rounds {
            tokio::time::sleep(step).await;
            let request = format!("round {round}");
            let answer = scene.connection.client.ask(request.as_bytes()).await;
            assert_eq!(answer, [b"echo:".as_slice(), request.as_bytes()].concat());
        }
        assert!(
            dropped(&scene.fates()).is_empty(),
            "{:?}",
            dropped(&scene.fates())
        );
        assert!(scene.connection.client.closed().is_none());
    });
}
