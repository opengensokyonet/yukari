//! What a connection through the forwarder meets when a router restarts and
//! forgets its mappings.
//!
//! A restart is like the end of the idle timeout, at once: the router holds no
//! mapping and no filter. What differs is the port a new mapping gets, which
//! decides whether the forwarder still knows the server.

use core::time::Duration;

use sakuya_link::{ConnectingLinkBinding as _, EcnMarking, Link as _, OutgoingDatagram};
use yukari_memory_network::{
    DropReason, FORWARDER_REGISTRATION_PAYLOAD, GatewayBehavior, PortAllocation,
};

use super::{
    scene::{Scene, delivered_to, dropped},
    support::{DEADLINE, run},
    world::{CLIENT_EXTERNAL, SERVER_EXTERNAL, router},
};
use crate::common::addr;

/// How long a request that cannot arrive is given.
const GIVE_UP: Duration = Duration::from_secs(5);

fn restart_servers_router(scene: &Scene) {
    scene
        .world
        .lab
        .net
        .restart_gateway(scene.world.server_gateway)
        .expect("the gateway exists");
}

#[test]
fn after_the_servers_router_restarts_a_request_of_the_client_is_lost_until_the_server_sends() {
    run(async {
        let scene = Scene::with_routers().await;
        restart_servers_router(&scene);
        let connection = &scene.connection;

        // The router keeps the server's port, so the forwarder still sends
        // to the right address; but the router holds no mapping for it.
        let mut request = connection.client.ask_later(b"late");
        tokio::time::sleep(GIVE_UP).await;
        assert!(request.try_recv().is_err(), "no answer yet");
        let fates = scene.fates();
        let lost = dropped(&fates);
        assert!(!lost.is_empty());
        for (fate, reason) in &lost {
            assert_eq!(fate.destination, addr(SERVER_EXTERNAL), "{fate:?}");
            assert_eq!(*reason, DropReason::NoMapping, "{fate:?}");
        }
        assert_eq!(delivered_to(&fates, addr(SERVER_EXTERNAL)), 0);

        // What the server sends makes the mapping, and with it the path;
        // the client's request is retransmitted and answered.
        assert_eq!(connection.server.ask(b"back").await, b"echo:back");
        let answer = tokio::time::timeout(DEADLINE, request)
            .await
            .expect("the client's request is answered")
            .expect("the application answers");
        assert_eq!(answer.unwrap(), b"echo:late");
        assert!(connection.client.closed().is_none());
    });
}

#[test]
fn after_the_servers_router_restarts_a_request_of_the_server_goes_through() {
    run(async {
        let scene = Scene::with_routers().await;
        restart_servers_router(&scene);
        let connection = &scene.connection;

        assert_eq!(connection.server.ask(b"first").await, b"echo:first");
        assert_eq!(connection.client.ask(b"then").await, b"echo:then");
        assert!(dropped(&scene.fates()).is_empty());
        assert_eq!(
            scene.world.forwarder.entity(),
            Some(addr(SERVER_EXTERNAL)),
            "the forwarder still knows the server"
        );
    });
}

#[test]
fn after_the_clients_router_restarts_the_connection_goes_on() {
    run(async {
        let scene = Scene::with_routers().await;
        scene
            .world
            .lab
            .net
            .restart_gateway(scene.world.client_gateway)
            .expect("the gateway exists");
        let connection = &scene.connection;

        // The client's request makes the mapping again, with the same port,
        // and the filter for the forwarder that the server's answers need.
        assert_eq!(connection.client.ask(b"first").await, b"echo:first");
        assert_eq!(connection.server.ask(b"then").await, b"echo:then");
        assert!(dropped(&scene.fates()).is_empty());
        assert_eq!(scene.world.forwarder.client(), Some(addr(CLIENT_EXTERNAL)));
    });
}

/// A router that gives each new mapping the next port: after a restart the
/// server is behind another port.
fn sequential_router() -> GatewayBehavior {
    let router = router();
    let yukari_memory_network::Translation::Nat44 {
        mapping,
        hairpinning,
        ..
    } = router.translation
    else {
        panic!("the router translates");
    };
    GatewayBehavior {
        translation: yukari_memory_network::Translation::Nat44 {
            mapping,
            port_allocation: PortAllocation::Sequential,
            hairpinning,
        },
        ..router
    }
}

#[test]
fn a_new_external_port_of_the_server_needs_a_new_registration() {
    run(async {
        let scene = Scene::new(sequential_router()).await;
        let connection = &scene.connection;
        let forwarder = &scene.world.forwarder;
        let before = forwarder.entity().expect("the server registered");
        assert_ne!(
            before,
            addr(SERVER_EXTERNAL),
            "the port is not the socket's"
        );

        restart_servers_router(&scene);

        // The server's request comes out of a new port. The forwarder takes
        // it for a client, sends it on to the server's old address, and
        // there the router has no mapping.
        let mut request = connection.server.ask_later(b"first");
        tokio::time::sleep(GIVE_UP).await;
        assert!(request.try_recv().is_err(), "no answer yet");
        assert_eq!(forwarder.entity(), Some(before), "still the old port");
        let after = forwarder.client().expect("the forwarder saw the new port");
        assert_eq!(after.ip(), before.ip());
        assert_ne!(after.port(), before.port());
        let lost = dropped(&scene.fates());
        assert!(!lost.is_empty());
        for (fate, reason) in &lost {
            assert_eq!(fate.destination, before, "{fate:?}");
            assert_eq!(*reason, DropReason::NoMapping, "{fate:?}");
        }

        // The server registers again from the same socket, which its link to
        // the forwarder sends on; the forwarder knows the new address, and
        // the requests go through.
        let link = scene
            .server_binding
            .connect(forwarder.local_addr())
            .await
            .expect("a link to the forwarder");
        let batch = [OutgoingDatagram {
            payload: FORWARDER_REGISTRATION_PAYLOAD,
            ecn: EcnMarking::NotEct,
        }];
        link.send(&batch).await.expect("the registration is sent");
        assert_eq!(forwarder.entity(), Some(after));
        assert_eq!(connection.client.ask(b"then").await, b"echo:then");
        let answer = tokio::time::timeout(DEADLINE, request)
            .await
            .expect("the server's request is answered")
            .expect("the application answers");
        assert_eq!(answer.unwrap(), b"echo:first");
    });
}
