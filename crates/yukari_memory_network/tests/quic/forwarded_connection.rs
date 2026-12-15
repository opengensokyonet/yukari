//! A client and a server, each behind a NAT, meet through the forwarder.

use crate::support::run;
use crate::{
    common::addr,
    scene::{Scene, delivered_to, dropped},
    support::DEADLINE,
    world::{CLIENT_EXTERNAL, SERVER_EXTERNAL},
};

#[test]
fn a_client_and_a_server_behind_nats_exchange_requests_through_the_forwarder() {
    run(async {
        let scene = Scene::with_routers().await;
        let Scene {
            world, connection, ..
        } = &scene;
        let server_external = addr(SERVER_EXTERNAL);
        let client_external = addr(CLIENT_EXTERNAL);

        // The forwarder saw the server's registration, and the client's
        // first datagram, as the routers give them.
        assert_eq!(world.forwarder.entity(), Some(server_external));
        assert_eq!(world.forwarder.client(), Some(client_external));

        // The client's request was answered (by `Scene::new`); now the
        // server opens a stream of its own.
        assert_eq!(connection.server.ask(b"pong").await, b"echo:pong");
        assert_eq!(
            connection.client.ask(b"ping again").await,
            b"echo:ping again"
        );

        // No datagram was lost, and none went between the two routers
        // directly: every one went to the forwarder or came from it.
        let fates = world.lab.net.fates();
        assert!(dropped(&fates).is_empty(), "{:?}", dropped(&fates));
        let forwarder = world.forwarder.local_addr();
        for fate in &fates {
            assert!(
                fate.source == forwarder || fate.destination == forwarder,
                "{fate:?}"
            );
        }
        assert!(delivered_to(&fates, server_external) > 0);
        assert!(delivered_to(&fates, client_external) > 0);
    });
}

#[test]
fn the_client_closes_the_connection_and_the_server_is_told() {
    run(async {
        let scene = Scene::with_routers().await;
        let connection = &scene.connection;
        connection.client.close(7);
        let server = connection
            .server
            .closed_within(DEADLINE)
            .await
            .expect("the server is told");
        assert!(
            server.contains("ApplicationErrorCode(VarInt(7))"),
            "the server's reason: {server}"
        );
        let client = connection
            .client
            .closed_within(DEADLINE)
            .await
            .expect("the client's connection ended");
        assert!(
            client.contains("AppClose(7)"),
            "the client's reason: {client}"
        );
        scene.endpoints.shut_down().await;
    });
}
