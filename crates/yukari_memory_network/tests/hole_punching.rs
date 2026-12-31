//! End-to-end cross-NAT hole-punching and lifecycle tests on
//! `yukari_memory_network`.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod common;

mod hole_punching {
    #[macro_use]
    mod endpoint;
    #[macro_use]
    mod harness;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;

    macro_rules! start_transport {
        ($side:ident, $started:expr, $handshake:expr, $tasks:expr) => {{
            let sakuya_test_support::driving::SharedStart { connection, driver } =
                crate::host::share($started, $handshake);
            $tasks.push(crate::host::spawn(driver));
            let observer =
                ConnectionHandle::new(connection.clone()).expect("shared driver already claimed");
            (connection, observer)
        }};
    }

    macro_rules! start_applications {
        ($server:expr, $client:expr, $server_ready:expr, $client_ready:expr, $tasks:expr) => {{
            let client_layer = within("client layer", $client_ready.established())
                .await
                .expect("client established");
            let server_layer = within("server layer", $server_ready.established())
                .await
                .expect("server established");
            (
                spawn_side!($server, server_layer),
                spawn_side!($client, client_layer),
            )
        }};
    }

    mod ceiling_policy;
    mod lifecycle;
    mod nat_matrix;
    mod rigs;
}

use yukari_test_support::host;
