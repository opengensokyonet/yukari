//! The path from two bindings to a connected client and server of
//! [`composition`](crate::composition), with every type given.
//!
//! Nothing calls it. It makes this crate compile the code that sets up and
//! runs these connections; without optimization, rustc then links the test
//! targets to that code. Otherwise every target that starts one of these
//! connections compiles all of it again.

use core::{net::SocketAddr, num::NonZeroU32, time::Duration};

use nitori_clock_tokio::TokioClock;
use nitori_hetero::list::list;
use sakuya_connection::prelude::*;
use sakuya_connection::v1::{
    application_handles::connection::ConnectionHandle, retry::ContinueOnRetry,
};
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
};
use sakuya_test_support::{driving::SharedStart, network::MemoryBinding};

use crate::{
    composition::{
        Client, ClientChoices, ClientTokens, Parts, Primary, Server, ServerChoices, aead_tokens,
        endpoint_config, multipath_args, spawn_binding_driver, standard_client_yukari,
        standard_entity_yukari, target, thresholds,
    },
    host,
};

/// Listens on `accepting`, connects from `connecting` to `server`, and runs
/// both ends and their handshakes.
pub fn connect(
    accepting: MemoryBinding<TokioClock>,
    connecting: MemoryBinding<TokioClock>,
    server: SocketAddr,
) {
    let mut listening = host::server(
        endpoint_config(0),
        aead_tokens(),
        LoadStatelessRetryPolicy::new(CapacityFraction::new(1, NonZeroU32::MIN).unwrap()),
        Duration::from_secs(1),
    );
    let (_, driver) = listening
        .endpoint
        .add_accepting_binding::<_, Primary>(accepting, BindingDeclarations::default())
        .unwrap();
    spawn_binding_driver(driver);
    let endpoint = host::client(endpoint_config(0));
    let (handle, driver) = endpoint
        .add_connect_only_binding::<_, Primary>(connecting, BindingDeclarations::default())
        .unwrap();
    spawn_binding_driver(driver);

    host::spawn(async move {
        let config = ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                sakuya_endpoint_v1::v1::ConnectionConfig::<ClientChoices, Parts>::default(),
                multipath_args(true),
                standard_client_yukari(1),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let outgoing = handle.connect_link(server).await.unwrap();
        let outgoing = outgoing.configure::<Client>(config, target());
        let SharedStart { connection, driver } = host::share(
            outgoing.start().unwrap(),
            host::client_handshake(host::client_tickets()),
        );
        host::spawn(driver);
        let client = ConnectionHandle::new(connection).expect("shared driver already claimed");

        let config = ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                sakuya_endpoint_v1::v1::ConnectionConfig::<ServerChoices, Parts>::default(),
                multipath_args(true),
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let input = listening.incoming.recv().await.unwrap();
        let started = input.start::<Server>(config).unwrap();
        let SharedStart { connection, driver } = host::share(started, host::server_handshake());
        host::spawn(driver);
        let server = ConnectionHandle::new(connection).expect("shared driver already claimed");

        client.handshake_completed().await.unwrap();
        server.handshake_completed().await.unwrap();
    });
}
