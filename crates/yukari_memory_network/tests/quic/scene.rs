//! A connection between the server and the client through the forwarder,
//! as the scenarios of idle and restarting routers start from.

use core::{net::SocketAddr, time::Duration};

use yukari_memory_network::{
    DatagramFate, DatagramOutcome, DropCause, FORWARDER_REGISTRATION_PAYLOAD,
};

use super::{
    support::{Connection, Endpoints},
    world::{World, router, world},
};
use crate::common::TestLinkBinding;

/// How long the scene lets the connection rest after its first exchange, so
/// that the acknowledgements owed have gone out, well within the routers'
/// timeouts.
pub const SETTLE: Duration = Duration::from_secs(1);

pub struct Scene {
    pub world: World,
    pub endpoints: Endpoints,
    pub connection: Connection,
    /// The server's binding, which the endpoint also has.
    pub server_binding: TestLinkBinding,
    /// How many datagrams the network had seen when the scene was ready.
    mark: usize,
}

impl Scene {
    /// A server behind a router of `server_router` and a client behind a
    /// router of [`router`]: the server registers with the forwarder from its
    /// socket, the endpoints take the sockets as link bindings, the client
    /// connects to the forwarder, and one request and its answer cross.
    pub async fn new(server_router: yukari_memory_network::GatewayBehavior) -> Self {
        let (world, server_socket, client_socket) = world(1, server_router);
        server_socket
            .send_to(FORWARDER_REGISTRATION_PAYLOAD, world.forwarder.local_addr())
            .expect("the registration is sent");
        let server_binding = server_socket.into_link_binding();
        let mut endpoints =
            Endpoints::start(server_binding.clone(), client_socket.into_link_binding());
        let connection = endpoints.connect(world.forwarder.local_addr()).await;
        assert_eq!(connection.client.ask(b"ping").await, b"echo:ping");
        tokio::time::sleep(SETTLE).await;
        let mark = world.lab.net.fates().len();
        Self {
            world,
            endpoints,
            connection,
            server_binding,
            mark,
        }
    }

    /// A scene with routers of [`router`] on both sides.
    pub async fn with_routers() -> Self {
        Self::new(router()).await
    }

    /// The fates of the datagrams sent since the scene was ready, in order.
    pub fn fates(&self) -> Vec<DatagramFate> {
        self.world.lab.net.fates().split_off(self.mark)
    }
}

/// The datagrams among `fates` that were dropped, with the reason.
pub fn dropped(fates: &[DatagramFate]) -> Vec<(DatagramFate, DropCause)> {
    fates
        .iter()
        .filter_map(|fate| match fate.outcome {
            DatagramOutcome::Dropped(reason) => Some((*fate, reason)),
            DatagramOutcome::Delivered { .. } => None,
        })
        .collect()
}

/// How many of `fates` were delivered, of those sent to `destination`.
pub fn delivered_to(fates: &[DatagramFate], destination: SocketAddr) -> usize {
    fates
        .iter()
        .filter(|fate| {
            fate.destination == destination
                && matches!(fate.outcome, DatagramOutcome::Delivered { .. })
        })
        .count()
}
