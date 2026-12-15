//! The topology of the end-to-end tests: a server and a client, each on a
//! host behind a home router of its own, and a forwarder on the public
//! network.

use core::time::Duration;

use nitori_clock_tokio::TokioClock;
use yukari_memory_network::{Forwarder, GatewayBehavior, GatewayId};

use crate::common::{Lab, TestSocket, addr, home_router};

/// How long the routers hold a mapping or a filter after an outbound
/// datagram: shorter than the idle timeout of the connections, so that a
/// connection that is idle for it loses the path before it ends.
pub const MAPPING_TIMEOUT: Duration = Duration::from_secs(10);

/// The forwarder's address on the public network.
pub const FORWARDER: &str = "192.0.2.1:443";

/// The network, with what the tests reach into.
pub struct World {
    pub lab: Lab,
    pub forwarder: Forwarder<TokioClock>,
    /// The router of the server's host.
    pub server_gateway: GatewayId,
    /// The router of the client's host.
    pub client_gateway: GatewayId,
}

/// The address of the server's router on the public network, and the port the
/// server's socket has behind it: the forwarder sees the server there while the
/// router keeps the port.
pub const SERVER_EXTERNAL: &str = "203.0.113.7:40000";

/// The same for the client's.
pub const CLIENT_EXTERNAL: &str = "203.0.113.8:40001";

/// The behavior of the routers of the tests: [`home_router`] with the
/// timeouts of [`MAPPING_TIMEOUT`].
pub fn router() -> GatewayBehavior {
    GatewayBehavior {
        mapping_timeout: MAPPING_TIMEOUT,
        filtering_timeout: MAPPING_TIMEOUT,
        ..home_router()
    }
}

/// The network of the tests, with the sockets of the server and of the client.
/// Nothing has been sent yet; the forwarder knows neither.
pub fn world(seed: u64, server_router: GatewayBehavior) -> (World, TestSocket, TestSocket) {
    let lab = Lab::new(seed);
    let host = lab.host(lab.internet, "192.0.2.1");
    let forwarder = lab
        .net
        .bind_forwarder(host, lab.internet, addr(FORWARDER))
        .expect("a forwarder");
    let (server_gateway, server_side) = lab.nat_behind(lab.internet, "203.0.113.7", server_router);
    let (client_gateway, client_side) = lab.nat_behind(lab.internet, "203.0.113.8", router());
    let server = lab.socket(server_side, "192.168.1.10:40000");
    let client = lab.socket(client_side, "192.168.1.10:40001");
    let world = World {
        lab,
        forwarder,
        server_gateway,
        client_gateway,
    };
    (world, server, client)
}
