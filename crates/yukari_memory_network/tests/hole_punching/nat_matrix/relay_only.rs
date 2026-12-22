//! NAT pairs that hole punching cannot cross: at least one side maps a new,
//! random port for every destination, so the address the forwarder saw for it
//! does not reach it from its peer, and the connection stays on the forwarder.

use core::net::SocketAddr;

use sakuya_connection_multipath::{
    application::{AwaitPathValidation as _, PathValidationError},
    paths::State as PathState,
};
use sakuya_wire_multipath::path_id::PathId;
use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior, MappingBehavior, PortAssignment,
};

use crate::common::{Lab, addr, home_router, nat};
use crate::hole_punching::harness::{
    ExternalRig, RigConfig, register_forwarder, run, wait_until, within,
};

fn random_port_router() -> GatewayBehavior {
    nat(
        MappingBehavior::AddressAndPortDependent,
        FilteringBehavior::AddressAndPortDependent,
        PortAssignment::Random,
    )
}

/// The two hosts are in different private realms, so the addresses the
/// forwarder sees are the only candidates that lead anywhere.
///
/// The outcome does not depend on the ports the seed draws: a gateway gives a
/// port to one mapping at a time, so the mapping a random side makes toward its
/// peer cannot have the port of the one it holds toward the forwarder.
fn stays_on_forwarder(seed: u64, server_nat: GatewayBehavior, client_nat: GatewayBehavior) {
    run(async move {
        let lab = Lab::new(seed);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let fwd_addr = fwd.local_addr();
        let (_, server_lan) = lab.nat_behind(lab.internet, "203.0.113.7", server_nat);
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", client_nat);
        let server_local = addr("192.168.1.10:40000");
        let client_local = addr("192.168.2.10:40001");
        let server_sock = lab.socket(server_lan, "192.168.1.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
        register_forwarder(&server_sock, fwd_addr);

        let rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd_addr,
            ),
            Some(fwd),
        )
        .await;
        let forwarder = rig.forwarder.as_ref().unwrap();
        let server_reflexive = forwarder.entity().unwrap();
        let client_reflexive = forwarder.client().unwrap();

        // Two whole attempts: the first one fails, and so does the retry that
        // follows its backoff.
        for path in [PathId::new(1), PathId::new(2)] {
            wait_until(&format!("path {} is there to attempt", path.get()), || {
                rig.client_path_state(path).is_some()
            })
            .await;
            let client = within("client gives up", rig.client_conn.path_validated(path)).await;
            assert!(
                matches!(client, Err(PathValidationError::AddressNotValidated)),
                "client path {}: {client:?}",
                path.get()
            );
            let server = within("server gives up", rig.server_conn.path_validated(path)).await;
            assert!(
                matches!(server, Err(PathValidationError::AddressNotValidated)),
                "server path {}: {server:?}",
                path.get()
            );
        }

        let fates = lab.net.fates();
        let filtered = |from: SocketAddr, to: SocketAddr| {
            fates.iter().any(|f| {
                f.source == from
                    && f.destination == to
                    && matches!(f.outcome, DatagramOutcome::Dropped(DropCause::Filtered))
            })
        };
        assert!(
            filtered(client_local, server_reflexive),
            "no client probe toward {server_reflexive} was filtered"
        );
        assert!(
            filtered(server_local, client_reflexive),
            "no server probe toward {client_reflexive} was filtered"
        );

        let mark = fates.len();
        assert_eq!(rig.client.ask(b"relayed-c2s").await, b"echo:relayed-c2s");
        assert_eq!(rig.server.ask(b"relayed-s2c").await, b"echo:relayed-s2c");
        assert_eq!(rig.client.closed(), None);
        assert_eq!(rig.server.closed(), None);
        assert_eq!(rig.client_path_state(PathId::ZERO), Some(PathState::Open));
        assert_eq!(rig.server_path_state(PathId::ZERO), Some(PathState::Open));

        let fates = lab.net.fates();
        let delivered = |f: &&yukari_memory_network::DatagramFate| {
            matches!(f.outcome, DatagramOutcome::Delivered { .. })
        };
        // Over the whole run, no datagram of either host reached anything but
        // the forwarder, so no direct path can have been validated.
        let direct: Vec<_> = fates
            .iter()
            .filter(delivered)
            .filter(|f| f.source != fwd_addr && f.destination != fwd_addr)
            .collect();
        assert!(direct.is_empty(), "datagrams went direct: {direct:?}");
        for host in [client_local, server_local] {
            assert!(
                fates[mark..]
                    .iter()
                    .filter(delivered)
                    .any(|f| f.source == host && f.destination == fwd_addr),
                "nothing from {host} reached the forwarder"
            );
        }

        rig.shut_down().await;
    });
}

#[test]
fn random_port_server_stays_on_forwarder() {
    stays_on_forwarder(101, random_port_router(), home_router());
}

#[test]
fn random_port_client_stays_on_forwarder() {
    stays_on_forwarder(102, home_router(), random_port_router());
}

#[test]
fn random_port_on_both_sides_stays_on_forwarder() {
    stays_on_forwarder(103, random_port_router(), random_port_router());
}
