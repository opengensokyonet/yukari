//! A direct path through a NAT that forgets its mapping sooner than the
//! orchestrator's keepalive comes. Only the NAT of the server's direct
//! interface is short lived; the forwarder path crosses other NATs.

use core::{net::SocketAddr, time::Duration};

use sakuya_connection_multipath::paths::State as PathState;
use sakuya_wire_multipath::path_id::PathId;
use yukari_memory_network::{
    DatagramOutcome, DropCause, FilteringBehavior, GatewayBehavior, HostId, RealmAddress,
};

use crate::common::{Lab, addr, home_router, ip};
use crate::hole_punching::harness::{ExternalRig, RigConfig, register_forwarder, run, wait_until};

const NAT_TIMEOUT: Duration = Duration::from_secs(5);

struct Setup {
    lab: Lab,
    fwd_host: HostId,
    fwd_addr: SocketAddr,
    direct: SocketAddr,
    rig: ExternalRig,
}

/// Connects and punches path 1 to the server's direct interface, whose NAT
/// lets any peer in while it holds the mapping.
async fn punch(seed: u64) -> Setup {
    let lab = Lab::new(seed);
    let fwd_host = lab.host(lab.internet, "192.0.2.1");
    let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
    let fwd_addr = fwd.local_addr();
    let short_lived = GatewayBehavior {
        filtering: FilteringBehavior::EndpointIndependent,
        mapping_timeout: NAT_TIMEOUT,
        filtering_timeout: NAT_TIMEOUT,
        ..home_router()
    };
    let (_, server_lan) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
    let (_, direct_lan) = lab.nat_behind(lab.internet, "203.0.113.20", short_lived);
    let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());

    let observer = lab.socket(lab.internet, "198.51.100.99:9999");
    let server_host = lab.host(server_lan, "192.168.1.10");
    lab.net
        .add_host_address(
            server_host,
            RealmAddress {
                realm: direct_lan,
                ip: ip("192.168.20.10"),
            },
        )
        .unwrap();
    let forwarder_sock = lab.bind(server_host, server_lan, "192.168.1.10:40000");
    let direct_sock = lab.bind(server_host, direct_lan, "192.168.20.10:40000");
    let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
    direct_sock.send_to(b"stun", observer.local_addr()).unwrap();
    register_forwarder(&forwarder_sock, fwd_addr);

    let mut cfg = RigConfig::standard(
        forwarder_sock.into_link_binding(),
        client_sock.into_link_binding(),
        fwd_addr,
    );
    cfg.server_bindings = vec![
        (cfg.server_bindings.remove(0).0, None),
        (direct_sock.into_link_binding(), Some(observer.local_addr())),
    ];
    let rig = ExternalRig::start(cfg, Some(fwd)).await;
    let path = PathId::new(1);
    rig.wait_path_open_and_validated(path).await;
    let direct = addr("203.0.113.20:40000");
    assert_eq!(rig.client_active_peer(path), Some(direct));
    Setup {
        lab,
        fwd_host,
        fwd_addr,
        direct,
        rig,
    }
}

fn lost_to_expired_mapping(lab: &Lab, mark: usize, direct: SocketAddr) -> bool {
    lab.net.fates()[mark..].iter().any(|f| {
        f.destination == direct
            && matches!(f.outcome, DatagramOutcome::Dropped(DropCause::NoMapping))
    })
}

#[test]
fn idle_direct_path_past_nat_timeout_falls_back_to_forwarder() {
    run(async {
        let Setup {
            lab,
            fwd_addr,
            direct,
            rig,
            ..
        } = punch(110).await;
        let path = PathId::new(1);
        let mark = lab.net.fates().len();

        // The keepalive comes after the NAT has forgotten the mapping, which
        // only a datagram from the server could make again.
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(
            lost_to_expired_mapping(&lab, mark, direct),
            "the keepalive should find no mapping at {direct}"
        );
        assert_eq!(rig.client_path_state(path), Some(PathState::Open));

        tokio::time::sleep(Duration::from_secs(20)).await;
        wait_until("path 1 given up on both ends", || {
            rig.client_path_state(path).is_none() && rig.server_path_state(path).is_none()
        })
        .await;

        // What the observer saw ended with the mapping, so the server withdrew
        // the candidate and there is nothing to punch again.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(rig.lend_client(|g| {
            let candidates = g.candidates().expect("negotiated");
            candidates
                .effective_candidates()
                .iter()
                .all(|c| c.address != direct)
        }));
        assert_eq!(
            rig.client_path_state(PathId::new(2)),
            Some(PathState::Prepared)
        );

        let fallback = lab.net.fates().len();
        assert_eq!(rig.client.ask(b"fallback-c2s").await, b"echo:fallback-c2s");
        assert_eq!(rig.server.ask(b"fallback-s2c").await, b"echo:fallback-s2c");
        assert!(lab.net.fates()[fallback..].iter().any(|f| {
            f.destination == fwd_addr && matches!(f.outcome, DatagramOutcome::Delivered { .. })
        }));
        assert_eq!(rig.client.closed(), None);
        assert_eq!(rig.server.closed(), None);

        rig.shut_down().await;
    });
}

#[test]
fn traffic_both_ways_keeps_direct_path_past_nat_timeout() {
    run(async {
        let Setup {
            lab,
            fwd_host,
            direct,
            mut rig,
            ..
        } = punch(111).await;
        let path = PathId::new(1);
        // With the forwarder gone, the application's data takes path 1.
        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, path)
            .await;
        let mark = lab.net.fates().len();

        // Longer than the consent timeout, in steps shorter than the NAT's.
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(rig.client.ask(b"c2s").await, b"echo:c2s");
            assert_eq!(rig.server.ask(b"s2c").await, b"echo:s2c");
        }

        assert!(!lost_to_expired_mapping(&lab, mark, direct));
        assert_eq!(rig.client_path_state(path), Some(PathState::Open));
        assert_eq!(rig.server_path_state(path), Some(PathState::Open));
        assert_eq!(rig.client_active_peer(path), Some(direct));

        rig.shut_down().await;
    });
}
