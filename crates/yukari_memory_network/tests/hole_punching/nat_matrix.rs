//! Cross-NAT end-to-end hole-punching matrix tests.

use core::time::Duration;

use sakuya_wire_multipath::path_id::PathId;
use yukari_memory_network::{
    Attachment, FilteringBehavior, GatewayBehavior, Impairment, IpVersion, MappingBehavior,
    MappingRefresh, PortAssignment, Translation,
};

use super::harness::{ExternalRig, RigConfig, register_forwarder, run};
use crate::common::{Lab, TIMEOUT, addr, home_router, ip, nat};

mod relay_only;
mod short_timeout;

fn seq_nat(mapping: MappingBehavior, filtering: FilteringBehavior) -> GatewayBehavior {
    nat(mapping, filtering, PortAssignment::Sequential)
}

#[test]
fn public_and_single_nat_direct_punch() {
    // 1) Public <-> Public
    run(async {
        let lab = Lab::new(10);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let server_sock = lab.socket(lab.internet, "198.51.100.1:40000");
        let client_sock = lab.socket(lab.internet, "198.51.100.2:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let server_addr = server_sock.local_addr();
        let client_addr = client_sock.local_addr();
        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(server_addr));
        assert_eq!(rig.server_active_peer(PathId::new(1)), Some(client_addr));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });

    // 2) Single NAT (EI/APD) client <-> Public server
    run(async {
        let lab = Lab::new(11);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());
        let server_sock = lab.socket(lab.internet, "198.51.100.1:40000");
        let client_sock = lab.socket(client_lan, "192.168.1.10:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let server_addr = server_sock.local_addr();
        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(server_addr));
        let client_ext = rig.server_active_peer(PathId::new(1)).unwrap();
        assert_eq!(client_ext.ip(), ip("203.0.113.8"));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}

#[test]
fn dual_home_router_punches_directly() {
    run(async {
        let lab = Lab::new(12);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let (_, server_lan) = lab.nat_behind(lab.internet, "203.0.113.7", home_router());
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", home_router());
        let server_sock = lab.socket(server_lan, "192.168.1.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        // Both NATs keep the ports, toward the peer as toward the forwarder.
        assert_eq!(
            rig.client_active_peer(PathId::new(1)),
            Some(addr("203.0.113.7:40000"))
        );
        assert_eq!(
            rig.server_active_peer(PathId::new(1)),
            Some(addr("203.0.113.8:40001"))
        );

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}

#[test]
fn rfc4787_dual_nat_matrix() {
    let cases = [
        (
            "EI/EI <-> EI/EI",
            FilteringBehavior::EndpointIndependent,
            FilteringBehavior::EndpointIndependent,
        ),
        (
            "EI/AD <-> EI/AD",
            FilteringBehavior::AddressDependent,
            FilteringBehavior::AddressDependent,
        ),
        (
            "EI/APD <-> EI/APD",
            FilteringBehavior::AddressAndPortDependent,
            FilteringBehavior::AddressAndPortDependent,
        ),
    ];

    for (idx, (_label, server_filter, client_filter)) in cases.into_iter().enumerate() {
        run(async move {
            let lab = Lab::new(20 + idx as u64);
            let fwd_host = lab.host(lab.internet, "192.0.2.1");
            let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

            let (server_gw, server_lan) = lab.nat_behind(
                lab.internet,
                "203.0.113.7",
                seq_nat(MappingBehavior::EndpointIndependent, server_filter),
            );
            let (client_gw, client_lan) = lab.nat_behind(
                lab.internet,
                "203.0.113.8",
                seq_nat(MappingBehavior::EndpointIndependent, client_filter),
            );
            for gw in [server_gw, client_gw] {
                lab.net
                    .set_impairment(
                        Attachment::GatewayUplink(gw),
                        Impairment {
                            delay: Duration::from_millis(2),
                            ..Impairment::default()
                        },
                    )
                    .unwrap();
            }

            let server_sock = lab.socket(server_lan, "192.168.1.10:40000");
            let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
            register_forwarder(&server_sock, fwd.local_addr());

            let mut rig = ExternalRig::start(
                RigConfig::standard(
                    server_sock.into_link_binding(),
                    client_sock.into_link_binding(),
                    fwd.local_addr(),
                ),
                Some(fwd),
            )
            .await;

            rig.wait_path_open_and_validated(PathId::new(1)).await;
            let s_peer = rig.client_active_peer(PathId::new(1)).unwrap();
            let c_peer = rig.server_active_peer(PathId::new(1)).unwrap();
            assert_eq!(s_peer.ip(), ip("203.0.113.7"));
            assert_eq!(c_peer.ip(), ip("203.0.113.8"));

            rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
                .await;
            rig.shut_down().await;
        });
    }
}

#[test]
fn symmetric_nat_auto_activates_new_peer_address() {
    run(async {
        let lab = Lab::new(30);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let (_, server_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.7",
            seq_nat(
                MappingBehavior::AddressAndPortDependent,
                FilteringBehavior::AddressAndPortDependent,
            ),
        );
        let (_, client_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.8",
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
            ),
        );

        let server_sock = lab.socket(server_lan, "192.168.1.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        let c_orig = rig.forwarder.as_ref().unwrap().entity().unwrap();
        let client_ext_a = rig.forwarder.as_ref().unwrap().client().unwrap();

        rig.wait_path_open_and_validated(PathId::new(1)).await;

        let c_prime = rig
            .client_active_peer(PathId::new(1))
            .expect("client path 1 active peer");
        assert_eq!(c_prime.ip(), c_orig.ip());
        assert_ne!(
            c_prime, c_orig,
            "symmetric NAT must produce C' != C ({c_prime} vs {c_orig})"
        );
        assert_eq!(rig.server_active_peer(PathId::new(1)), Some(client_ext_a));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(c_prime));
        rig.shut_down().await;
    });
}

#[test]
fn double_nat_cgnat_and_home_nat_punches_through() {
    run(async {
        let lab = Lab::new(40);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let nat_ei_apd = || {
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::AddressAndPortDependent,
            )
        };

        let (_, server_cgnat) = lab.nat_behind(lab.internet, "203.0.113.7", nat_ei_apd());
        let (_, server_home) = lab.nat_behind(server_cgnat, "100.64.1.1", nat_ei_apd());

        let (_, client_cgnat) = lab.nat_behind(lab.internet, "203.0.113.8", nat_ei_apd());
        let (_, client_home) = lab.nat_behind(client_cgnat, "100.64.2.1", nat_ei_apd());

        let server_sock = lab.socket(server_home, "192.168.1.10:40000");
        let client_sock = lab.socket(client_home, "192.168.1.10:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(
            rig.client_active_peer(PathId::new(1)).map(|a| a.ip()),
            Some(ip("203.0.113.7"))
        );
        assert_eq!(
            rig.server_active_peer(PathId::new(1)).map(|a| a.ip()),
            Some(ip("203.0.113.8"))
        );

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}

#[test]
fn ipv6_stateful_firewall_punches_through() {
    run(async {
        let lab = Lab::new(50);
        let public6 = lab.net.add_realm(IpVersion::V6);
        let fw_behavior = GatewayBehavior {
            translation: Translation::None,
            filtering: FilteringBehavior::AddressAndPortDependent,
            refresh: MappingRefresh::OutboundOnly,
            mapping_timeout: TIMEOUT,
            filtering_timeout: TIMEOUT,
        };
        let server_fw = lab.net.add_realm(IpVersion::V6);
        lab.net
            .add_gateway(server_fw, public6, ip("2001:db8::1"), fw_behavior)
            .unwrap();
        let client_fw = lab.net.add_realm(IpVersion::V6);
        lab.net
            .add_gateway(client_fw, public6, ip("2001:db8::2"), fw_behavior)
            .unwrap();

        let fwd_host = lab.host(public6, "2001:db8:2::1");
        let fwd = lab.bind_forwarder(fwd_host, public6, "[2001:db8:2::1]:443");
        let server_sock = lab.socket(server_fw, "[2001:db8:10::10]:40000");
        let client_sock = lab.socket(client_fw, "[2001:db8:20::10]:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let server_v6 = server_sock.local_addr();
        let client_v6 = client_sock.local_addr();

        let mut rig = ExternalRig::start(
            RigConfig::standard(
                server_sock.into_link_binding(),
                client_sock.into_link_binding(),
                fwd.local_addr(),
            ),
            Some(fwd),
        )
        .await;

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(server_v6));
        assert_eq!(rig.server_active_peer(PathId::new(1)), Some(client_v6));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, public6, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}

include!("nat_matrix/lan.rs");
