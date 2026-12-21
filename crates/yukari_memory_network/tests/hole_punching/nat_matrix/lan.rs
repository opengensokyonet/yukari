#[test]
fn same_nat_lan_host_candidate_connects_directly() {
    use sakuya_wire_multipath::path_id::PathId;
    use yukari_address::shared::LocalPunchAddress;
    use yukari_memory_network::{
        DatagramOutcome, FilteringBehavior, GatewayBehavior, Hairpinning, MappingBehavior,
        MappingRefresh, PortAssignment, Translation,
    };

    use super::harness::{ExternalRig, RigConfig, register_forwarder, run, wait_until};
    use crate::common::{Lab, TIMEOUT, addr};

    run(async {
        let lab = Lab::new(60);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let shared_nat = GatewayBehavior {
            translation: Translation::Nat44 {
                mapping: MappingBehavior::EndpointIndependent,
                port_assignment: PortAssignment::Sequential,
                hairpinning: Hairpinning::Unsupported,
            },
            filtering: FilteringBehavior::AddressAndPortDependent,
            refresh: MappingRefresh::OutboundOnly,
            mapping_timeout: TIMEOUT,
            filtering_timeout: TIMEOUT,
        };
        let (_, home) = lab.nat_behind(lab.internet, "203.0.113.7", shared_nat);

        let server_sock = lab.socket(home, "192.168.1.10:40000");
        let client_sock = lab.socket(home, "192.168.1.11:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let server_local = server_sock.local_addr();
        let client_local = client_sock.local_addr();
        let fwd_addr = fwd.local_addr();

        // Publish only the host's private LAN Punch candidate (not the NAT external mapping).
        let cfg = RigConfig {
            server_bindings: vec![(server_sock.into_link_binding(), None)],
            client_binding: (client_sock.into_link_binding(), Some(fwd_addr)),
            ..RigConfig::standard(
                lab.socket(home, "192.168.1.99:49999").into_link_binding(),
                lab.socket(home, "192.168.1.98:49998").into_link_binding(),
                fwd_addr,
            )
        };
        let mut rig = ExternalRig::start(cfg, Some(fwd)).await;

        rig.server_table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: server_local,
                local: server_local,
            }]);

        rig.wait_path_open_and_validated(PathId::new(1)).await;
        assert_eq!(rig.client_active_peer(PathId::new(1)), Some(server_local));
        assert_eq!(rig.server_active_peer(PathId::new(1)), Some(client_local));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;

        // Confirm another direct round-trip stays strictly within the LAN realm.
        let mark = lab.net.fates().len();
        assert_eq!(rig.client.ask(b"lan-only").await, b"echo:lan-only");
        wait_until("lan fates recorded", || lab.net.fates().len() > mark).await;
        let nat_ext_ip = addr("203.0.113.7:1").ip();
        for fate in &lab.net.fates()[mark..] {
            assert!(
                matches!(fate.outcome, DatagramOutcome::Delivered { .. }),
                "unexpected drop on LAN: {fate:?}"
            );
            assert_ne!(fate.source.ip(), nat_ext_ip);
            assert_ne!(fate.destination.ip(), nat_ext_ip);
            assert_ne!(fate.source, fwd_addr);
            assert_ne!(fate.destination, fwd_addr);
        }

        rig.shut_down().await;
    });
}
