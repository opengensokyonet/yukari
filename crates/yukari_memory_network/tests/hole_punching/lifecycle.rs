//! Cross-NAT end-to-end lifecycle tests: candidate withdrawal retention,
//! consent timeout fallback, REQUEST_PAIRING / PAIRING_REQUIRED close,
//! network-change debounce + quota refill, and external driver parity.

use core::time::Duration;

use sakuya_connection::prelude::CloseConnection as _;
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::shared::LocalPunchAddress;
use yukari_connection::{
    policy::{AddressFilterPolicy, OrchestratorConfig},
    quota::{ProbeQuotaConfig, ReachabilityReserve},
};
use yukari_memory_network::{
    Attachment, DatagramOutcome, FilteringBehavior, GatewayBehavior, Impairment, MappingBehavior,
    PortAssignment,
};
use yukari_wire::error::PAIRING_REQUIRED;

use super::harness::{
    BuiltinRig, ExternalRig, RigConfig, max_candidates, register_forwarder, run, wait_until, within,
};
use crate::common::{Lab, ip, nat};

fn seq_nat(mapping: MappingBehavior, filtering: FilteringBehavior) -> GatewayBehavior {
    nat(mapping, filtering, PortAssignment::Sequential)
}

fn ei_apd() -> GatewayBehavior {
    seq_nat(
        MappingBehavior::EndpointIndependent,
        FilteringBehavior::AddressAndPortDependent,
    )
}

#[test]
fn withdrawn_candidate_stops_retry_until_higher_generation() {
    run(async {
        let lab = Lab::new(70);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let (_, server_fwd_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd());
        let (server_dir_gw, server_dir_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.20",
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
            ),
        );
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd());

        let observer = lab.socket(lab.internet, "198.51.100.99:9999");
        let server_host = lab.host(server_fwd_lan, "192.168.1.10");
        lab.net
            .add_host_address(
                server_host,
                yukari_memory_network::RealmAddress {
                    realm: server_dir_lan,
                    ip: ip("192.168.20.10"),
                },
            )
            .unwrap();
        let server_fwd_sock = lab.bind(server_host, server_fwd_lan, "192.168.1.10:40000");
        let server_dir_sock = lab.bind(server_host, server_dir_lan, "192.168.20.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");

        let c_dir = server_dir_sock
            .external_address(observer.local_addr())
            .unwrap();
        let server_dir_local = server_dir_sock.local_addr();
        register_forwarder(&server_fwd_sock, fwd.local_addr());

        let fwd_addr = fwd.local_addr();
        let mut cfg = RigConfig::standard(
            server_fwd_sock.into_link_binding(),
            client_sock.into_link_binding(),
            fwd_addr,
        );
        cfg.server_bindings = vec![
            (cfg.server_bindings.remove(0).0, None),
            (server_dir_sock.into_link_binding(), None),
        ];

        let mut rig = BuiltinRig::start(cfg, Some(fwd)).await;

        // Add propagation delay on forwarder and hold direct uplink down so PAIR_PATH(gen 1)
        // races cleanly against candidate withdrawal on the entity.
        lab.net
            .set_impairment(
                Attachment::Host {
                    host: fwd_host,
                    realm: lab.internet,
                },
                Impairment {
                    delay: Duration::from_millis(50),
                    ..Impairment::default()
                },
            )
            .unwrap();
        lab.net
            .set_connected(Attachment::GatewayUplink(server_dir_gw), false)
            .unwrap();

        rig.server_table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: c_dir,
                local: server_dir_local,
            }]);

        wait_until("client starts pairing path 1 for c_dir gen 1", || {
            rig.client_path_state(PathId::new(1))
                .is_some_and(|state| state != PathState::Prepared)
        })
        .await;

        // Drop the initial WITHDRAW packet at server_fwd_lan so c_dir (gen 1)
        // remains in client's CandidateTable when PATH_ABANDON(CANDIDATE_ADDRESS_WITHDRAWN)
        // arrives, proving withdrawn_blocked independently suppresses retries.
        lab.net
            .set_connected(
                Attachment::Host {
                    host: server_host,
                    realm: server_fwd_lan,
                },
                false,
            )
            .unwrap();
        rig.server_table.writer.set_local_punch_addresses([]);
        tokio::time::sleep(Duration::from_millis(1)).await;
        lab.net
            .set_connected(
                Attachment::Host {
                    host: server_host,
                    realm: server_fwd_lan,
                },
                true,
            )
            .unwrap();

        wait_until("client captures withdrawn block for gen 1", || {
            rig.lend_client(|g| {
                g.pairing().is_some_and(|p| {
                    p.is_withdrawn_blocked(c_dir, VarInt::from(1u8))
                        && !p.is_withdrawn_blocked(c_dir, VarInt::from(2u8))
                })
            })
        })
        .await;
        assert!(
            rig.lend_client(|g| g.candidates().is_some_and(|c| c
                .effective_candidates()
                .iter()
                .any(|e| { e.address == c_dir && e.generation == VarInt::from(1u8) }))),
            "c_dir gen 1 must still be in CandidateTable to prove independent withdrawn_blocked gate"
        );

        let early_mark = lab.net.fates().len();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            rig.client_path_state(PathId::new(2)),
            Some(PathState::Prepared)
        );
        assert!(
            !lab.net.fates()[early_mark..]
                .iter()
                .any(|f| f.destination == c_dir),
            "client retried while c_dir remained in table and withdrawn-blocked"
        );

        lab.net
            .set_impairment(
                Attachment::Host {
                    host: fwd_host,
                    realm: lab.internet,
                },
                Impairment::default(),
            )
            .unwrap();
        lab.net
            .set_connected(Attachment::GatewayUplink(server_dir_gw), true)
            .unwrap();

        // Advance past retry backoff; no extra retry or path should be created.
        let mark = lab.net.fates().len();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(
            rig.client_path_state(PathId::new(2)),
            Some(PathState::Prepared)
        );
        assert!(rig.client_active_peer(PathId::new(2)).is_none());
        assert!(
            !lab.net.fates()[mark..]
                .iter()
                .any(|f| f.destination == c_dir),
            "client retried withdrawn candidate {c_dir}"
        );

        // Republish with higher generation -> punches immediately on path 2.
        rig.server_table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: c_dir,
                local: server_dir_local,
            }]);

        rig.wait_path_open_and_validated(PathId::new(2)).await;
        assert_eq!(rig.client_active_peer(PathId::new(2)), Some(c_dir));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(2))
            .await;
        rig.shut_down().await;
    });
}

#[test]
fn direct_path_consent_timeout_falls_back_to_forwarder() {
    run(async {
        let lab = Lab::new(80);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let (_, server_fwd_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd());
        let (server_dir_gw, server_dir_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.20",
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
            ),
        );
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd());

        let observer = lab.socket(lab.internet, "198.51.100.99:9999");
        let server_host = lab.host(server_fwd_lan, "192.168.1.10");
        lab.net
            .add_host_address(
                server_host,
                yukari_memory_network::RealmAddress {
                    realm: server_dir_lan,
                    ip: ip("192.168.20.10"),
                },
            )
            .unwrap();
        let server_fwd_sock = lab.bind(server_host, server_fwd_lan, "192.168.1.10:40000");
        let server_dir_sock = lab.bind(server_host, server_dir_lan, "192.168.20.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");

        // Establish mapping on server_dir_gw without touching forwarder.
        server_dir_sock
            .send_to(b"stun", observer.local_addr())
            .unwrap();
        register_forwarder(&server_fwd_sock, fwd.local_addr());

        let fwd_addr = fwd.local_addr();
        let mut cfg = RigConfig::standard(
            server_fwd_sock.into_link_binding(),
            client_sock.into_link_binding(),
            fwd_addr,
        );
        cfg.server_bindings = vec![
            (cfg.server_bindings.remove(0).0, None),
            (
                server_dir_sock.into_link_binding(),
                Some(observer.local_addr()),
            ),
        ];

        let rig = BuiltinRig::start(cfg, Some(fwd)).await;
        let path_1 = PathId::new(1);
        rig.wait_path_open_and_validated(path_1).await;
        let direct_peer = rig.client_active_peer(path_1).unwrap();
        assert_eq!(direct_peer.ip(), ip("203.0.113.20"));

        // Confirm keepalive/traffic over direct path 1 before blocking it.
        let mark_direct = lab.net.fates().len();
        assert_eq!(rig.client.ask(b"via-direct-1").await, b"echo:via-direct-1");
        assert_eq!(rig.server.ask(b"via-direct-2").await, b"echo:via-direct-2");
        rig.lend_client(|g| g.ping_path(path_1));
        wait_until("direct path 1 carries packets", || {
            lab.net.fates()[mark_direct..].iter().any(|f| {
                f.destination == direct_peer
                    && matches!(f.outcome, DatagramOutcome::Delivered { .. })
            })
        })
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        // Block only the direct gateway; forwarder path 0 stays healthy.
        lab.net
            .set_connected(Attachment::GatewayUplink(server_dir_gw), false)
            .unwrap();
        let mark_before_keepalive = lab.net.fates().len();

        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(
            lab.net.fates()[mark_before_keepalive..]
                .iter()
                .any(|f| f.destination == direct_peer),
            "expected 10s keepalive probe to {direct_peer}"
        );
        assert_eq!(rig.client_path_state(path_1), Some(PathState::Open));

        tokio::time::sleep(Duration::from_secs(20)).await;
        wait_until(
            "path 1 abandoned on both ends after 30s consent timeout",
            || rig.client_path_state(path_1).is_none() && rig.server_path_state(path_1).is_none(),
        )
        .await;

        assert_eq!(rig.client_path_state(PathId::ZERO), Some(PathState::Open));
        assert_eq!(rig.server_path_state(PathId::ZERO), Some(PathState::Open));

        // Connection stays alive and falls back immediately to forwarder path 0.
        let fallback_mark = lab.net.fates().len();
        assert_eq!(rig.client.ask(b"fallback-c2s").await, b"echo:fallback-c2s");
        assert_eq!(rig.server.ask(b"fallback-s2c").await, b"echo:fallback-s2c");
        assert!(
            lab.net.fates()[fallback_mark..].iter().any(|f| {
                f.destination == fwd_addr && matches!(f.outcome, DatagramOutcome::Delivered { .. })
            }),
            "expected fallback stream traffic through forwarder"
        );

        rig.shut_down().await;
    });
}

#[test]
fn request_pairing_escalates_and_closes_with_pairing_required() {
    run(async {
        let lab = Lab::new(90);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let (_, server_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd());
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd());

        let server_sock = lab.socket(server_lan, "192.168.1.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");
        register_forwarder(&server_sock, fwd.local_addr());

        let fwd_addr = fwd.local_addr();
        let mut cfg = RigConfig::standard(
            server_sock.into_link_binding(),
            client_sock.into_link_binding(),
            fwd_addr,
        );
        cfg.server_bindings[0].1 = None;

        let rig = BuiltinRig::start(cfg, Some(fwd)).await;

        wait_until("yukari enabled on both ends", || {
            rig.lend_client(|g| g.negotiation().is_some())
                && rig.lend_entity(|g| g.negotiation().is_some())
        })
        .await;

        let init = rig.lend_client(|g| g.request_pairing()).unwrap();
        assert!(!init.has_requested() && !init.is_required());

        rig.lend_entity(|g| g.request_pairing(false)).unwrap();
        wait_until("client sees optional REQUEST_PAIRING", || {
            rig.lend_client(|g| {
                g.request_pairing()
                    .is_some_and(|r| r.has_requested() && !r.is_required())
            })
        })
        .await;

        rig.lend_entity(|g| g.request_pairing(true)).unwrap();
        wait_until("client sees required REQUEST_PAIRING", || {
            rig.lend_client(|g| g.request_pairing().is_some_and(|r| r.is_required()))
        })
        .await;

        rig.lend_entity(|g| g.close_pairing_required());
        let client_reason = within(
            "client closes with PAIRING_REQUIRED",
            rig.client_conn.closed(),
        )
        .await;
        assert!(
            matches!(
                &client_reason,
                CloseReason::Peer(ImmediateClose::Transport(close))
                    if close.code == PAIRING_REQUIRED
                        && close.code.get().get() == 0x0079_756b_6172_6920
                        && close.frame_type.is_none()
            ),
            "expected peer PAIRING_REQUIRED close, got {client_reason:?}"
        );

        rig.shut_down_already_closed().await;
    });
}

#[test]
fn local_network_change_debounces_and_refills_quota() {
    run(async {
        let lab = Lab::new(100);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");

        let (_, server_fwd_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd());
        let (server_dir_gw, server_dir_lan) = lab.nat_behind(
            lab.internet,
            "203.0.113.20",
            seq_nat(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
            ),
        );
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd());

        let observer = lab.socket(lab.internet, "198.51.100.99:9999");
        let server_host = lab.host(server_fwd_lan, "192.168.1.10");
        lab.net
            .add_host_address(
                server_host,
                yukari_memory_network::RealmAddress {
                    realm: server_dir_lan,
                    ip: ip("192.168.20.10"),
                },
            )
            .unwrap();
        let server_fwd_sock = lab.bind(server_host, server_fwd_lan, "192.168.1.10:40000");
        let server_dir_sock = lab.bind(server_host, server_dir_lan, "192.168.20.10:40000");
        let client_sock = lab.socket(client_lan, "192.168.2.10:40001");

        // Pre-create mapping on server_dir_gw, then cut uplink so path 1 probe fails.
        let c_dir = server_dir_sock
            .external_address(observer.local_addr())
            .unwrap();
        let server_dir_local = server_dir_sock.local_addr();
        lab.net
            .set_connected(Attachment::GatewayUplink(server_dir_gw), false)
            .unwrap();
        register_forwarder(&server_fwd_sock, fwd.local_addr());

        // 2560 capacity with 2048 punch reserve allows 1 Punch probe (512 bytes);
        // 120s refill + 30s initial backoff keeps probing blocked until network change.
        let quota = ProbeQuotaConfig::new(
            2560,
            512,
            Duration::from_secs(120),
            512,
            ReachabilityReserve::default_values(),
        )
        .unwrap();
        let orchestrator = OrchestratorConfig::new(
            max_candidates(8),
            quota,
            Duration::from_secs(30),
            Duration::from_secs(10),
            Duration::from_millis(200),
            Duration::from_secs(30),
            Duration::from_secs(60),
            AddressFilterPolicy::default(),
        )
        .unwrap();

        let fwd_addr = fwd.local_addr();
        let mut cfg = RigConfig::standard(
            server_fwd_sock.into_link_binding(),
            client_sock.into_link_binding(),
            fwd_addr,
        );
        cfg.server_bindings = vec![
            (cfg.server_bindings.remove(0).0, None),
            (server_dir_sock.into_link_binding(), None),
        ];
        cfg.quota = quota;
        cfg.orchestrator = orchestrator;

        let mut rig = BuiltinRig::start(cfg, Some(fwd)).await;
        rig.server_table
            .writer
            .set_local_punch_addresses([LocalPunchAddress {
                address: c_dir,
                local: server_dir_local,
            }]);

        wait_until("path 1 started probing", || {
            rig.client_path_state(PathId::new(1))
                .is_some_and(|state| state != PathState::Prepared)
        })
        .await;
        wait_until("path 1 failed validation and was abandoned", || {
            rig.client_path_state(PathId::new(1)).is_none()
        })
        .await;

        // Restore direct path connectivity; backoff + exhausted quota must keep path 2 idle.
        lab.net
            .set_connected(Attachment::GatewayUplink(server_dir_gw), true)
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            rig.client_path_state(PathId::new(2)),
            Some(PathState::Prepared)
        );

        // Trigger local network change: 100ms is within 200ms debounce, 250ms clears both.
        rig.client_table.writer.notify_network_change();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            rig.client_path_state(PathId::new(2)),
            Some(PathState::Prepared),
            "probe fired before 200ms debounce elapsed"
        );

        tokio::time::sleep(Duration::from_millis(150)).await;
        rig.wait_path_open_and_validated(PathId::new(2)).await;
        assert_eq!(rig.client_active_peer(PathId::new(2)), Some(c_dir));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(2))
            .await;
        rig.shut_down().await;
    });
}

#[test]
fn external_driver_cross_nat_and_symmetric_nat_punch() {
    // 1) External drivers: dual EI/APD simultaneous hole punching
    run(async {
        let lab = Lab::new(110);
        let fwd_host = lab.host(lab.internet, "192.0.2.1");
        let fwd = lab.bind_forwarder(fwd_host, lab.internet, "192.0.2.1:443");
        let (_, server_lan) = lab.nat_behind(lab.internet, "203.0.113.7", ei_apd());
        let (_, client_lan) = lab.nat_behind(lab.internet, "203.0.113.8", ei_apd());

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
        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });

    // 2) External drivers: symmetric NAT C' auto-activation
    run(async {
        let lab = Lab::new(111);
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
        let c_prime = rig.client_active_peer(PathId::new(1)).unwrap();
        assert_eq!(c_prime.ip(), c_orig.ip());
        assert_ne!(c_prime, c_orig);
        assert_eq!(rig.server_active_peer(PathId::new(1)), Some(client_ext_a));

        rig.sever_forwarder_and_verify_direct(&lab.net, fwd_host, lab.internet, PathId::new(1))
            .await;
        rig.shut_down().await;
    });
}
