use core::time::Duration;

use nitori_driver::need::Cap;
use nitori_hetero::sum::Sum1;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use sakuya_connection_multipath::{application::AbandonPaths as _, paths::State as PathState};
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_recovery_v1::loss::{LossThresholds, PacketThreshold, RECOMMENDED_TIME_THRESHOLD};
use sakuya_test_support::network::Direction;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_connection::{
    YukariMechanismEvent,
    capabilities::{YukariClientCap, YukariClientPairCap, YukariEntityCap},
    publish_table::PublishedCandidate,
};
use yukari_wire::reachability::Reachability;

use super::{
    fixtures::{
        ClientChoices, Parts, ServerChoices, addr, run, standard_client_yukari,
        standard_entity_yukari, target, wait_until, within,
    },
    support::{CustomEndpoints, Harness, pair_addrs},
};

#[test]
fn a_h1_entity_unused_pair_path_then_abandon_cleans_state_and_reclaims_budget() {
    run(async {
        let mut h = Harness::connect_enabled().await;
        let candidate = PublishedCandidate {
            address: h.server_addr,
            local: Some(Sum1::V0(h.server_addr)),
            reachability: Reachability::Open,
        };
        h.lend_entity(|g| g.sync_desired(&[candidate])).unwrap();
        wait_until("client receives candidate", || {
            h.lend_client(|g| {
                g.candidates()
                    .is_some_and(|c| c.effective_candidates().len() == 1)
            })
        })
        .await;
        wait_until("path 1 ready", || {
            h.client_path_ready_to_claim(PathId::new(1))
        })
        .await;

        // Block 1200B client probes so server keeps PathId(1) Prepared without claiming.
        h.net.set_path_mtu(Direction::ToServer, Some(200));
        let client_addr_2 = addr("192.0.2.2:50001");
        let handle_2 = h.add_client_binding(client_addr_2);
        let link_2 = within("link 2", handle_2.connect(h.server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();
        h.lend_client_pair(|g| {
            g.begin_pair_and_probe(
                link_2,
                pair_addrs(h.server_addr, client_addr_2),
                Reachability::Open,
                VarInt::from(1u8),
            )
        })
        .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            h.server_path_state(PathId::new(1)),
            Some(PathState::Prepared)
        );

        // Client abandons PathId(1) while unclaimed on server -> AnswerAbandon cleans up.
        h.client_conn
            .abandon_path(PathId::new(1), TransportErrorCode::NO_ERROR);
        h.net.set_path_mtu(Direction::ToServer, None);

        wait_until("path 1 retired on both ends", || {
            h.client_path_state(PathId::new(1)).is_none()
                && h.server_path_state(PathId::new(1)).is_none()
        })
        .await;

        // Subsequent pairing on PathId(2) works cleanly with no stale state.
        wait_until("path 2 ready", || {
            h.client_path_ready_to_claim(PathId::new(2))
        })
        .await;
        let client_addr_3 = addr("192.0.2.3:50002");
        let handle_3 = h.add_client_binding(client_addr_3);
        let link_3 = within("link 3", handle_3.connect(h.server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();
        h.lend_client_pair(|g| {
            g.begin_pair_and_probe(
                link_3,
                pair_addrs(h.server_addr, client_addr_3),
                Reachability::Open,
                VarInt::from(1u8),
            )
        })
        .unwrap();
        wait_until("path 2 open on both ends", || {
            h.client_path_state(PathId::new(2)) == Some(PathState::Open)
                && h.server_path_state(PathId::new(2)) == Some(PathState::Open)
        })
        .await;

        h.shut_down().await;
    });
}

#[test]
fn a_h2_entity_active_probe_failure_sends_path_abandon_unstable_or_poor() {
    run(async {
        let mut c = CustomEndpoints::start(
            22,
            LossThresholds::recommended(Duration::from_millis(1)).unwrap(),
            LossThresholds::new(
                PacketThreshold::RECOMMENDED,
                RECOMMENDED_TIME_THRESHOLD,
                Duration::from_secs(2),
                Duration::from_millis(1),
            )
            .unwrap(),
            standard_entity_yukari(),
            standard_client_yukari(8),
        )
        .await;
        c.wait_handshakes_and_yukari().await;

        let punch = PublishedCandidate {
            address: c.server_addr,
            local: Some(Sum1::V0(c.server_addr)),
            reachability: Reachability::Punch,
        };
        c.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[punch]).unwrap();
            });
        wait_until("client receives Punch candidate", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g
                        .candidates()
                        .is_some_and(|t| t.effective_candidates().len() == 1),
                    _ => false,
                })
        })
        .await;
        wait_until("path 1 prepared", || {
            c.client_path_state(PathId::new(1)) == Some(PathState::Prepared)
        })
        .await;
        c.client_conn
            .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                if let ConnectionLoan::Live(mut g) = l {
                    let _ = g.drain_events();
                }
            });

        // Block 1200B probes in both directions; path 0 small frames (PAIR_PATH / PATH_ABANDON) pass.
        c.net.set_path_mtu(Direction::ToServer, Some(200));
        c.net.set_path_mtu(Direction::ToClient, Some(200));

        let client_addr_2 = addr("192.0.2.2:50001");
        let (handle_2, driver_2) = c
            .client_endpoint
            .add_connect_only_binding(c.net.bind(client_addr_2), BindingDeclarations::default())
            .unwrap();
        c.tasks.push(tokio::task::spawn_local(driver_2));
        let link_2 = within("link 2", handle_2.connect(c.server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();

        c.client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_2,
                    pair_addrs(c.server_addr, client_addr_2),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();

        wait_until("server abandons path 1 with PATH_UNSTABLE_OR_POOR", || {
            c.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => {
                        g.drain_events()
                            .contains(&YukariMechanismEvent::PathAbandoned {
                                path_id: PathId::new(1),
                                error: Some(PATH_UNSTABLE_OR_POOR),
                            })
                    }
                    _ => false,
                })
        })
        .await;

        wait_until("path 1 retired on both ends", || {
            c.client_path_state(PathId::new(1)).is_none()
                && c.server_path_state(PathId::new(1)).is_none()
        })
        .await;

        // Restore MTUs and verify path budget is reclaimed by opening PathId(2).
        c.net.set_path_mtu(Direction::ToServer, None);
        c.net.set_path_mtu(Direction::ToClient, None);
        wait_until("path 2 prepared", || {
            c.client_path_state(PathId::new(2)) == Some(PathState::Prepared)
        })
        .await;
        let client_addr_3 = addr("192.0.2.3:50002");
        let (handle_3, driver_3) = c
            .client_endpoint
            .add_connect_only_binding(c.net.bind(client_addr_3), BindingDeclarations::default())
            .unwrap();
        c.tasks.push(tokio::task::spawn_local(driver_3));
        let link_3 = within("link 3", handle_3.connect(c.server_addr, target()))
            .await
            .unwrap()
            .link()
            .clone();
        c.client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_probe(
                    link_3,
                    pair_addrs(c.server_addr, client_addr_3),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
            })
            .unwrap();
        wait_until("path 2 open on both ends", || {
            c.client_path_state(PathId::new(2)) == Some(PathState::Open)
                && c.server_path_state(PathId::new(2)) == Some(PathState::Open)
        })
        .await;

        c.shut_down_within(true, Duration::from_secs(10)).await;
    });
}
