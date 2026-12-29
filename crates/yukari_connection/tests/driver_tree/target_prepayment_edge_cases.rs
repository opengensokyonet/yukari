//! End-to-end regression tests for HP-1 edge cases:
//! - 6to4 (`2002::/16`) and Teredo (`2001:0000::/32`) embedded-IPv4 aggregation,
//! - symmetric NAT validation from another port of the same IP lifting the limit,
//! - honest retry of the same 4-tuple after the entity abandons its first path.

use core::{net::SocketAddr, time::Duration};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use sakuya_connection_multipath::paths::{PathIdStatus, State as PathState};
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::frame::write::DelimitedFrame as _;
use yukari_connection::capabilities::{YukariClientCap, YukariClientPairCap, YukariEntityCap};
use yukari_wire::{frame::pair_path::PairPathFrame, reachability::Reachability};

use super::{
    fixtures::{
        ClientChoices, Parts, Primary, ServerChoices, addr, run, spawn_binding_driver, wait_until,
        within,
    },
    prepayment_bounds::PairRig,
    raw_frames::{seal_and_send_client_on_path_zero, server_target},
    support::pair_addrs,
};

fn pending_probe_ids(rig: &PairRig) -> Vec<PathId> {
    rig.server_conn
        .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
            ConnectionLoan::Live(g) => g
                .pending_probes()
                .into_iter()
                .map(|p| p.path_id())
                .collect(),
            _ => Vec::new(),
        })
}

async fn wait_prepared(rig: &PairRig, last: u32) {
    wait_until("paths prepared", || {
        (1..=last).all(|id| {
            server_target(&rig.server_state, PathId::new(id))
                == Some(PathIdStatus::Live(PathState::Prepared))
        })
    })
    .await;
}

fn send_pairs(rig: &PairRig, pairs: &[(u32, SocketAddr, SocketAddr)]) {
    let _ = seal_and_send_client_on_path_zero(
        &rig.client_state,
        &rig.server_state,
        &rig.link_0,
        |buf| {
            for &(id, entity, client) in pairs {
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new(id)),
                    pair_addrs(entity, client),
                )
                .write_to(buf);
            }
        },
    );
}

/// 6to4 (`2002:<ipv4>::/48`): every `/64` below the same embedded IPv4 host
/// must share one per-target unvalidated budget (<= 1024 B under standard config).
#[test]
fn six_to_four_spray_is_capped_per_ipv4_host() {
    run(async {
        let server = addr("[2001:db8::1]:443");
        let rig = PairRig::start(901, server, addr("[2001:db8::2]:50000"), 20).await;
        wait_prepared(&rig, 16).await;

        let targets: Vec<SocketAddr> = (1..=16)
            .map(|n| addr(&format!("[2002:c000:263:{n:x}::1]:5555")))
            .collect();
        let pairs: Vec<_> = targets
            .iter()
            .enumerate()
            .map(|(i, &t)| (i as u32 + 1, server, t))
            .collect();
        send_pairs(&rig, &pairs);
        wait_until("16 probes queued", || pending_probe_ids(&rig).len() == 16).await;

        for id in 1..=16 {
            let _ = rig.submit_probe(PathId::new(id)).await;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;

        let total: usize = targets.iter().flat_map(|&t| rig.datagrams_sent_to(t)).sum();
        assert!(total > 0);
        assert!(
            total <= 1024,
            "one IPv4 host behind 6to4 must be capped at 1024 B; got {total}"
        );
        rig.shut_down().await;
    });
}

/// Teredo (`2001:0000::/32`): varying the Teredo server IPv4 in bytes 4..8 while
/// keeping the same bitwise-inverted client IPv4 in bytes 12..16 must share one
/// per-target unvalidated budget (<= 1024 B under standard config).
#[test]
fn teredo_spray_is_capped_per_ipv4_host() {
    run(async {
        let server = addr("[2001:db8::1]:443");
        let rig = PairRig::start(906, server, addr("[2001:db8::2]:50000"), 20).await;
        wait_prepared(&rig, 16).await;

        // 0x3fff:fd9c bitwise-inverted is 192.0.2.99; vary server IPv4 in 198.51.100.1..=16.
        let targets: Vec<SocketAddr> = (1u16..=16)
            .map(|n| {
                addr(&format!(
                    "[2001:0:c633:{:x}:0:0:3fff:fd9c]:5555",
                    0x6400 + n
                ))
            })
            .collect();
        let pairs: Vec<_> = targets
            .iter()
            .enumerate()
            .map(|(i, &t)| (i as u32 + 1, server, t))
            .collect();
        send_pairs(&rig, &pairs);
        wait_until("16 probes queued", || pending_probe_ids(&rig).len() == 16).await;

        for id in 1..=16 {
            let _ = rig.submit_probe(PathId::new(id)).await;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;

        let total: usize = targets.iter().flat_map(|&t| rig.datagrams_sent_to(t)).sum();
        assert!(total > 0);
        assert!(
            total <= 1024,
            "one IPv4 host behind Teredo must be capped at 1024 B; got {total}"
        );
        rig.shut_down().await;
    });
}

/// Symmetric NAT compatibility:
/// A client behind symmetric NAT sends from a different port (`192.0.2.77:61000`)
/// than the ports it announced (`50001`, `50002`). Once that real link completes
/// path validation, the per-target cap for `192.0.2.77` is lifted immediately.
#[test]
fn validation_from_another_port_of_the_same_ip_lifts_the_limit() {
    run(async {
        let server = addr("198.51.100.1:443");
        let mut rig = PairRig::start(904, server, addr("192.0.2.1:50000"), 8).await;

        wait_until("candidate seen", || {
            rig.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g
                        .candidates()
                        .is_some_and(|c| !c.effective_candidates().is_empty()),
                    _ => false,
                })
        })
        .await;
        wait_prepared(&rig, 4).await;

        let (p1, p2) = (addr("192.0.2.77:50001"), addr("192.0.2.77:50002"));
        send_pairs(&rig, &[(1, server, p1), (2, server, p2)]);
        wait_until("2 probes queued", || pending_probe_ids(&rig).len() == 2).await;
        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;

        let real = addr("192.0.2.77:61000");
        let (handle, driver) = rig
            .client_endpoint
            .add_connect_only_binding::<_, Primary>(
                rig.net.bind(real),
                BindingDeclarations::default(),
            )
            .unwrap();
        rig.tasks.push(spawn_binding_driver(driver));
        let outgoing = within("connect", handle.connect_link(server))
            .await
            .unwrap();
        let link = outgoing.link().clone();
        let path = rig
            .client_conn
            .lend_yukari::<Cap<YukariClientPairCap<ClientChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_track(
                    link,
                    pair_addrs(server, p1),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
                .unwrap()
            });
        wait_until("validated", || {
            path.snapshot().validated_at.is_some()
                && server_target(&rig.server_state, PathId::new(1))
                    == Some(PathIdStatus::Live(PathState::Open))
        })
        .await;

        send_pairs(&rig, &[(3, server, addr("192.0.2.77:50003"))]);
        wait_until("3rd port queued after symmetric NAT validation", || {
            pending_probe_ids(&rig).contains(&PathId::new(3))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(3)).await;

        drop(handle);
        rig.shut_down().await;
    });
}

/// Honest retry regression:
/// Once the entity gives up its first unvalidated probe path on a 4-tuple, a
/// subsequent retry of the same 4-tuple still sends a probe datagram.
#[test]
fn retry_of_the_same_four_tuple_after_entity_gives_up_succeeds() {
    run(async {
        let server = addr("198.51.100.1:443");
        let rig = PairRig::start(905, server, addr("192.0.2.1:50000"), 8).await;
        wait_prepared(&rig, 4).await;

        let client = addr("192.0.2.99:1001");
        send_pairs(&rig, &[(1, server, client)]);
        wait_until("path 1 queued", || {
            pending_probe_ids(&rig).contains(&PathId::new(1))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(1)).await;

        wait_until("path 1 abandoned by entity", || {
            !matches!(
                server_target(&rig.server_state, PathId::new(1)),
                Some(PathIdStatus::Live(_))
            )
        })
        .await;

        let before = rig.datagrams_sent_to(client).len();
        send_pairs(&rig, &[(2, server, client)]);
        wait_until("path 2 queued", || {
            pending_probe_ids(&rig).contains(&PathId::new(2))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;

        wait_until("retry sent probe datagram", || {
            rig.datagrams_sent_to(client).len() > before
        })
        .await;

        rig.shut_down().await;
    });
}
