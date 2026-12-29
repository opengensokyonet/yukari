//! End-to-end regression tests for per-unvalidated-target prepayment bounds (HP-1 layer 2).

use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use sakuya_connection_multipath::paths::{PathIdStatus, State as PathState};
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::{
    frame::path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_id::PathId,
};
use sakuya_wire_v1::{frame::write::DelimitedFrame as _, transport_error::TransportErrorCode};
use yukari_connection::capabilities::{
    EntityProbeObservation, EntityProbeOutcome, StartEntityProbeError, YukariClientCap,
    YukariClientPairCap, YukariEntityCap,
};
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

fn send_pair(rig: &PairRig, pid: PathId, client_target: SocketAddr) {
    let _ = seal_and_send_client_on_path_zero(
        &rig.client_state,
        &rig.server_state,
        &rig.link_0,
        |buf| {
            PairPathFrame::new(
                VarIntField::shortest(pid),
                pair_addrs(rig.server_addr, client_target),
            )
            .write_to(buf);
        },
    );
}

fn abandon_path(rig: &PairRig, pid: PathId) {
    let _ = seal_and_send_client_on_path_zero(
        &rig.client_state,
        &rig.server_state,
        &rig.link_0,
        |buf| {
            write_path_abandon_frame(
                buf,
                PathAbandonFrame::new(
                    VarIntField::shortest(pid),
                    VarIntField::shortest(TransportErrorCode::NO_ERROR),
                ),
            );
        },
    );
}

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

/// Bypass A regression test:
/// Repeating `PAIR_PATH -> submit -> PATH_ABANDON -> Ended` across fresh
/// `PathId`s to the same unvalidated target must stop after the 1024 B
/// per-target budget (2 * 512 B); subsequent rounds within the 15s refill
/// window degrade to passive acceptance and emit zero additional probe bytes.
#[test]
fn bypass_a_abandon_and_repeat_same_four_tuple_is_capped_at_1024_bytes() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_addr = addr("192.0.2.99:55555");
        let rig = PairRig::start(501, server_addr, client_addr, 4).await;

        let mut prev_sent = 0usize;
        for round in 1u32..=2 {
            let pid = PathId::new(round);
            wait_until("next path prepared", || {
                server_target(&rig.server_state, pid)
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
            .await;
            send_pair(&rig, pid, victim_addr);
            wait_until("probe queued", || pending_probe_ids(&rig).contains(&pid)).await;
            rig.submit_probe_expect_ok(pid).await;
            wait_until("probe datagram sent", || {
                rig.datagrams_sent_to(victim_addr).len() > prev_sent
            })
            .await;
            prev_sent = rig.datagrams_sent_to(victim_addr).len();
            abandon_path(&rig, pid);
            wait_until("path ended", || {
                server_target(&rig.server_state, pid) == Some(PathIdStatus::Ended)
            })
            .await;
        }

        // Rounds 3..=6 within the 15s window must degrade to passive (not queued).
        for round in 3u32..=6 {
            let pid = PathId::new(round);
            wait_until("next path prepared", || {
                server_target(&rig.server_state, pid)
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
            .await;
            send_pair(&rig, pid, victim_addr);
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                pending_probe_ids(&rig).is_empty(),
                "round {round} must degrade to passive after 1024 B target cap"
            );
            abandon_path(&rig, pid);
            wait_until("path ended", || {
                server_target(&rig.server_state, pid) == Some(PathIdStatus::Ended)
            })
            .await;
        }

        let sizes = rig.datagrams_sent_to(victim_addr);
        let total: usize = sizes.iter().sum();
        assert!(
            total <= 1024,
            "bypass A must be capped at 1024 B per unvalidated target; got total={total} sizes={sizes:?}"
        );

        rig.shut_down().await;
    });
}

/// Bypass B regression test:
/// One datagram packing 16 PAIR_PATH frames to 16 distinct ports on the SAME
/// unvalidated victim IP must only allow 2 submissions (<= 1024 B total);
/// submissions 3..=16 fail with `StartEntityProbeError::QuotaExhausted` and
/// resolve `EntityProbeOutcome::QuotaExhausted` without draining the
/// connection-level bucket further.
#[test]
fn bypass_b_same_victim_ip_different_ports_is_capped_at_1024_bytes() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_ip = Ipv4Addr::new(192, 0, 2, 99);
        let rig = PairRig::start(502, server_addr, client_addr, 20).await;

        wait_until("paths 1..=16 prepared", || {
            (1u32..=16).all(|id| {
                server_target(&rig.server_state, PathId::new(id))
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
        })
        .await;

        let ports: Vec<SocketAddr> = (0u16..16)
            .map(|i| SocketAddr::V4(SocketAddrV4::new(victim_ip, 55551 + i)))
            .collect();
        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                for (idx, &dst) in ports.iter().enumerate() {
                    PairPathFrame::new(
                        VarIntField::shortest(PathId::new((idx + 1) as u32)),
                        pair_addrs(server_addr, dst),
                    )
                    .write_to(buf);
                }
            },
        );

        wait_until("16 pending probes queued", || {
            pending_probe_ids(&rig).len() == 16
        })
        .await;

        let probes = rig
            .server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("server ended");
                };
                g.pending_probes()
            });

        // First 2 ports fit in the 1024 B target burst cap.
        for id in 1u32..=2 {
            rig.submit_probe_expect_ok(PathId::new(id)).await;
        }

        // Ports 3..=16 hit the per-target limit with existing QuotaExhausted.
        for id in 3u32..=16 {
            let err = rig
                .submit_probe(PathId::new(id))
                .await
                .expect_err("3rd+ probe to same unvalidated IP must fail with QuotaExhausted");
            assert!(
                matches!(err, StartEntityProbeError::QuotaExhausted { source } if source.available() == 0 && source.required() == 512),
                "unexpected error for path {id}: {err:?}"
            );
            let probe = probes
                .iter()
                .find(|p| p.path_id() == PathId::new(id))
                .unwrap();
            assert!(matches!(
                probe.observe(),
                EntityProbeObservation::Decided(EntityProbeOutcome::QuotaExhausted { .. })
            ));
        }

        tokio::time::sleep(Duration::from_millis(800)).await;
        let sizes: Vec<usize> = ports
            .iter()
            .flat_map(|&dst| rig.datagrams_sent_to(dst))
            .collect();
        let total: usize = sizes.iter().sum();
        let max_size = sizes.iter().copied().max().unwrap_or(0);
        assert!(total > 0);
        assert!(
            total <= 1024,
            "bypass B must be capped at 1024 B across all ports on victim IP; got total={total} sizes={sizes:?}"
        );
        assert!(max_size <= 512, "max single datagram={max_size}");

        // Connection bucket was only debited for the 2 accepted probes (8192 - 1024 = 7168).
        let remaining = rig
            .server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                ConnectionLoan::Live(g) => g.probe_quota().unwrap().available_bytes,
                _ => panic!("server ended"),
            });
        assert_eq!(remaining, 8192 - 1024);

        rig.shut_down().await;
    });
}

/// IPv6 `/64` prefix aggregation test:
/// Distinct interface IDs inside the same IPv6 `/64` share the 1024 B
/// unvalidated cap, while a different `/64` prefix has an independent budget.
#[test]
fn ipv6_slash64_aggregates_unvalidated_targets_while_distinct_slash64_stays_independent() {
    run(async {
        let server_v6 = addr("[2001:db8::1]:443");
        let client_v6 = addr("[2001:db8::2]:50000");
        let rig = PairRig::start(503, server_v6, client_v6, 12).await;

        wait_until("paths 1..=5 prepared", || {
            (1u32..=5).all(|id| {
                server_target(&rig.server_state, PathId::new(id))
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
        })
        .await;

        let targets = [
            addr("[2001:db8:1:2::1]:55555"),
            addr("[2001:db8:1:2::2]:55555"),
            addr("[2001:db8:1:2:dead:beef::3]:55555"),
            addr("[2001:db8:1:2:cafe:babe::4]:55555"),
            addr("[2001:db8:1:3::1]:55555"),
        ];
        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                for (idx, &dst) in targets.iter().enumerate() {
                    PairPathFrame::new(
                        VarIntField::shortest(PathId::new((idx + 1) as u32)),
                        pair_addrs(server_v6, dst),
                    )
                    .write_to(buf);
                }
            },
        );
        wait_until("5 probes queued", || pending_probe_ids(&rig).len() == 5).await;

        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;
        for id in [3u32, 4] {
            let err = rig.submit_probe(PathId::new(id)).await.unwrap_err();
            assert!(
                matches!(err, StartEntityProbeError::QuotaExhausted { .. }),
                "expected QuotaExhausted for same /64 path {id}, got {err:?}"
            );
        }
        // Different /64 prefix stays independent.
        rig.submit_probe_expect_ok(PathId::new(5)).await;

        rig.shut_down().await;
    });
}

/// Normal client compatibility:
/// A client probing two ports on the same IP succeeds concurrently (1024 B),
/// a 3rd unvalidated port is held back while unvalidated, and once one of the
/// actively probed ports validates its link, the per-target limit is cleared so
/// another port on that same IP is immediately accepted without waiting 15s.
#[test]
fn normal_client_two_ports_succeed_and_validation_clears_target_limit() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_p0 = addr("192.0.2.1:50000");
        let client_p1 = addr("192.0.2.1:50001");
        let client_p2 = addr("192.0.2.1:50002");
        let client_p3 = addr("192.0.2.1:50003");
        let client_p4 = addr("192.0.2.1:50004");
        let mut rig = PairRig::start(504, server_addr, client_p0, 8).await;

        wait_until(
            "client sees published Punch candidate and paths 1..=4 prepared",
            || {
                let has_cand = rig
                    .client_conn
                    .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| {
                        match l {
                            ConnectionLoan::Live(mut g) => g
                                .candidates()
                                .is_some_and(|c| !c.effective_candidates().is_empty()),
                            _ => false,
                        }
                    });
                has_cand
                    && (1u32..=4).all(|id| {
                        server_target(&rig.server_state, PathId::new(id))
                            == Some(PathIdStatus::Live(PathState::Prepared))
                    })
            },
        )
        .await;

        // 1. Two concurrent active probes to distinct ports on the same IP both succeed (1024 B).
        send_pair(&rig, PathId::new(1), client_p1);
        send_pair(&rig, PathId::new(2), client_p2);
        wait_until("ports 1 and 2 queued", || {
            let ids = pending_probe_ids(&rig);
            ids.contains(&PathId::new(1)) && ids.contains(&PathId::new(2))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;

        // 2. While unvalidated, a 3rd port on the same IP hits the 1024 B target cap.
        send_pair(&rig, PathId::new(3), client_p3);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pending_probe_ids(&rig).is_empty(),
            "3rd unvalidated port must be held back before validation"
        );

        // 3. Client binds client_p1 and validates PathId 1 over the matching probed link.
        let (handle_p1, driver_p1) = rig
            .client_endpoint
            .add_connect_only_binding::<_, Primary>(
                rig.net.bind(client_p1),
                BindingDeclarations::default(),
            )
            .unwrap();
        rig.tasks.push(spawn_binding_driver(driver_p1));
        let outgoing_p1 = within("connect p1", handle_p1.connect_link(server_addr))
            .await
            .unwrap();
        let link_p1 = outgoing_p1.link().clone();
        let path1 = rig
            .client_conn
            .lend_yukari::<Cap<YukariClientPairCap<ClientChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_track(
                    link_p1,
                    pair_addrs(server_addr, client_p1),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
                .expect("client begin_pair_and_track on port 1")
            });
        let pid1 = path1.path_id();
        assert_eq!(pid1, PathId::new(1));
        wait_until("path 1 validated on client and server", || {
            path1.snapshot().validated_at.is_some()
                && server_target(&rig.server_state, pid1)
                    == Some(PathIdStatus::Live(PathState::Open))
        })
        .await;

        // 4. Immediately after validation (0s elapsed), another port on the
        // same IP is accepted because validation cleared the per-target limit.
        send_pair(&rig, PathId::new(4), client_p4);
        wait_until("port 4 queued immediately after validation", || {
            pending_probe_ids(&rig).contains(&PathId::new(4))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(4)).await;

        drop(handle_p1);
        rig.shut_down().await;
    });
}

/// Anti-spoofing check for target-limit clearing:
/// A hostile client that spends the 1024 B budget against a third-party victim
/// IP (`192.0.2.99`) cannot clear the victim's limit by validating the same
/// `PathId` from the attacker's own IP (`192.0.2.1`).
#[test]
fn forged_validation_from_attacker_ip_does_not_clear_victim_target_limit() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let attacker_p0 = addr("192.0.2.1:50000");
        let attacker_p1 = addr("192.0.2.1:50001");
        let victim_p1 = addr("192.0.2.99:55551");
        let victim_p2 = addr("192.0.2.99:55552");
        let victim_p3 = addr("192.0.2.99:55553");
        let mut rig = PairRig::start(507, server_addr, attacker_p0, 8).await;

        wait_until("client sees candidate and paths 1..=3 prepared", || {
            let has_cand = rig
                .client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(
                    |l| match l {
                        ConnectionLoan::Live(mut g) => g
                            .candidates()
                            .is_some_and(|c| !c.effective_candidates().is_empty()),
                        _ => false,
                    },
                );
            has_cand
                && (1u32..=3).all(|id| {
                    server_target(&rig.server_state, PathId::new(id))
                        == Some(PathIdStatus::Live(PathState::Prepared))
                })
        })
        .await;

        // Exhaust victim's 1024 B target cap via PathId 1 & PathId 2.
        send_pair(&rig, PathId::new(1), victim_p1);
        send_pair(&rig, PathId::new(2), victim_p2);
        wait_until("victim probes 1 and 2 queued", || {
            let ids = pending_probe_ids(&rig);
            ids.contains(&PathId::new(1)) && ids.contains(&PathId::new(2))
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;

        // Attacker validates PathId 1 from its own real IP (attacker_p1 != victim_p1).
        let (handle_a1, driver_a1) = rig
            .client_endpoint
            .add_connect_only_binding::<_, Primary>(
                rig.net.bind(attacker_p1),
                BindingDeclarations::default(),
            )
            .unwrap();
        rig.tasks.push(spawn_binding_driver(driver_a1));
        let outgoing_a1 = within("connect attacker p1", handle_a1.connect_link(server_addr))
            .await
            .unwrap();
        let link_a1 = outgoing_a1.link().clone();
        let path1 = rig
            .client_conn
            .lend_yukari::<Cap<YukariClientPairCap<ClientChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("client ended");
                };
                g.begin_pair_and_track(
                    link_a1,
                    pair_addrs(server_addr, victim_p1),
                    Reachability::Punch,
                    VarInt::from(1u8),
                )
                .expect("attacker begin_pair_and_track")
            });
        wait_until("attacker path 1 validated", || {
            path1.snapshot().validated_at.is_some()
                && server_target(&rig.server_state, PathId::new(1))
                    == Some(PathIdStatus::Live(PathState::Open))
        })
        .await;

        // Victim's per-target limit must remain enforced: 3rd victim probe is blocked.
        send_pair(&rig, PathId::new(3), victim_p3);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pending_probe_ids(&rig).is_empty(),
            "validating from attacker IP must NOT clear victim IP's target limit"
        );

        drop(handle_a1);
        rig.shut_down().await;
    });
}

/// Normal backoff retry after 15s refill:
/// After exhausting the 1024 B burst cap, probes before 15s degrade to passive,
/// while a retry once 15s elapses refills 512 B and succeeds.
#[test]
fn backoff_retry_after_15s_refills_512_bytes_for_unvalidated_target() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_addr = addr("192.0.2.99:55555");
        let rig = PairRig::start(505, server_addr, client_addr, 8).await;

        // Spend 1024 B across 2 rounds.
        for round in 1u32..=2 {
            let pid = PathId::new(round);
            wait_until("path prepared", || {
                server_target(&rig.server_state, pid)
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
            .await;
            send_pair(&rig, pid, victim_addr);
            wait_until("probe queued", || pending_probe_ids(&rig).contains(&pid)).await;
            rig.submit_probe_expect_ok(pid).await;
            abandon_path(&rig, pid);
            wait_until("path ended", || {
                server_target(&rig.server_state, pid) == Some(PathIdStatus::Ended)
            })
            .await;
        }

        // At t + 10s (< 15s): still blocked (degrades to passive).
        tokio::time::sleep(Duration::from_secs(10)).await;
        let pid3 = PathId::new(3);
        wait_until("path 3 prepared", || {
            server_target(&rig.server_state, pid3) == Some(PathIdStatus::Live(PathState::Prepared))
        })
        .await;
        send_pair(&rig, pid3, victim_addr);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pending_probe_ids(&rig).is_empty(),
            "before 15s refill, 3rd attempt must remain passive"
        );
        abandon_path(&rig, pid3);
        wait_until("path 3 ended", || {
            server_target(&rig.server_state, pid3) == Some(PathIdStatus::Ended)
        })
        .await;

        // Advance another 6s (total >= 15s): 512 B refills, retry succeeds.
        tokio::time::sleep(Duration::from_secs(6)).await;
        let pid4 = PathId::new(4);
        wait_until("path 4 prepared", || {
            server_target(&rig.server_state, pid4) == Some(PathIdStatus::Live(PathState::Prepared))
        })
        .await;
        send_pair(&rig, pid4, victim_addr);
        wait_until("retry after 15s queued", || {
            pending_probe_ids(&rig).contains(&pid4)
        })
        .await;
        rig.submit_probe_expect_ok(pid4).await;

        rig.shut_down().await;
    });
}

/// Local network change clears per-target limits immediately so retries work
/// right after switching networks without waiting 15 seconds.
#[test]
fn local_network_change_clears_target_prepayment_limit_immediately() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_addr = addr("192.0.2.99:55555");
        let rig = PairRig::start(506, server_addr, client_addr, 8).await;

        // Exhaust 1024 B target cap.
        for round in 1u32..=2 {
            let pid = PathId::new(round);
            wait_until("path prepared", || {
                server_target(&rig.server_state, pid)
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
            .await;
            send_pair(&rig, pid, victim_addr);
            wait_until("probe queued", || pending_probe_ids(&rig).contains(&pid)).await;
            rig.submit_probe_expect_ok(pid).await;
            abandon_path(&rig, pid);
            wait_until("path ended", || {
                server_target(&rig.server_state, pid) == Some(PathIdStatus::Ended)
            })
            .await;
        }

        // Confirm blocked before network change.
        let pid3 = PathId::new(3);
        wait_until("path 3 prepared", || {
            server_target(&rig.server_state, pid3) == Some(PathIdStatus::Live(PathState::Prepared))
        })
        .await;
        send_pair(&rig, pid3, victim_addr);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pending_probe_ids(&rig).is_empty(),
            "3rd attempt before network change must be blocked"
        );
        abandon_path(&rig, pid3);
        wait_until("path 3 ended", || {
            server_target(&rig.server_state, pid3) == Some(PathIdStatus::Ended)
        })
        .await;

        // Entity observes a verified local network change -> clears target limits.
        rig.server_conn
            .lend_yukari::<Cap<YukariEntityCap<ServerChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.refill_quota_on_network_change();
            });

        // Immediately allow a fresh 1024 B burst (2 rounds) without waiting 15s.
        for round in 4u32..=5 {
            let pid = PathId::new(round);
            wait_until("path prepared after network change", || {
                server_target(&rig.server_state, pid)
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
            .await;
            send_pair(&rig, pid, victim_addr);
            wait_until("probe queued after network change", || {
                pending_probe_ids(&rig).contains(&pid)
            })
            .await;
            rig.submit_probe_expect_ok(pid).await;
            abandon_path(&rig, pid);
            wait_until("path ended", || {
                server_target(&rig.server_state, pid) == Some(PathIdStatus::Ended)
            })
            .await;
        }

        rig.shut_down().await;
    });
}
