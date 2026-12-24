//! End-to-end tests verifying that the client orchestrator handles per-target
//! prepayment cooldowns without spinning, continues pairing other targets, and
//! immediately resumes when a peer IP validates.

use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use nitori_driver::need::Cap;
use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_wire_multipath::path_id::PathId;
use yukari_connection::{
    capabilities::{YukariClientCap, YukariEntityCap, YukariEntityProbeCap},
    publish_table::PublishedCandidate,
};
use yukari_wire::reachability::Reachability;

use super::{
    client_prepayment::{ClientPrepaymentRig, ConnectCounts, DriverMode},
    fixtures::{
        BaseClientChoices, BaseParts, BaseServerChoices, Primary, addr, path_state, run,
        spawn_binding_driver, wait_until, within,
    },
};

#[test]
fn client_orchestrator_does_not_spin_when_single_target_is_cooled_down() {
    run(async {
        let counts: ConnectCounts = Rc::new(RefCell::new(BTreeMap::new()));
        let rig = ClientPrepaymentRig::start(
            606,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::CountingOrchestrator(counts.clone()),
        )
        .await;

        let victim_ip = Ipv4Addr::new(198, 51, 100, 99);
        let targets: Vec<SocketAddr> = (40001..=40006)
            .map(|p| SocketAddr::V4(SocketAddrV4::new(victim_ip, p)))
            .collect();
        let candidates: Vec<_> = targets
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Relay,
            })
            .collect();
        rig.publish(&candidates);

        wait_until("first two victim probes started", || {
            counts.borrow().values().sum::<usize>() >= 2
        })
        .await;

        // Stay inside the 15s per-target cooldown window: the orchestrator must
        // sleep without calling connect again for the remaining cooled-down ports.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let during_cooldown: usize = counts.borrow().values().sum();
        assert_eq!(
            during_cooldown,
            2,
            "orchestrator must not spin connect calls during single-target cooldown (counts={:?})",
            *counts.borrow()
        );
        let (_pkts, total_during, _) = rig.victim_stats(&targets);
        assert!(
            total_during <= 1024,
            "expected <= 1024 B during initial cooldown, got {total_during}"
        );

        // Advance past the 15s refill interval: exactly one additional probe is admitted.
        tokio::time::sleep(Duration::from_secs(6)).await;
        wait_until("third probe admitted after 15s refill", || {
            counts.borrow().values().sum::<usize>() >= 3
        })
        .await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        let after_refill: usize = counts.borrow().values().sum();
        assert_eq!(
            after_refill,
            3,
            "orchestrator must stay quiet again for the next 15s window (counts={:?})",
            *counts.borrow()
        );

        rig.finish().await;
    });
}

#[test]
fn client_orchestrator_pairs_other_targets_while_one_target_is_cooled_down() {
    run(async {
        let counts: ConnectCounts = Rc::new(RefCell::new(BTreeMap::new()));
        let mut rig = ClientPrepaymentRig::start(
            707,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::CountingOrchestrator(counts.clone()),
        )
        .await;

        let healthy_addr = addr("203.0.113.50:443");
        rig.add_server_binding(healthy_addr);

        let victim_ip = Ipv4Addr::new(198, 51, 100, 99);
        let victim_targets: Vec<SocketAddr> = (40001..=40004)
            .map(|p| SocketAddr::V4(SocketAddrV4::new(victim_ip, p)))
            .collect();
        let victim_candidates: Vec<_> = victim_targets
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Relay,
            })
            .collect();

        // Exhaust the victim IP's 2-probe burst cap first so it enters 15s cooldown.
        rig.publish(&victim_candidates);
        wait_until("victim burst exhausted", || {
            counts.borrow().values().sum::<usize>() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Publish a reachable target on a different IP alongside all four victim ports.
        let mut combined = victim_candidates.clone();
        combined.push(PublishedCandidate {
            address: healthy_addr,
            reachability: Reachability::Relay,
        });
        rig.publish(&combined);

        // The healthy target must pair and validate promptly without waiting 15s.
        within("healthy target opens while victim is cooling down", async {
            wait_until("healthy path open", || {
                (1_u32..=10).any(|id| {
                    let path_id = PathId::new(id);
                    path_state(&rig.client_state, path_id) == Some(PathState::Open)
                        && rig.client_conn.lend_connection::<
                            Cap<YukariClientCap<BaseClientChoices, BaseParts>>,
                            (),
                            _,
                        >(|l| match l {
                            ConnectionLoan::Live(mut g) => g
                                .client_path(path_id)
                                .is_some_and(|p| p.entity() == healthy_addr),
                            _ => false,
                        })
                })
            })
            .await;
        })
        .await;

        let victim_connects: usize = victim_targets
            .iter()
            .map(|addr| counts.borrow().get(addr).copied().unwrap_or(0))
            .sum();
        assert_eq!(
            victim_connects,
            2,
            "victim ports must remain cooled down while healthy target pairs (counts={:?})",
            *counts.borrow()
        );
        let (_pkts, victim_bytes, _) = rig.victim_stats(&victim_targets);
        assert!(
            victim_bytes <= 1024,
            "victim bytes must stay <= 1024 B, got {victim_bytes}"
        );

        rig.finish().await;
    });
}

#[test]
fn client_validated_peer_ip_lifts_per_target_cap_immediately() {
    run(async {
        let counts: ConnectCounts = Rc::new(RefCell::new(BTreeMap::new()));
        let mut rig = ClientPrepaymentRig::start(
            808,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::CountingOrchestrator(counts.clone()),
        )
        .await;

        let same_ip = Ipv4Addr::new(203, 0, 113, 60);
        let reachable = SocketAddr::V4(SocketAddrV4::new(same_ip, 4431));
        let extra_a = SocketAddr::V4(SocketAddrV4::new(same_ip, 4432));
        let extra_b = SocketAddr::V4(SocketAddrV4::new(same_ip, 4433));
        let extra_c = SocketAddr::V4(SocketAddrV4::new(same_ip, 4434));
        rig.add_server_binding(reachable);

        // Publish four ports on one IP: port 4431 validates quickly, lifting the
        // per-target cap so ports 4433 and 4434 are probed immediately without a 15s wait.
        rig.publish(&[
            PublishedCandidate {
                address: reachable,
                reachability: Reachability::Relay,
            },
            PublishedCandidate {
                address: extra_a,
                reachability: Reachability::Relay,
            },
            PublishedCandidate {
                address: extra_b,
                reachability: Reachability::Relay,
            },
            PublishedCandidate {
                address: extra_c,
                reachability: Reachability::Relay,
            },
        ]);

        within("validated IP lifts cap for third and fourth ports", async {
            wait_until("all four ports attempted well within 15s", || {
                let c = counts.borrow();
                c.get(&reachable).copied().unwrap_or(0) >= 1
                    && c.get(&extra_b).copied().unwrap_or(0) >= 1
                    && c.get(&extra_c).copied().unwrap_or(0) >= 1
            })
            .await;
        })
        .await;

        rig.finish().await;
    });
}

/// The entity answers one of the pairings toward a victim from an address of
/// its own, on the same path ID. The path opens there, but only the address
/// that validated is relieved of its limit.
#[test]
fn client_validation_from_another_ip_keeps_the_probed_targets_cap() {
    run(async {
        let counts: ConnectCounts = Rc::new(RefCell::new(BTreeMap::new()));
        let mut rig = ClientPrepaymentRig::start(
            909,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::CountingOrchestrator(counts.clone()),
        )
        .await;

        let (own_binding, own_binding_driver) = rig
            .server_endpoint
            .add_connect_only_binding::<_, Primary>(
                rig.net.bind(addr("198.51.100.7:7000")),
                BindingDeclarations::default(),
            )
            .unwrap();
        rig.tasks.push(spawn_binding_driver(own_binding_driver));
        let own_link = within(
            "link from the entity's own address",
            own_binding.connect_link(rig.client_addr),
        )
        .await
        .unwrap()
        .link()
        .clone();

        let victim_ip = Ipv4Addr::new(203, 0, 113, 99);
        let victims: Vec<SocketAddr> = (4001..=4005)
            .map(|p| SocketAddr::V4(SocketAddrV4::new(victim_ip, p)))
            .collect();
        let candidates: Vec<_> = victims
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Punch,
            })
            .collect();
        rig.publish(&candidates);

        let pending_probes = || {
            rig.server_conn
                .lend_connection::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, (), _>(|l| {
                    let ConnectionLoan::Live(g) = l else {
                        panic!("server ended");
                    };
                    g.pending_probes()
                })
        };
        wait_until("victim burst exhausted and a pairing received", || {
            rig.client_target_retry_after(victims[0]).is_some() && !pending_probes().is_empty()
        })
        .await;
        let probe = pending_probes().remove(0);
        let path_id = probe.path_id();
        rig.server_conn
            .lend_connection::<Cap<YukariEntityProbeCap<BaseServerChoices, BaseParts>>, (), _>(
                |l| {
                    let ConnectionLoan::Live(g) = l else {
                        panic!("server ended");
                    };
                    assert!(g.submit(&probe, own_link).is_ok());
                },
            );
        wait_until("path opens from the entity's own address", || {
            path_state(&rig.client_state, path_id) == Some(PathState::Open)
        })
        .await;

        // Stay inside the 15s cooldown window of the victim.
        tokio::time::sleep(Duration::from_secs(3)).await;
        for &victim in &victims {
            assert!(
                rig.client_target_retry_after(victim).is_some(),
                "validation from another IP lifted the cap of {victim}"
            );
        }
        assert_eq!(
            counts.borrow().values().sum::<usize>(),
            2,
            "no further victim port may be tried (counts={:?})",
            *counts.borrow()
        );
        let (_pkts, victim_bytes, _) = rig.victim_stats(&victims);
        assert!(
            victim_bytes <= 1024,
            "victim bytes must stay <= 1024 B, got {victim_bytes}"
        );

        drop(own_binding);
        rig.finish().await;
    });
}

/// A local network change clears the limits and wakes the sleeping driver.
#[test]
fn client_network_change_lifts_per_target_cap_immediately() {
    run(async {
        let counts: ConnectCounts = Rc::new(RefCell::new(BTreeMap::new()));
        let rig = ClientPrepaymentRig::start(
            1010,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::CountingOrchestrator(counts.clone()),
        )
        .await;

        let targets: Vec<SocketAddr> = (4431..=4433)
            .map(|p| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 60), p)))
            .collect();
        let candidates: Vec<_> = targets
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Open,
            })
            .collect();
        rig.publish(&candidates);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(counts.borrow().values().sum::<usize>(), 2);
        assert!(rig.client_target_retry_after(targets[2]).is_some());

        rig.client_conn
            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                g.refill_quota_on_network_change();
            });
        assert_eq!(rig.client_target_retry_after(targets[2]), None);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            targets
                .iter()
                .all(|target| counts.borrow().get(target) == Some(&1)),
            "the third port must go without waiting 15s (counts={:?})",
            *counts.borrow()
        );

        rig.finish().await;
    });
}
