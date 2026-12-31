//! End-to-end tests for client-side unvalidated target prepayment bounds and
//! orchestrator per-target cooldown handling.

use core::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_clock_tokio::TokioClock;
use nitori_driver::need::Cap;
use nitori_hetero::list::list;
use sakuya_connection::{
    connection_driver::Connection,
    prelude::*,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    application::AbandonPaths,
    paths::budget::{OnePathAtATime, PathBudget},
};
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    endpoint::{BindingHandle, Endpoint},
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
};
use sakuya_test_support::network::{Impairments, MemoryBinding, MemoryNetwork};
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::{
    external_lookup::{ExternalAddressLookup, ObservationVersion},
    network_change::LocalNetworkChanges,
};
use yukari_connection::{
    capabilities::{YukariClientCap, YukariClientPairCap, YukariEntityCap},
    publish_table::PublishedCandidate,
};
use yukari_hole_punching::{
    NoAddressLink,
    external_driver::{drive_client_beside, drive_client_orchestrator},
    policy::OrchestratorConfig,
};
use yukari_wire::{
    error::CANDIDATE_ADDRESS_WITHDRAWN, frame::pair_path::PairAddresses, reachability::Reachability,
};

use super::fixtures::{
    AppClose, BaseClient, BaseClientChoices, BaseClientComposition, BaseParts, BaseServer,
    BaseServerChoices, BaseServerComposition, ClientTokens, InMemory, Primary, addr, aead_tokens,
    endpoint_config, run, spawn_binding_driver, standard_client_yukari, standard_entity_yukari,
    target, thresholds, wait_until, within,
};

struct NoNetworkChanges;
impl LocalNetworkChanges for NoNetworkChanges {
    type WaitChange<'a> = core::future::Pending<Option<u64>>;
    fn network_epoch(&self) -> u64 {
        0
    }
    fn wait_network_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        core::future::pending()
    }
}

struct NoExternalObservations;
impl ExternalAddressLookup<NoAddressLink> for NoExternalObservations {
    type WaitChange<'a> = core::future::Pending<Option<ObservationVersion>>;
    fn observation_version(&self, _local: &SocketAddr) -> ObservationVersion {
        ObservationVersion::EMPTY
    }
    fn visit_external_addresses(
        &self,
        _local: &SocketAddr,
        _visit: impl FnMut(&SocketAddr),
    ) -> ObservationVersion {
        ObservationVersion::EMPTY
    }
    fn wait_external_change<'a>(
        &'a self,
        _local: &'a SocketAddr,
        _seen: ObservationVersion,
    ) -> Self::WaitChange<'a> {
        core::future::pending()
    }
}

pub(super) type ClientHandle = ConnectionHandle<Rc<RefCell<Connection<BaseClientComposition>>>>;
pub(super) type ServerHandle = ConnectionHandle<Rc<RefCell<Connection<BaseServerComposition>>>>;
pub(super) type ConnectCounts = Rc<RefCell<BTreeMap<SocketAddr, usize>>>;

pub(super) enum DriverMode {
    None,
    Beside,
    CountingOrchestrator(ConnectCounts),
}

pub(super) struct ClientPrepaymentRig {
    pub(super) net: MemoryNetwork<TokioClock>,
    pub(super) client_addr: SocketAddr,
    pub(super) server_endpoint: Endpoint<InMemory>,
    pub(super) client_endpoint: Endpoint<InMemory>,
    _client_binding: BindingHandle<MemoryBinding<TokioClock>, InMemory>,
    _incoming: crate::host::Incoming<InMemory>,
    pub(super) client_state: Rc<RefCell<Connection<BaseClientComposition>>>,
    pub(super) client_conn: ClientHandle,
    pub(super) server_conn: ServerHandle,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ClientPrepaymentRig {
    pub(super) async fn start(
        seed: u64,
        server_addr: SocketAddr,
        client_addr: SocketAddr,
        max_candidates: u32,
        path_budget: u64,
        driver_mode: DriverMode,
    ) -> Self {
        let net = MemoryNetwork::new(TokioClock, seed, server_addr, Impairments::default());
        let mp = || MultipathConnectionArgs {
            budget: Some(PathBudget::new(NonZeroU64::new(path_budget).unwrap(), None).unwrap()),
            policy: OnePathAtATime,
        };

        let server_cfg = ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(BaseServerChoices, BaseParts),
                mp(),
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_9000_0000_0000 ^ seed),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            super::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                v1_config!(BaseClientChoices, BaseParts),
                mp(),
                standard_client_yukari(max_candidates),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_9000_0000_0000 ^ seed));
        // Like a UDP socket, also take packets from peers the client never
        // contacted.
        let (client_binding, client_binding_driver) = client_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within("client initial", client_binding.connect_link(server_addr))
            .await
            .unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing
                .configure::<BaseClient>(client_cfg, target())
                .start()
                .unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(client_work));

        let input = within("incoming", incoming.recv()).await.unwrap();
        let started = input.start::<BaseServer>(server_cfg).unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(started, crate::host::server_handshake());
        let server_conn =
            ConnectionHandle::new(server_state).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(server_work));

        within("client hs", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server hs", server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("yukari enabled on both", || {
            let s = server_conn
                .lend_connection::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, (), _>(
                    |l| matches!(l, ConnectionLoan::Live(g) if g.negotiation().is_some()),
                );
            let c = client_conn
                .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(
                    |l| match l {
                        ConnectionLoan::Live(mut g) => g.negotiation().is_some(),
                        _ => false,
                    },
                );
            s && c
        })
        .await;

        match driver_mode {
            DriverMode::None => {}
            DriverMode::Beside => {
                tasks.push(tokio::task::spawn_local(drive_client_beside::<
                    _,
                    NoAddressLink,
                    _,
                    _,
                >(
                    client_conn.clone(),
                    OrchestratorConfig::standard(),
                    NoNetworkChanges,
                    NoExternalObservations,
                )));
            }
            DriverMode::CountingOrchestrator(counts) => {
                let handle = client_conn.clone();
                tasks.push(tokio::task::spawn_local(drive_client_orchestrator::<
                    _,
                    NoAddressLink,
                    _,
                    _,
                    _,
                    _,
                    _,
                >(
                    handle.clone(),
                    OrchestratorConfig::standard(),
                    NoNetworkChanges,
                    NoExternalObservations,
                    move |local, peer| {
                        *counts.borrow_mut().entry(peer).or_insert(0) += 1;
                        let attempt = handle
                            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(
                                |loan| match loan {
                                    ConnectionLoan::Live(mut guard) => {
                                        guard.connect_beside(local, peer)
                                    }
                                    ConnectionLoan::Ended(_) => None,
                                },
                            );
                        async move {
                            let Some(attempt) = attempt else {
                                return Err(None);
                            };
                            attempt.await.map_err(Some)
                        }
                    },
                )));
            }
        }

        Self {
            net,
            client_addr,
            server_endpoint,
            client_endpoint,
            _client_binding: client_binding,
            _incoming: incoming,
            client_state,
            client_conn,
            server_conn,
            tasks,
        }
    }

    pub(super) fn add_server_binding(&mut self, bind_addr: SocketAddr) {
        let (_, binding_driver) = self
            .server_endpoint
            .add_accepting_binding::<_, Primary>(
                self.net.bind(bind_addr),
                BindingDeclarations::default(),
            )
            .unwrap();
        self.tasks.push(spawn_binding_driver(binding_driver));
    }

    pub(super) fn publish(&self, desired: &[PublishedCandidate]) {
        self.server_conn
            .lend_yukari::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(desired).unwrap();
            });
    }

    pub(super) fn client_quota_available(&self) -> u64 {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                g.probe_quota().unwrap().available_bytes
            })
    }

    pub(super) fn client_target_retry_after(&self, target: SocketAddr) -> Option<Duration> {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                g.target_probe_retry_after(target)
            })
    }

    pub(super) fn victim_stats(&self, targets: &[SocketAddr]) -> (usize, usize, usize) {
        let mut packets = 0usize;
        let mut total = 0usize;
        let mut max_pkt = 0usize;
        for &dst in targets {
            for pkt in self.net.sent_to(dst) {
                packets += 1;
                total += pkt.len();
                max_pkt = max_pkt.max(pkt.len());
            }
        }
        (packets, total, max_pkt)
    }

    pub(super) async fn finish(self) {
        self.client_conn.close(AppClose(0));
        let _ = within("client closed", self.client_conn.closed()).await;
        drop((self._incoming, self._client_binding));
        self.server_endpoint.close();
        self.client_endpoint.close();
        for task in self.tasks {
            within("task ended", task).await.unwrap();
        }
    }
}

#[test]
fn client_multi_port_per_target_cap_bounds_relay_open_and_punch() {
    run(async {
        for reach in [Reachability::Relay, Reachability::Open, Reachability::Punch] {
            let rig = ClientPrepaymentRig::start(
                101 + reach as u64,
                addr("198.51.100.1:443"),
                addr("192.0.2.1:50000"),
                8,
                20,
                DriverMode::Beside,
            )
            .await;

            let victim_ip = Ipv4Addr::new(198, 51, 100, 99);
            let batch1: Vec<SocketAddr> = (40001..=40008)
                .map(|p| SocketAddr::V4(SocketAddrV4::new(victim_ip, p)))
                .collect();
            let batch2: Vec<SocketAddr> = (40009..=40016)
                .map(|p| SocketAddr::V4(SocketAddrV4::new(victim_ip, p)))
                .collect();
            let all_targets: Vec<SocketAddr> = batch1.iter().chain(&batch2).copied().collect();

            let c1: Vec<_> = batch1
                .iter()
                .map(|&address| PublishedCandidate {
                    address,
                    reachability: reach,
                })
                .collect();
            rig.publish(&c1);
            wait_until("initial two probes spent", || {
                rig.client_quota_available() <= 7168
            })
            .await;

            // Publish a second batch of 8 ports on the same victim IP inside the 15s window.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let c2: Vec<_> = batch2
                .iter()
                .map(|&address| PublishedCandidate {
                    address,
                    reachability: reach,
                })
                .collect();
            rig.publish(&c2);
            tokio::time::sleep(Duration::from_secs(3)).await;

            let (_pkts, total, max_pkt) = rig.victim_stats(&all_targets);
            assert!(
                total <= 1024,
                "reach={reach:?}: expected <= 1024 B to single victim IP within 15s window, got {total}"
            );
            assert!(
                max_pkt < 1200,
                "reach={reach:?}: expected single packet < 1200 B, got {max_pkt}"
            );
            assert!(
                rig.client_quota_available() >= 7168,
                "reach={reach:?}: single victim must not drain connection bucket (remaining={})",
                rig.client_quota_available()
            );
            rig.finish().await;
        }
    });
}

#[test]
fn client_withdrawn_republish_loop_capped_on_single_victim_port() {
    run(async {
        let rig = ClientPrepaymentRig::start(
            202,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            24,
            DriverMode::Beside,
        )
        .await;
        let victim = addr("198.51.100.99:443");

        // First two withdrawn-and-republished rounds fit in the 2 * prepaid burst cap.
        for round in 1_u64..=2 {
            rig.publish(&[PublishedCandidate {
                address: victim,
                reachability: Reachability::Relay,
            }]);
            let target_remaining = 8192 - round * 512;
            wait_until("client started pair for burst round", || {
                rig.client_quota_available() <= target_remaining
            })
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            rig.publish(&[]);
            rig.server_conn
                .abandon_path(PathId::new(round as u32), CANDIDATE_ADDRESS_WITHDRAWN);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Subsequent republish rounds within the 15s window must be capped by the per-target bucket.
        for _ in 3..=8 {
            rig.publish(&[PublishedCandidate {
                address: victim,
                reachability: Reachability::Relay,
            }]);
            tokio::time::sleep(Duration::from_millis(200)).await;
            rig.publish(&[]);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
        let (_pkts, total, max_pkt) = rig.victim_stats(&[victim]);
        assert!(
            total <= 1024,
            "withdrawn republish loop must stay <= 1024 B within 15s window, got {total}"
        );
        assert!(
            max_pkt < 1200,
            "expected single packet < 1200 B, got {max_pkt}"
        );
        assert!(
            rig.client_quota_available() >= 7168,
            "withdrawn republish loop must not drain connection bucket (remaining={})",
            rig.client_quota_available()
        );
        rig.finish().await;
    });
}

#[test]
fn client_six_to_four_and_teredo_share_single_ipv4_target_cap() {
    run(async {
        let rig = ClientPrepaymentRig::start(
            303,
            addr("[2001:db8:1::1]:443"),
            addr("[2001:db8:2::1]:50000"),
            16,
            20,
            DriverMode::Beside,
        )
        .await;

        let mut targets = Vec::new();
        for subnet in 1_u16..=8 {
            let ip = Ipv6Addr::new(0x2002, 0xc633, 0x6463, subnet, 0, 0, 0, 1);
            targets.push(SocketAddr::V6(SocketAddrV6::new(ip, 443, 0, 0)));
        }
        // Teredo client IPv4 198.51.100.99 bitwise-inverted is 0x39cc:9b9c.
        for port_xor in 1_u16..=8 {
            let ip = Ipv6Addr::new(0x2001, 0x0000, 0xc633, 0x6401, 0, port_xor, 0x39cc, 0x9b9c);
            targets.push(SocketAddr::V6(SocketAddrV6::new(ip, 443, 0, 0)));
        }
        let candidates: Vec<_> = targets
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Relay,
            })
            .collect();
        rig.publish(&candidates);
        wait_until("initial two 6to4/Teredo probes spent", || {
            rig.client_quota_available() <= 7168
        })
        .await;
        tokio::time::sleep(Duration::from_secs(4)).await;

        let (_pkts, total, _max_pkt) = rig.victim_stats(&targets);
        assert!(
            total <= 1024,
            "6to4 + Teredo pointing to one IPv4 must share 1024 B burst cap, got {total}"
        );
        assert!(
            rig.client_quota_available() >= 7168,
            "6to4 + Teredo spray must not drain connection bucket (remaining={})",
            rig.client_quota_available()
        );
        rig.finish().await;
    });
}

#[test]
fn client_ipv6_same_slash64_shares_single_target_cap() {
    run(async {
        let rig = ClientPrepaymentRig::start(
            404,
            addr("[2001:db8:1::1]:443"),
            addr("[2001:db8:2::1]:50000"),
            16,
            20,
            DriverMode::Beside,
        )
        .await;

        let targets: Vec<SocketAddr> = (1_u16..=16)
            .map(|iid| {
                let ip = Ipv6Addr::new(0x2001, 0x0db8, 0xdead, 0xbeef, 0, 0, 0, iid);
                SocketAddr::V6(SocketAddrV6::new(ip, 443, 0, 0))
            })
            .collect();
        let candidates: Vec<_> = targets
            .iter()
            .map(|&address| PublishedCandidate {
                address,
                reachability: Reachability::Relay,
            })
            .collect();
        rig.publish(&candidates);
        wait_until("initial two /64 probes spent", || {
            rig.client_quota_available() <= 7168
        })
        .await;
        tokio::time::sleep(Duration::from_secs(4)).await;

        let (_pkts, total, _max_pkt) = rig.victim_stats(&targets);
        assert!(
            total <= 1024,
            "IPv6 addresses in one /64 must share 1024 B burst cap, got {total}"
        );
        assert!(
            rig.client_quota_available() >= 7168,
            "IPv6 /64 spray must not drain connection bucket (remaining={})",
            rig.client_quota_available()
        );
        rig.finish().await;
    });
}

#[test]
fn client_direct_pair_cap_deduplicates_same_unvalidated_four_tuple() {
    run(async {
        let rig = ClientPrepaymentRig::start(
            505,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::None,
        )
        .await;

        let victim = addr("198.51.100.99:443");
        rig.publish(&[PublishedCandidate {
            address: victim,
            reachability: Reachability::Relay,
        }]);
        wait_until("client received victim candidate", || {
            rig.client_conn
                .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|l| {
                    let ConnectionLoan::Live(mut g) = l else {
                        return false;
                    };
                    g.candidates().is_some_and(|c| {
                        c.effective_candidates().iter().any(|e| e.address == victim)
                    })
                })
        })
        .await;

        let generation = rig
            .client_conn
            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("client ended");
                };
                g.candidates()
                    .unwrap()
                    .effective_candidates()
                    .into_iter()
                    .find(|e| e.address == victim)
                    .unwrap()
                    .generation
            });

        let pairs = PairAddresses::V4 {
            entity: match victim {
                SocketAddr::V4(v4) => v4,
                _ => unreachable!(),
            },
            client: match rig.client_addr {
                SocketAddr::V4(v4) => v4,
                _ => unreachable!(),
            },
        };

        for _ in 0..8 {
            let connect = rig
                .client_conn
                .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(
                    |l| {
                        let ConnectionLoan::Live(mut g) = l else {
                            panic!("client ended");
                        };
                        g.connect_beside(rig.client_addr, victim).unwrap()
                    },
                );
            let link = within("connect_beside victim", connect).await.unwrap();
            let res = rig
                .client_conn
                .lend_yukari::<Cap<YukariClientPairCap<BaseClientChoices, BaseParts>>, _>(|l| {
                    let ConnectionLoan::Live(g) = l else {
                        panic!("client ended");
                    };
                    g.begin_pair_and_probe(link, pairs, Reachability::Relay, generation)
                });
            assert!(res.is_ok(), "same-tuple submit failed: {res:?}");
        }

        tokio::time::sleep(Duration::from_secs(4)).await;
        let (_pkts, total, max_pkt) = rig.victim_stats(&[victim]);
        assert!(
            total <= 512,
            "concurrent probes on one unvalidated 4-tuple must not stack prepayment beyond 512 B, got {total}"
        );
        assert!(
            max_pkt < 1200,
            "unvalidated 4-tuple must never emit a packet >= 1200 B, got {max_pkt}"
        );
        rig.finish().await;
    });
}
