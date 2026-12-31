//! End-to-end regression tests for entity unvalidated probe prepayment bounds (HP-1).

use core::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};
use std::{cell::RefCell, rc::Rc};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_clock_tokio::TokioClock;
use nitori_driver::need::Cap;
use nitori_hetero::list::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::Connection,
    prelude::*,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    paths::{
        PathIdStatus, State as PathState,
        budget::{OnePathAtATime, PathBudget},
    },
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
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::{
    frame::path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_id::PathId,
};
use sakuya_wire_v1::{frame::write::DelimitedFrame as _, transport_error::TransportErrorCode};
use yukari_connection::{
    capabilities::{PairedPath, StartEntityProbeError, YukariEntityCap, YukariEntityProbeCap},
    publish_table::PublishedCandidate,
};
use yukari_wire::{frame::pair_path::PairPathFrame, reachability::Reachability};

use super::{
    fixtures::{
        AppClose, Client, ClientChoices, ClientComposition, ClientTokens, InMemory, Parts, Primary,
        Server, ServerChoices, ServerComposition, addr, aead_tokens, endpoint_config, run,
        spawn_binding_driver, standard_client_yukari, standard_entity_yukari, target, thresholds,
        wait_until, within,
    },
    raw_frames::{seal_and_send_client_on_path_zero, server_target},
    support::pair_addrs,
};

pub(super) struct PairRig {
    pub(super) net: MemoryNetwork<TokioClock>,
    pub(super) server_addr: SocketAddr,
    pub(super) server_endpoint: Endpoint<InMemory>,
    pub(super) client_endpoint: Endpoint<InMemory>,
    _client_handle: BindingHandle<MemoryBinding<TokioClock>, InMemory>,
    _incoming: crate::host::Incoming<InMemory>,
    pub(super) link_0: <ClientChoices as ConnectionChoices>::Link,
    pub(super) client_state: Rc<RefCell<Connection<ClientComposition>>>,
    pub(super) server_state: Rc<RefCell<Connection<ServerComposition>>>,
    pub(super) client_conn: ConnectionHandle<Rc<RefCell<Connection<ClientComposition>>>>,
    pub(super) server_conn: ConnectionHandle<Rc<RefCell<Connection<ServerComposition>>>>,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl PairRig {
    pub(super) async fn start(
        seed: u64,
        server_addr: SocketAddr,
        client_addr: SocketAddr,
        budget: u64,
    ) -> Self {
        let net = MemoryNetwork::new(TokioClock, seed, server_addr, Impairments::default());
        let mp = || MultipathConnectionArgs {
            budget: Some(PathBudget::new(NonZeroU64::new(budget).unwrap(), None).unwrap()),
            policy: OnePathAtATime,
        };

        let server_cfg = ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(ServerChoices, Parts),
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
            endpoint_config(0x5e5e_8000_0000_0000 ^ seed),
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
                v1_config!(ClientChoices, Parts),
                mp(),
                standard_client_yukari(8),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_8000_0000_0000 ^ seed));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within("client initial", client_handle.connect_link(server_addr))
            .await
            .unwrap();
        let link_0 = outgoing.link().clone();
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing
                .configure::<Client>(client_cfg, target())
                .start()
                .unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(client_work));

        let input = within("incoming", incoming.recv()).await.unwrap();
        let started = input.start::<Server>(server_cfg).unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(started, crate::host::server_handshake());
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(server_work));

        within("client hs", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server hs", server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("yukari enabled", || {
            server_conn.lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                match l {
                    ConnectionLoan::Live(g) => g.negotiation().is_some(),
                    _ => false,
                }
            })
        })
        .await;

        server_conn.lend_yukari::<Cap<YukariEntityCap<ServerChoices, Parts>>, _>(|l| {
            let ConnectionLoan::Live(mut g) = l else {
                panic!("server ended");
            };
            g.sync_desired(&[PublishedCandidate {
                address: server_addr,
                reachability: Reachability::Punch,
            }])
            .unwrap();
        });

        Self {
            net,
            server_addr,
            server_endpoint,
            client_endpoint,
            _client_handle: client_handle,
            _incoming: incoming,
            link_0,
            client_state,
            server_state,
            client_conn,
            server_conn,
            tasks,
        }
    }

    pub(super) async fn submit_probe(
        &self,
        pid: PathId,
    ) -> Result<
        PairedPath<sakuya_connection::clock::InstantOf<ServerChoices>>,
        StartEntityProbeError<sakuya_connection::v1::CloseCauseOf<ServerChoices, Parts>>,
    > {
        let probe = self
            .server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("server ended");
                };
                g.pending_probes()
                    .into_iter()
                    .find(|p| p.path_id() == pid)
                    .expect("expected pending probe")
            });
        let attempt = self
            .server_conn
            .lend_connection::<Cap<YukariEntityProbeCap<ServerChoices, Parts>>, (), _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                let source = g.links(&probe, self.server_addr).remove(0);
                g.connect_beside(&probe, &source).unwrap()
            });
        let link = within("connect probe link", attempt).await.unwrap();
        self.server_conn
            .lend_yukari::<Cap<YukariEntityProbeCap<ServerChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(g) = l else {
                    panic!("server ended");
                };
                g.submit(&probe, link)
            })
    }

    pub(super) async fn submit_probe_expect_ok(&self, pid: PathId) {
        self.submit_probe(pid)
            .await
            .expect("expected probe submission to succeed");
    }

    pub(super) fn datagrams_sent_to(&self, destination: SocketAddr) -> Vec<usize> {
        self.net
            .sent_to(destination)
            .into_iter()
            .map(|bytes| bytes.len())
            .collect()
    }

    pub(super) async fn shut_down(self) {
        self.client_conn.close(AppClose(0));
        let _ = within("client close", self.client_conn.closed()).await;
        drop((self._incoming, self._client_handle));
        self.server_endpoint.close();
        self.client_endpoint.close();
        for task in self.tasks {
            within("task end", task).await.unwrap();
        }
    }
}

/// Regression test for HP-1 (layer 1: active unvalidated 4-tuple deduplication):
/// 16 concurrent PAIR_PATH frames pointing to the same unvalidated 4-tuple must
/// NOT stack prepayments on the shared sakuya LinkEntry beyond a single probe's
/// prepayment (512 B), keeping every datagram strictly below 1200 B.
#[test]
fn single_unvalidated_four_tuple_does_not_stack_prepayments_across_concurrent_paths() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_addr = addr("192.0.2.99:55555");
        let rig = PairRig::start(401, server_addr, client_addr, 20).await;

        wait_until("paths 1..=16 prepared", || {
            (1u32..=16).all(|id| {
                server_target(&rig.server_state, PathId::new(id))
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
        })
        .await;

        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                for id in 1u32..=16 {
                    PairPathFrame::new(
                        VarIntField::shortest(PathId::new(id)),
                        pair_addrs(server_addr, victim_addr),
                    )
                    .write_to(buf);
                }
            },
        );

        wait_until("server queues 16 pending probes", || {
            rig.server_conn
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(g) => g.pending_probes().len() == 16,
                    _ => false,
                })
        })
        .await;

        for id in 1u32..=16 {
            rig.submit_probe_expect_ok(PathId::new(id)).await;
        }

        // Wait for probes to transmit, then allow PTOs to settle.
        wait_until("at least one probe datagram sent to victim", || {
            !rig.datagrams_sent_to(victim_addr).is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(800)).await;

        let sizes = rig.datagrams_sent_to(victim_addr);
        let total: usize = sizes.iter().sum();
        let max_size = sizes.iter().copied().max().unwrap_or(0);
        assert!(
            total <= 512,
            "same unvalidated 4-tuple must not stack prepayment above 512 B; got total={total} sizes={sizes:?}"
        );
        assert!(
            max_size <= 512,
            "no datagram may exceed single probe prepayment (512 B); got max={max_size} sizes={sizes:?}"
        );

        // Connection-level probe bucket was still debited for all 16 submissions
        // (preventing free claim_and_add spam).
        let remaining = rig
            .server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                ConnectionLoan::Live(g) => g.probe_quota().unwrap().available_bytes,
                _ => panic!("server ended"),
            });
        assert_eq!(remaining, 0);

        rig.shut_down().await;
    });
}

/// Relay-style bypass check for layer 1:
/// Path 1 receives 512 B prepayment and Path 2 attaches to the same unvalidated
/// 4-tuple (0 B). Even after Path 1 is abandoned and ends, Path 2 still keeps
/// the unvalidated LinkEntry alive, so Path 3 on the same 4-tuple must also
/// receive 0 B prepayment.
#[test]
fn overlapping_unvalidated_paths_keep_dedup_until_last_path_ends() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let victim_addr = addr("192.0.2.99:55555");
        let rig = PairRig::start(402, server_addr, client_addr, 8).await;

        wait_until("paths 1..=3 prepared", || {
            (1u32..=3).all(|id| {
                server_target(&rig.server_state, PathId::new(id))
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
        })
        .await;

        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                for id in [1u32, 2] {
                    PairPathFrame::new(
                        VarIntField::shortest(PathId::new(id)),
                        pair_addrs(server_addr, victim_addr),
                    )
                    .write_to(buf);
                }
            },
        );
        wait_until("paths 1 and 2 queued", || {
            rig.server_conn
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(g) => g.pending_probes().len() == 2,
                    _ => false,
                })
        })
        .await;

        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;

        wait_until("initial probe sent to victim", || {
            !rig.datagrams_sent_to(victim_addr).is_empty()
        })
        .await;

        // Abandon only Path 1 and wait until its PathEntry reaches Ended,
        // while Path 2 keeps the same unvalidated LinkEntry alive.
        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                write_path_abandon_frame(
                    buf,
                    PathAbandonFrame::new(
                        VarIntField::shortest(PathId::new(1)),
                        VarIntField::shortest(TransportErrorCode::NO_ERROR),
                    ),
                );
            },
        );
        wait_until("path 1 ended on server", || {
            matches!(
                server_target(&rig.server_state, PathId::new(1)),
                Some(PathIdStatus::Ended) | None
            )
        })
        .await;

        // Now submit Path 3 on the same 4-tuple while Path 2 is still unvalidated.
        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new(3)),
                    pair_addrs(server_addr, victim_addr),
                )
                .write_to(buf);
            },
        );
        wait_until("path 3 queued", || {
            rig.server_conn
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(g) => g
                        .pending_probes()
                        .iter()
                        .any(|p| p.path_id() == PathId::new(3)),
                    _ => false,
                })
        })
        .await;
        rig.submit_probe_expect_ok(PathId::new(3)).await;

        tokio::time::sleep(Duration::from_millis(800)).await;
        let sizes = rig.datagrams_sent_to(victim_addr);
        let total: usize = sizes.iter().sum();
        assert!(
            total <= 512,
            "overlapping unvalidated Path 2 must prevent Path 3 from adding prepayment; got total={total} sizes={sizes:?}"
        );

        rig.shut_down().await;
    });
}

/// Regression test for HP-1 (layer 1, same underlying `LinkId`):
/// Two published entity addresses that both resolve to the same local socket
/// share one underlying sakuya `LinkId`. Concurrent active probes through both
/// published addresses toward the same client address must NOT stack prepayment
/// above a single probe charge (512 B).
#[test]
fn two_entity_addresses_on_one_socket_do_not_stack_on_one_link() {
    run(async {
        let server = addr("198.51.100.1:443");
        let alias = addr("203.0.113.7:4433");
        let rig = PairRig::start(903, server, addr("192.0.2.1:50000"), 8).await;

        rig.server_conn
            .lend_yukari::<Cap<YukariEntityCap<ServerChoices, Parts>>, _>(|l| {
                let ConnectionLoan::Live(mut g) = l else {
                    panic!("server ended");
                };
                g.sync_desired(&[
                    PublishedCandidate {
                        address: server,
                        reachability: Reachability::Punch,
                    },
                    PublishedCandidate {
                        address: alias,
                        reachability: Reachability::Punch,
                    },
                ])
                .unwrap();
            });

        wait_until("paths 1..=2 prepared", || {
            (1u32..=2).all(|id| {
                server_target(&rig.server_state, PathId::new(id))
                    == Some(PathIdStatus::Live(PathState::Prepared))
            })
        })
        .await;

        let victim = addr("192.0.2.99:1001");
        let _ = seal_and_send_client_on_path_zero(
            &rig.client_state,
            &rig.server_state,
            &rig.link_0,
            |buf| {
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new(1)),
                    pair_addrs(server, victim),
                )
                .write_to(buf);
                PairPathFrame::new(
                    VarIntField::shortest(PathId::new(2)),
                    pair_addrs(alias, victim),
                )
                .write_to(buf);
            },
        );

        wait_until("2 probes queued", || {
            rig.server_conn
                .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(g) => g.pending_probes().len() == 2,
                    _ => false,
                })
        })
        .await;

        rig.submit_probe_expect_ok(PathId::new(1)).await;
        rig.submit_probe_expect_ok(PathId::new(2)).await;
        tokio::time::sleep(Duration::from_millis(800)).await;

        let sizes = rig.datagrams_sent_to(victim);
        let total: usize = sizes.iter().sum();
        assert!(total > 0);
        assert!(
            total <= 512,
            "two published addresses sharing one local socket must not stack prepayment on one link; got total={total} sizes={sizes:?}"
        );

        rig.shut_down().await;
    });
}
