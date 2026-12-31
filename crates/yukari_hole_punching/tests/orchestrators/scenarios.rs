use core::{net::SocketAddr, pin::Pin, time::Duration};
use std::{cell::RefCell, rc::Rc, sync::Arc};

use kasen_handshake::clock::SystemClock;
use nitori_clock_tokio::TokioClock;
use nitori_hetero::list::list;
use sakuya_connection::{
    connection_driver::Connection,
    prelude::*,
    v1::{application_handles::connection::ConnectionHandle, retry::ContinueOnRetry},
};
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
};
use sakuya_test_support::network::{Impairments, MemoryLink, MemoryNetwork};
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::shared::{LocalPunchAddress, shared_address_table};
use yukari_connection::negotiation::NegotiationState;
use yukari_hole_punching::{
    NoAddressLink,
    external_driver::{
        drive_client_beside, drive_client_orchestrator, drive_client_with_locals,
        drive_entity_probes, drive_entity_publisher,
    },
    policy::OrchestratorConfig,
};

use super::fixtures::{
    AppClose, BaseClient, BaseClientChoices, BaseClientComposition, BaseParts, BaseServer,
    BaseServerChoices, BaseServerComposition, ClientTokens, CountingAddressStub, Primary, addr,
    aead_tokens, endpoint_config, multipath_args, path_state, run, spawn_binding_driver,
    standard_client_yukari, standard_entity_yukari, target, thresholds, wait_until, within,
};

fn client_crypto_capacities() -> ClientCryptoReceiveCapacities {
    ClientCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 64 * 1024 + 4,
        one_rtt: 16 * 1024 + 4,
    }
}

fn server_crypto_capacities() -> ServerCryptoReceiveCapacities {
    ServerCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 4096,
    }
}

async fn verify_auto_pair_keepalive_and_consent_abandon(
    net: &MemoryNetwork<TokioClock>,
    server_addr_2: SocketAddr,
    blackhole: SocketAddr,
    server_table: &yukari_address::shared::SharedAddressTable<MemoryLink<TokioClock>>,
    server_state: &Rc<RefCell<Connection<BaseServerComposition>>>,
    client_state: &Rc<RefCell<Connection<BaseClientComposition>>>,
    label: &str,
) {
    let client =
        ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
    server_table
        .writer
        .set_local_punch_addresses([LocalPunchAddress {
            address: server_addr_2,
            local: server_addr_2,
        }]);

    let path_1 = PathId::new(1);
    wait_until(&format!("{label} automatically opens path 1"), || {
        path_state(client_state, path_1) == Some(PathState::Open)
            && path_state(server_state, path_1) == Some(PathState::Open)
    })
    .await;

    // A second observer can still see validation after the default client
    // has used it. Keep the record through consent expiry and retirement.
    let retained = client.lend_connection::<nitori_driver::need::Cap<
        yukari_connection::capabilities::YukariClientCap<BaseClientChoices, BaseParts>,
    >, (), _>(|loan| {
        let sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(mut guard) =
            loan
        else {
            panic!("client ended before consent check");
        };
        guard.client_path(path_1).unwrap()
    });
    let validated = retained.snapshot().validated_at.unwrap();
    assert_eq!(retained.entity(), server_addr_2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    net.redirect(server_addr_2, Some(blackhole));
    let sent_before_keepalive = net.sent_to(server_addr_2).len();

    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(
        net.sent_to(server_addr_2).len() > sent_before_keepalive,
        "expected 10s keepalive PINGs to server_addr_2 ({label})"
    );
    assert_eq!(path_state(client_state, path_1), Some(PathState::Open));

    tokio::time::sleep(Duration::from_secs(20)).await;
    wait_until(
        &format!("{label} abandons path 1 on both ends after 30s consent timeout"),
        || path_state(client_state, path_1).is_none() && path_state(server_state, path_1).is_none(),
    )
    .await;
    let snapshot = retained.snapshot();
    assert_eq!(snapshot.validated_at, Some(validated));
    assert!(snapshot.abandoned.is_some());
    assert!(snapshot.end.is_some());
    assert_eq!(
        path_state(client_state, PathId::ZERO),
        Some(PathState::Open)
    );
    assert_eq!(
        path_state(server_state, PathId::ZERO),
        Some(PathState::Open)
    );
}

#[test]
fn beside_existing_link_pairs_keeps_alive_and_abandons_after_consent_timeout() {
    drive_case(Connector::Beside);
}

mod client_retry;
mod local_changes;
mod pending_connect;
mod publisher_cancellation;

#[test]
fn external_driver_auto_pairs_keepalives_and_abandons_after_consent_timeout() {
    external_driver_case(None);
}

fn external_driver_case(case: Option<pending_connect::Case>) {
    drive_case(Connector::External(case));
}

#[test]
fn external_client_rejects_a_link_from_another_local_and_retries_after_backoff() {
    drive_case(Connector::WrongLocalOnce);
}

#[test]
fn host_can_pair_from_a_new_binding_without_an_existing_connection_link() {
    drive_case(Connector::NewBinding);
}

#[test]
fn slow_failed_candidates_leave_the_only_charge_for_a_third_address() {
    drive_case(Connector::SingleCharge);
}

enum Connector {
    SingleCharge,
    NewBinding,
    Beside,
    External(Option<pending_connect::Case>),
    WrongLocalOnce,
}

fn drive_case(connector: Connector) {
    use nitori_hetero::sum::Sum2;
    use sakuya_link::Link as _;
    use tokio::time::Instant;

    run(async {
        let beside = matches!(connector, Connector::Beside);
        let wrong_local = matches!(connector, Connector::WrongLocalOnce);
        let single_charge = matches!(connector, Connector::SingleCharge);
        let new_binding = single_charge || matches!(connector, Connector::NewBinding);
        let case = match connector {
            Connector::External(case) => case,
            _ => None,
        };
        let server_addr = addr("198.51.100.1:443");
        let server_addr_2 = addr("198.51.100.2:443");
        let blackhole = addr("198.51.100.254:443");
        let client_addr = addr("192.0.2.1:50000");

        let net = MemoryNetwork::new(TokioClock, 2, server_addr, Impairments::default());
        let server_table = shared_address_table::<MemoryLink<TokioClock>>();
        let client_table = shared_address_table::<MemoryLink<TokioClock>>();

        let server_cfg = ServerConnectionConfig::new(
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BaseServerChoices, BaseParts),
                multipath_args(true),
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_1000_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::orchestrators::fixtures::DEADLINE,
        );
        let (_, server_binding_driver_1) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();
        let (_, server_binding_driver_2) = server_endpoint
            .add_accepting_binding::<_, Primary>(
                net.bind(server_addr_2),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BaseClientChoices, BaseParts),
                multipath_args(true),
                if single_charge {
                    local_changes::single_charge()
                } else {
                    standard_client_yukari(8)
                },
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_1000_0000_0000));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
            .unwrap();
        let client_handle = Rc::new(client_handle);

        let mut tasks = vec![
            service,
            spawn_binding_driver(server_binding_driver_1),
            spawn_binding_driver(server_binding_driver_2),
            spawn_binding_driver(client_binding_driver),
        ];

        if let Some(address) = case
            .as_ref()
            .and_then(pending_connect::Case::second_address)
        {
            let (_, driver) = server_endpoint
                .add_accepting_binding::<_, Primary>(
                    net.bind(address),
                    BindingDeclarations::default(),
                )
                .unwrap();
            tasks.push(spawn_binding_driver(driver));
        }

        let outgoing = within(
            "client takes initial link",
            client_handle.connect_link(server_addr),
        )
        .await
        .unwrap();
        let outgoing = outgoing.configure::<BaseClient>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(
            outgoing.start().unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(client_work));

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let started = input.start::<BaseServer>(server_cfg).unwrap();
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(started, crate::host::server_handshake());
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");
        tasks.push(crate::host::spawn(server_work));

        tasks.push(tokio::task::spawn_local(drive_entity_probes(
            server_conn.clone(),
            server_table.reader.clone(),
        )));
        let publisher = drive_entity_publisher(
            server_conn.clone(),
            server_table.reader.clone(),
            server_table.reader.clone(),
            core::time::Duration::from_secs(10),
        );
        let entity_task = tokio::task::spawn_local(async move { publisher.await.unwrap() });
        let attempts = Rc::new(RefCell::new(Vec::<Instant>::new()));
        // The memory binding reaches any IPv4 peer. Loopback is filtered
        // out of address selection, so only the original local is eligible
        // regardless of the order of the connection's live entries.
        let other_addr = addr("127.0.0.1:50001");
        let alternate_binding = wrong_local.then(|| {
            let (handle, driver) = client_endpoint
                .add_connect_only_binding::<_, Primary>(
                    net.bind(other_addr),
                    BindingDeclarations::default(),
                )
                .unwrap();
            tasks.push(spawn_binding_driver(driver));
            Rc::new(handle)
        });
        let source = Rc::new(client_table.writer.register_source());
        let new_local = addr("192.0.2.2:50001");
        let selection = local_changes::Selection::new();
        let contacts = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&contacts);
        let client_orch_task = if new_binding {
            let (handle, driver) = client_endpoint
                .add_connect_only_binding::<_, Primary>(
                    net.bind(new_local),
                    BindingDeclarations::default(),
                )
                .unwrap();
            tasks.push(spawn_binding_driver(driver));
            let handle = Rc::new(handle);
            let choices = selection.clone();
            let attempts = selection.clone();
            tokio::task::spawn_local(drive_client_with_locals(
                client_conn.clone(),
                OrchestratorConfig::standard(),
                client_table.reader.clone(),
                client_table.reader.clone(),
                move |locals| choices.read(locals),
                move |local, peer| {
                    let handle = Rc::clone(&handle);
                    let attempts = attempts.clone();
                    let log = Rc::clone(&log);
                    async move {
                        if local == client_addr {
                            attempts.block().await;
                        }
                        assert_eq!(local, new_local);
                        if single_charge {
                            log.borrow_mut().push(peer);
                            if peer == server_addr {
                                return Err(());
                            }
                            // The previous address becomes eligible while we wait.
                            let delay = OrchestratorConfig::standard().retry_backoff_initial();
                            tokio::time::sleep(delay + Duration::from_millis(10)).await;
                            if peer != server_addr_2 {
                                return Err(());
                            }
                        }
                        handle
                            .connect_link(peer)
                            .await
                            .map_err(|_| ())
                            .map(|outgoing| {
                                assert_eq!(outgoing.link().id().local, Sum2::V0(new_local));
                                outgoing.link().clone()
                            })
                    }
                },
            ))
        } else if beside {
            tokio::task::spawn_local(drive_client_beside(
                client_conn.clone(),
                OrchestratorConfig::standard(),
                client_table.reader.clone(),
                client_table.reader.clone(),
            ))
        } else {
            let connect_handle = Rc::clone(&client_handle);
            let gate = case.clone();
            let mut other = alternate_binding.clone();
            let observation = Rc::clone(&source);
            let observer = wrong_local.then(|| client_conn.clone());
            let times = Rc::clone(&attempts);
            tokio::task::spawn_local(drive_client_orchestrator(
                client_conn.clone(),
                OrchestratorConfig::standard(),
                client_table.reader.clone(),
                client_table.reader.clone(),
                move |local, peer| {
                    assert_eq!(local, client_addr);
                    let alternate = other.take();
                    let actual = if alternate.is_some() {
                        other_addr
                    } else {
                        local
                    };
                    let handle = alternate.unwrap_or_else(|| Rc::clone(&connect_handle));
                    let gate = gate.clone();
                    let observation = Rc::clone(&observation);
                    let observer = observer.clone();
                    let times = Rc::clone(&times);
                    if wrong_local {
                        assert_eq!(peer, server_addr_2);
                        let times = times.borrow();
                        assert!(times.len() < 2, "unexpected extra connect");
                        if let Some(&returned) = times.first() {
                            assert!(
                                Instant::now() - returned
                                    >= OrchestratorConfig::standard().retry_backoff_initial(),
                                "retried before the failure backoff elapsed"
                            );
                        }
                    }
                    async move {
                        if let Some(gate) = &gate {
                            gate.before_connect(peer).await;
                        }
                        handle.connect_link(peer).await.map(|outgoing| {
                            let link = outgoing.link();
                            if let Some(observer) = &observer {
                                super::fixtures::assert_live_source(observer, actual);
                                assert_eq!(link.id().local, Sum2::V0(actual));
                                assert_eq!(link.id().peer, Sum2::V0(peer));
                                times.borrow_mut().push(Instant::now());
                            }
                            if let Some(gate) = &gate {
                                gate.link_ready(local, &observation);
                            }
                            link.clone()
                        })
                    }
                },
            ))
        };
        tasks.push(entity_task);
        tasks.push(client_orch_task);

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();

        if new_binding {
            let second = addr("198.51.100.1:444");
            let mut candidates = vec![LocalPunchAddress {
                address: server_addr_2,
                local: server_addr_2,
            }];
            if single_charge {
                for address in [server_addr, second] {
                    candidates.push(LocalPunchAddress {
                        address,
                        local: server_addr,
                    });
                }
            }
            server_table.writer.set_local_punch_addresses(candidates);
            selection.replace_pending(client_addr, new_local).await;
            let path = PathId::new(1);
            wait_until("host-selected binding opens a direct path", || {
                path_state(&client_state, path) == Some(PathState::Open)
                    && path_state(&server_state, path) == Some(PathState::Open)
            })
            .await;
            assert!(!net.sent_to(new_local).is_empty());
            if single_charge {
                assert_eq!(*contacts.borrow(), [server_addr, second, server_addr_2]);
            }
            selection.verify_quota(&client_conn).await;
            assert_eq!(
                path_state(&client_state, PathId::ZERO),
                Some(PathState::Open)
            );
        } else if let Some(handle) = &alternate_binding {
            super::fixtures::attach_client_source(&client_state, handle).await;
            server_table
                .writer
                .set_local_punch_addresses([LocalPunchAddress {
                    address: server_addr_2,
                    local: server_addr_2,
                }]);
            wait_until(
                "the connector returns the correct peer on the wrong local",
                || !attempts.borrow().is_empty(),
            )
            .await;
            let backoff = OrchestratorConfig::standard().retry_backoff_initial();
            let first = attempts.borrow()[0];
            tokio::time::sleep_until(first + backoff / 2).await;
            let path = PathId::new(1);
            assert_eq!(attempts.borrow().len(), 1);
            assert!(matches!(
                path_state(&client_state, path),
                None | Some(PathState::Prepared)
            ));
            assert!(net.sent_to(server_addr_2).is_empty());

            // No new publication or network change wakes the client.
            wait_until(
                "the retry uses the selected local on the first available path",
                || {
                    path_state(&client_state, path) == Some(PathState::Open)
                        && path_state(&server_state, path) == Some(PathState::Open)
                },
            )
            .await;
            let times = attempts.borrow();
            assert_eq!(times.len(), 2);
            assert!(times[1] - first < backoff + Duration::from_secs(1));
            assert!(!net.sent_to(server_addr_2).is_empty());
            assert!(net.sent_to(super::fixtures::auxiliary_peer()).is_empty());
        } else if let Some(case) = &case
            && let Some(probe_local) = case.reselection_local(server_addr, server_addr_2)
        {
            case.verify_reselection(
                &net,
                probe_local,
                &server_table,
                client_addr,
                &source,
                &client_state,
            )
            .await;
        } else if let Some(case) = &case {
            case.verify(
                &net,
                server_addr_2,
                blackhole,
                &server_table,
                &server_state,
                &client_state,
            )
            .await;
        } else {
            verify_auto_pair_keepalive_and_consent_abandon(
                &net,
                server_addr_2,
                blackhole,
                &server_table,
                &server_state,
                &client_state,
                if beside { "link beside" } else { "binding" },
            )
            .await;
        }

        client_conn.close(AppClose(0));
        let _ = within("client closed", client_conn.closed()).await;
        drop((
            incoming,
            client_handle,
            alternate_binding,
            source,
            server_table,
            client_table,
        ));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("task ended", task).await.unwrap();
        }
        if let Some(case) = case {
            case.verify_finished();
        }
    });
}

#[test]
fn disabled_without_multipath_exits_without_subscribing_sources() {
    run(async {
        for beside in [true, false] {
            let server_addr = addr("198.51.100.1:443");
            let client_addr = addr("192.0.2.1:50000");
            let net = MemoryNetwork::new(TokioClock, 4, server_addr, Impairments::default());
            let server_stub = CountingAddressStub::default();
            let client_stub = CountingAddressStub::default();

            let server_cfg = ServerConnectionConfig::new(
                server_crypto_capacities(),
                thresholds(),
                list![
                    v1_config!(BaseServerChoices, BaseParts),
                    multipath_args(false),
                    standard_entity_yukari(),
                ],
            )
            .unwrap();
            let crate::host::Listening {
                endpoint: server_endpoint,
                mut incoming,
                service,
            } = crate::host::server(
                endpoint_config(0x5e5e_3000_0000_0000),
                aead_tokens(),
                LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
                ),
                crate::orchestrators::fixtures::DEADLINE,
            );
            let (_, server_binding_driver) = server_endpoint
                .add_accepting_binding::<_, Primary>(
                    net.bind(server_addr),
                    BindingDeclarations::default(),
                )
                .unwrap();

            let client_cfg = ClientConfig::new(
                client_crypto_capacities(),
                thresholds(),
                list![
                    v1_config!(BaseClientChoices, BaseParts),
                    multipath_args(true),
                    standard_client_yukari(8),
                ],
                ClientTokens::new(),
                ContinueOnRetry,
            )
            .unwrap();
            let client_endpoint = crate::host::client(endpoint_config(0xc11e_3000_0000_0000));
            let (client_handle, client_binding_driver) = client_endpoint
                .add_connect_only_binding::<_, Primary>(
                    net.bind(client_addr),
                    BindingDeclarations::default(),
                )
                .unwrap();
            let client_handle = Rc::new(client_handle);

            let mut tasks = vec![
                service,
                spawn_binding_driver(server_binding_driver),
                spawn_binding_driver(client_binding_driver),
            ];

            let outgoing = within(
                "client takes initial link",
                client_handle.connect_link(server_addr),
            )
            .await
            .unwrap();
            let outgoing = outgoing.configure::<BaseClient>(client_cfg, target());
            let sakuya_test_support::driving::SharedStart {
                connection: client_state,
                driver: client_work,
            } = crate::host::share(
                outgoing.start().unwrap(),
                crate::host::client_handshake(crate::host::client_tickets()),
            );
            let client_conn =
                ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");
            tasks.push(crate::host::spawn(client_work));

            let Some(input) = within("incoming connection", incoming.recv()).await else {
                panic!("server stopped accepting");
            };
            let started = input.start::<BaseServer>(server_cfg).unwrap();
            let sakuya_test_support::driving::SharedStart {
                connection: server_state,
                driver: server_work,
            } = crate::host::share(started, crate::host::server_handshake());
            let server_conn =
                ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");
            tasks.push(crate::host::spawn(server_work));

            let probes = tokio::task::spawn_local(drive_entity_probes::<_, NoAddressLink, _>(
                server_conn.clone(),
                server_stub.clone(),
            ));
            let entity_task =
                tokio::task::spawn_local(drive_entity_publisher::<_, NoAddressLink, _>(
                    server_conn.clone(),
                    server_stub.clone(),
                    server_stub.clone(),
                    core::time::Duration::from_secs(10),
                ));
            let client_task = if beside {
                tokio::task::spawn_local(drive_client_beside::<_, NoAddressLink, _, _>(
                    client_conn.clone(),
                    OrchestratorConfig::standard(),
                    client_stub.clone(),
                    client_stub.clone(),
                ))
            } else {
                let connect_handle = Rc::clone(&client_handle);
                tokio::task::spawn_local(
                    drive_client_orchestrator::<_, NoAddressLink, _, _, _, _, _>(
                        client_conn.clone(),
                        OrchestratorConfig::standard(),
                        client_stub.clone(),
                        client_stub.clone(),
                        move |_local, peer| {
                            let handle = Rc::clone(&connect_handle);
                            async move { handle.connect_link(peer).await.map(|o| o.link().clone()) }
                        },
                    ),
                )
            };

            within("entity probes exit on Disabled", probes)
                .await
                .unwrap();
            within("external entity publisher exits on Disabled", entity_task)
                .await
                .unwrap()
                .unwrap();
            within(
                "external client orchestrator exits on Disabled",
                client_task,
            )
            .await
            .unwrap();

            server_stub.assert_untouched();
            client_stub.assert_untouched();

            assert_eq!(
                server_conn.lend_connection::<nitori_driver::need::Cap<
                    yukari_connection::capabilities::YukariEntityCap<BaseServerChoices, BaseParts>,
                >, (), _>(|loan| match loan {
                    sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(g) => {
                        g.negotiation()
                    }
                    _ => None,
                }),
                Some(NegotiationState::Disabled)
            );
            // Also verify negotiation really settled to Disabled.
            assert_eq!(
                client_conn.lend_connection::<nitori_driver::need::Cap<
                    yukari_connection::capabilities::YukariClientCap<BaseClientChoices, BaseParts>,
                >, (), _>(|loan| match loan {
                    sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(
                        mut g,
                    ) => g.negotiation(),
                    _ => None,
                }),
                Some(NegotiationState::Disabled)
            );

            client_conn.close(AppClose(0));
            let _ = within("client closed", client_conn.closed()).await;
            drop((incoming, client_handle));
            server_endpoint.close();
            client_endpoint.close();
            for task in tasks {
                within("task ended", task).await.unwrap();
            }
        }
    });
}

#[test]
fn entity_publisher_reports_generation_exhaustion() {
    use super::client_prepayment::{ClientPrepaymentRig, DriverMode};
    use nitori_driver::need::Cap;
    use sakuya_connection::v1::application_handles::entry::ConnectionLoan;
    use yukari_connection::{
        capabilities::{EntityMutationError, YukariEntityCap},
        publish_table::PublishSlotError,
    };

    run(async {
        let rig = ClientPrepaymentRig::start(
            402,
            addr("198.51.100.1:443"),
            addr("192.0.2.1:50000"),
            8,
            20,
            DriverMode::None,
        )
        .await;
        type Entity = Cap<YukariEntityCap<BaseServerChoices, BaseParts>>;
        rig.server_conn.lend_connection::<Entity, (), _>(|loan| {
            let ConnectionLoan::Live(mut guard) = loan else {
                panic!("server ended before publication");
            };
            guard.exhaust_publish_generations_for_test().unwrap();
        });
        let table = shared_address_table::<NoAddressLink>();
        table.writer.set_relay_addresses([addr("203.0.113.7:443")]);
        let result = within(
            "publisher reports exhausted generations",
            drive_entity_publisher(rig.server_conn.clone(), table.reader, (), Duration::ZERO),
        )
        .await;
        assert_eq!(
            result,
            Err(EntityMutationError::Publish {
                source: PublishSlotError::GenerationExhausted,
            })
        );
        rig.server_conn.lend_connection::<Entity, (), _>(|loan| {
            let ConnectionLoan::Live(guard) = loan else {
                panic!("publication failure closed the connection");
            };
            assert_eq!(guard.publish_table().unwrap().active_count(), 0);
        });
        rig.finish().await;
    });
}
