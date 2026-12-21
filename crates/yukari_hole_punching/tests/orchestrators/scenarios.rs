use core::{future::poll_fn, net::SocketAddr, pin::Pin, time::Duration};
use std::{cell::RefCell, rc::Rc, sync::Arc};

use futures_core::Stream;
use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_hetero::list::list;
use sakuya_connection::{
    prelude::*,
    shared::SharedConnectionDriver,
    v1::{application_handles::connection::ConnectionHandle, retry::ContinueOnRetry},
};
use sakuya_connection_multipath::paths::State as PathState;
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConfig,
        ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    incoming::Incoming,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{NoClient, NoServer},
};
use sakuya_test_support::network::{Impairments, MemoryLink, MemoryNetwork};
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::shared::{LocalPunchAddress, shared_address_table};
use yukari_connection::{
    NoAddressLink, YukariOrchestratorArgs, external_driver::drive_client_orchestrator,
    negotiation::NegotiationState, policy::OrchestratorConfig,
};
use yukari_hole_punching::external_driver::drive_entity_publisher;

use super::fixtures::{
    AppClose, BaseClient, BaseClientChoices, BaseParts, BaseServer, BaseServerChoices,
    BuiltinClient, BuiltinClientChoices, BuiltinParts, BuiltinServer, BuiltinServerChoices,
    ClientStarts, ClientTokens, CountingAddressStub, InMemory, ServerStarts, StubClient,
    StubClientChoices, StubServer, StubServerChoices, addr, aead_tokens, endpoint_config,
    multipath_args, path_state, run, spawn_binding_driver, standard_client_yukari,
    standard_entity_yukari, target, thresholds, wait_until, within,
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

fn client_tickets()
-> Arc<TakeOnceTicketMap<SystemClock, super::fixtures::TlsSynchronization, std::hash::RandomState>>
{
    Arc::new(TakeOnceTicketMap::new(
        SystemClock,
        Duration::from_secs(86_400),
        4,
    ))
}

async fn verify_auto_pair_keepalive_and_consent_abandon<SC, CC>(
    net: &MemoryNetwork<TokioClock>,
    server_addr_2: SocketAddr,
    blackhole: SocketAddr,
    server_table: &yukari_address::shared::SharedAddressTable<MemoryLink<TokioClock>>,
    server_state: &Rc<RefCell<sakuya_connection::connection_driver::ConnectionDriver<SC>>>,
    client_state: &Rc<RefCell<sakuya_connection::connection_driver::ConnectionDriver<CC>>>,
    label: &str,
) where
    SC: sakuya_connection::connection_driver::ConnectionComposition<
            Choices: sakuya_connection::v1::Choices<
                Host: sakuya_connection_multipath::MultipathChoices,
            >,
        >,
    SC::Protocol: sakuya_connection::share::LogicalPathKeys<Key = PathId>,
    SC::Driver: nitori_driver::driver::OperationView<
            sakuya_connection::kind::Open<SC::Choices, SC::Protocol>,
        >,
    for<'a> <SC::Driver as nitori_driver::driver::OperationView<
        sakuya_connection::kind::Open<SC::Choices, SC::Protocol>,
    >>::View<'a>: nitori_driver::driver::ViewField<
            sakuya_connection_multipath::preparation::PathTableOf<SC::Choices>,
        >,
    CC: sakuya_connection::connection_driver::ConnectionComposition<
            Choices: sakuya_connection::v1::Choices<
                Host: sakuya_connection_multipath::MultipathChoices,
            >,
        >,
    CC::Protocol: sakuya_connection::share::LogicalPathKeys<Key = PathId>,
    CC::Driver: nitori_driver::driver::OperationView<
            sakuya_connection::kind::Open<CC::Choices, CC::Protocol>,
        >,
    for<'a> <CC::Driver as nitori_driver::driver::OperationView<
        sakuya_connection::kind::Open<CC::Choices, CC::Protocol>,
    >>::View<'a>: nitori_driver::driver::ViewField<
            sakuya_connection_multipath::preparation::PathTableOf<CC::Choices>,
        >,
{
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
fn builtin_orchestrator_part_auto_pairs_keepalives_and_abandons_after_consent_timeout() {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let server_addr_2 = addr("198.51.100.2:443");
        let blackhole = addr("198.51.100.254:443");
        let client_addr = addr("192.0.2.1:50000");

        let net = MemoryNetwork::new(TokioClock, 1, server_addr, Impairments::default());
        let server_table = shared_address_table::<MemoryLink<TokioClock>>();
        let client_table = shared_address_table::<MemoryLink<TokioClock>>();

        let server_cfg = ServerConfig::new(
            ServerStarts,
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BuiltinServerChoices, BuiltinParts),
                multipath_args(true),
                standard_entity_yukari(),
                YukariOrchestratorArgs::entity(server_table.reader.clone()),
            ],
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, BuiltinServer, NoClient>::new(
            endpoint_config(0x5e5e_0000_0000_0000, server_cfg, ()),
        )
        .unwrap();
        let (_, server_binding_driver_1) = server_endpoint
            .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
            .unwrap();
        let (_, server_binding_driver_2) = server_endpoint
            .add_accepting_binding(net.bind(server_addr_2), BindingDeclarations::default())
            .unwrap();
        let mut incoming = server_endpoint.incoming();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: client_tickets(),
            },
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BuiltinClientChoices, BuiltinParts),
                multipath_args(true),
                standard_client_yukari(8),
                YukariOrchestratorArgs::client(
                    OrchestratorConfig::standard(),
                    client_table.reader.clone(),
                    client_table.reader.clone(),
                ),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, BuiltinClient>::new(
            endpoint_config(0xc11e_0000_0000_0000, (), client_cfg),
        )
        .unwrap();
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
            .unwrap();

        let mut tasks = vec![
            tokio::task::spawn_local(server_reflow),
            spawn_binding_driver(server_binding_driver_1),
            spawn_binding_driver(server_binding_driver_2),
            tokio::task::spawn_local(client_reflow),
            spawn_binding_driver(client_binding_driver),
        ];

        let outgoing = within(
            "client takes initial link",
            client_handle.connect(server_addr, target()),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(tokio::task::spawn_local({
            let client_state = client_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }
        }));

        let Some(Incoming::Terminable(half)) = within(
            "incoming connection",
            poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
        )
        .await
        else {
            panic!("server stopped accepting");
        };
        let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(tokio::task::spawn_local({
            let server_state = server_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }
        }));

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();

        verify_auto_pair_keepalive_and_consent_abandon(
            &net,
            server_addr_2,
            blackhole,
            &server_table,
            &server_state,
            &client_state,
            "builtin orchestrator",
        )
        .await;

        client_conn.close(AppClose(0));
        let _ = within("client closed", client_conn.closed()).await;
        drop((incoming, client_handle, server_table, client_table));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("task ended", task).await.unwrap();
        }
    });
}

mod pending_connect;
mod publisher_cancellation;

#[test]
fn external_driver_auto_pairs_keepalives_and_abandons_after_consent_timeout() {
    external_driver_case(None);
}

fn external_driver_case(case: Option<pending_connect::Case>) {
    run(async {
        let server_addr = addr("198.51.100.1:443");
        let server_addr_2 = addr("198.51.100.2:443");
        let blackhole = addr("198.51.100.254:443");
        let client_addr = addr("192.0.2.1:50000");

        let net = MemoryNetwork::new(TokioClock, 2, server_addr, Impairments::default());
        let server_table = shared_address_table::<MemoryLink<TokioClock>>();
        let client_table = shared_address_table::<MemoryLink<TokioClock>>();

        let server_cfg = ServerConfig::new(
            ServerStarts,
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config!(BaseServerChoices, BaseParts),
                multipath_args(true),
                standard_entity_yukari(),
            ],
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, BaseServer, NoClient>::new(
            endpoint_config(0x5e5e_1000_0000_0000, server_cfg, ()),
        )
        .unwrap();
        let (_, server_binding_driver_1) = server_endpoint
            .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
            .unwrap();
        let (_, server_binding_driver_2) = server_endpoint
            .add_accepting_binding(net.bind(server_addr_2), BindingDeclarations::default())
            .unwrap();
        let mut incoming = server_endpoint.incoming();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: client_tickets(),
            },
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
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, BaseClient>::new(
            endpoint_config(0xc11e_1000_0000_0000, (), client_cfg),
        )
        .unwrap();
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
            .unwrap();
        let client_handle = Rc::new(client_handle);

        let mut tasks = vec![
            tokio::task::spawn_local(server_reflow),
            spawn_binding_driver(server_binding_driver_1),
            spawn_binding_driver(server_binding_driver_2),
            tokio::task::spawn_local(client_reflow),
            spawn_binding_driver(client_binding_driver),
        ];

        if let Some(address) = case
            .as_ref()
            .and_then(pending_connect::Case::second_address)
        {
            let (_, driver) = server_endpoint
                .add_accepting_binding(net.bind(address), BindingDeclarations::default())
                .unwrap();
            tasks.push(spawn_binding_driver(driver));
        }

        let outgoing = within(
            "client takes initial link",
            client_handle.connect(server_addr, target()),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(tokio::task::spawn_local({
            let client_state = client_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }
        }));

        let Some(Incoming::Terminable(half)) = within(
            "incoming connection",
            poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
        )
        .await
        else {
            panic!("server stopped accepting");
        };
        let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(tokio::task::spawn_local({
            let server_state = server_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }
        }));

        let entity_task = tokio::task::spawn_local(drive_entity_publisher(
            server_conn.clone(),
            server_table.reader.clone(),
        ));
        let connect_handle = Rc::clone(&client_handle);
        let gate = case.clone();
        let client_orch_task = tokio::task::spawn_local(drive_client_orchestrator(
            client_conn.clone(),
            OrchestratorConfig::standard(),
            client_table.reader.clone(),
            client_table.reader.clone(),
            move |local, peer| {
                assert_eq!(local, client_addr);
                let handle = Rc::clone(&connect_handle);
                let gate = gate.clone();
                async move {
                    if let Some(gate) = gate {
                        gate.before_connect(peer).await;
                    }
                    handle
                        .connect(peer, target())
                        .await
                        .map(|o| o.link().clone())
                }
            },
        ));
        tasks.push(entity_task);
        tasks.push(client_orch_task);

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();

        if let Some(case) = &case {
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
                "external driver",
            )
            .await;
        }

        client_conn.close(AppClose(0));
        let _ = within("client closed", client_conn.closed()).await;
        drop((incoming, client_handle, server_table, client_table));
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
        // 1. Built-in OrchestratorPart with multipath disabled on server.
        {
            let server_addr = addr("198.51.100.1:443");
            let client_addr = addr("192.0.2.1:50000");
            let net = MemoryNetwork::new(TokioClock, 3, server_addr, Impairments::default());
            let server_stub = CountingAddressStub::default();
            let client_stub = CountingAddressStub::default();

            let server_cfg = ServerConfig::new(
                ServerStarts,
                server_crypto_capacities(),
                thresholds(),
                list![
                    v1_config!(StubServerChoices, BuiltinParts),
                    multipath_args(false),
                    standard_entity_yukari(),
                    YukariOrchestratorArgs::entity(server_stub.clone()),
                ],
                aead_tokens(),
                LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
                ),
            )
            .unwrap();
            let (server_endpoint, server_reflow) = Endpoint::<InMemory, StubServer, NoClient>::new(
                endpoint_config(0x5e5e_2000_0000_0000, server_cfg, ()),
            )
            .unwrap();
            let (_, server_binding_driver) = server_endpoint
                .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
                .unwrap();
            let mut incoming = server_endpoint.incoming();

            let client_cfg = ClientConfig::new(
                ClientStarts {
                    tickets: client_tickets(),
                },
                client_crypto_capacities(),
                thresholds(),
                list![
                    v1_config!(StubClientChoices, BuiltinParts),
                    multipath_args(true),
                    standard_client_yukari(8),
                    YukariOrchestratorArgs::client(
                        OrchestratorConfig::standard(),
                        client_stub.clone(),
                        client_stub.clone(),
                    ),
                ],
                ClientTokens::new(),
                ContinueOnRetry,
            )
            .unwrap();
            let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, StubClient>::new(
                endpoint_config(0xc11e_2000_0000_0000, (), client_cfg),
            )
            .unwrap();
            let (client_handle, client_binding_driver) = client_endpoint
                .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
                .unwrap();

            let mut tasks = vec![
                tokio::task::spawn_local(server_reflow),
                spawn_binding_driver(server_binding_driver),
                tokio::task::spawn_local(client_reflow),
                spawn_binding_driver(client_binding_driver),
            ];

            let outgoing = within(
                "client takes initial link",
                client_handle.connect(server_addr, target()),
            )
            .await
            .unwrap();
            let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
            let client_conn = ConnectionHandle::new(client_state.clone());
            tasks.push(tokio::task::spawn_local(async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }));

            let Some(Incoming::Terminable(half)) = within(
                "incoming connection",
                poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
            )
            .await
            else {
                panic!("server stopped accepting");
            };
            let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
            let server_conn = ConnectionHandle::new(server_state.clone());
            tasks.push(tokio::task::spawn_local(async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }));

            within("client handshake", client_conn.handshake_completed())
                .await
                .unwrap();
            within("server handshake", server_conn.handshake_completed())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            server_stub.assert_untouched();
            client_stub.assert_untouched();
            assert_eq!(
                client_conn.lend_connection::<nitori_driver::need::Cap<
                    yukari_connection::capabilities::YukariClientCap<
                        StubClientChoices,
                        BuiltinParts,
                    >,
                >, (), _>(|loan| match loan {
                    sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(
                        mut g,
                    ) => g.negotiation(),
                    _ => None,
                }),
                Some(NegotiationState::Disabled)
            );
            assert_eq!(
                server_conn.lend_connection::<nitori_driver::need::Cap<
                    yukari_connection::capabilities::YukariEntityCap<
                        StubServerChoices,
                        BuiltinParts,
                    >,
                >, (), _>(|loan| match loan {
                    sakuya_connection::v1::application_handles::entry::ConnectionLoan::Live(g) => {
                        g.negotiation()
                    }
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

        // 2. External drivers with multipath disabled on server.
        {
            let server_addr = addr("198.51.100.1:443");
            let client_addr = addr("192.0.2.1:50000");
            let net = MemoryNetwork::new(TokioClock, 4, server_addr, Impairments::default());
            let server_stub = CountingAddressStub::default();
            let client_stub = CountingAddressStub::default();

            let server_cfg = ServerConfig::new(
                ServerStarts,
                server_crypto_capacities(),
                thresholds(),
                list![
                    v1_config!(BaseServerChoices, BaseParts),
                    multipath_args(false),
                    standard_entity_yukari(),
                ],
                aead_tokens(),
                LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, core::num::NonZeroU32::new(2).unwrap()).unwrap(),
                ),
            )
            .unwrap();
            let (server_endpoint, server_reflow) = Endpoint::<InMemory, BaseServer, NoClient>::new(
                endpoint_config(0x5e5e_3000_0000_0000, server_cfg, ()),
            )
            .unwrap();
            let (_, server_binding_driver) = server_endpoint
                .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
                .unwrap();
            let mut incoming = server_endpoint.incoming();

            let client_cfg = ClientConfig::new(
                ClientStarts {
                    tickets: client_tickets(),
                },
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
            let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, BaseClient>::new(
                endpoint_config(0xc11e_3000_0000_0000, (), client_cfg),
            )
            .unwrap();
            let (client_handle, client_binding_driver) = client_endpoint
                .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
                .unwrap();
            let client_handle = Rc::new(client_handle);

            let mut tasks = vec![
                tokio::task::spawn_local(server_reflow),
                spawn_binding_driver(server_binding_driver),
                tokio::task::spawn_local(client_reflow),
                spawn_binding_driver(client_binding_driver),
            ];

            let outgoing = within(
                "client takes initial link",
                client_handle.connect(server_addr, target()),
            )
            .await
            .unwrap();
            let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
            let client_conn = ConnectionHandle::new(client_state.clone());
            tasks.push(tokio::task::spawn_local(async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }));

            let Some(Incoming::Terminable(half)) = within(
                "incoming connection",
                poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
            )
            .await
            else {
                panic!("server stopped accepting");
            };
            let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
            let server_conn = ConnectionHandle::new(server_state.clone());
            tasks.push(tokio::task::spawn_local(async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }));

            let entity_task =
                tokio::task::spawn_local(drive_entity_publisher::<_, NoAddressLink, _>(
                    server_conn.clone(),
                    server_stub.clone(),
                ));
            let connect_handle = Rc::clone(&client_handle);
            let client_task = tokio::task::spawn_local(drive_client_orchestrator::<
                _,
                NoAddressLink,
                _,
                _,
                _,
                _,
                _,
            >(
                client_conn.clone(),
                OrchestratorConfig::standard(),
                client_stub.clone(),
                client_stub.clone(),
                move |_local, peer| {
                    let handle = Rc::clone(&connect_handle);
                    async move {
                        handle
                            .connect(peer, target())
                            .await
                            .map(|o| o.link().clone())
                    }
                },
            ));

            within("external entity publisher exits on Disabled", entity_task)
                .await
                .unwrap();
            within(
                "external client orchestrator exits on Disabled",
                client_task,
            )
            .await
            .unwrap();

            server_stub.assert_untouched();
            client_stub.assert_untouched();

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
