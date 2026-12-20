//! Built-in and external driver rig builders for cross-NAT hole-punching tests.

#![allow(dead_code)]

use core::{future::poll_fn, pin::Pin};
use std::{cell::RefCell, rc::Rc};

use futures_core::Stream;
use nitori_clock_tokio::TokioClock;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Cap, Pos},
};
use nitori_hetero::list::list;
use sakuya_connection::{
    prelude::*,
    shared::SharedConnectionDriver,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as mp, MultipathConnectionArgs};
use sakuya_endpoint_v1::{
    config::{BindingDeclarations, ClientConfig, ServerConfig},
    endpoint::Endpoint,
    incoming::Incoming,
    role::{NoClient, NoServer},
};
use yukari_address::{
    driver::drive_external_address_source,
    shared::{SharedAddressTable, shared_address_table},
};
use yukari_connection::{
    YukariArgs, YukariOrchestratorArgs,
    capabilities::{YukariClientCap, YukariClientGuard, YukariEntityCap, YukariEntityGuard},
    external_driver::drive_client_orchestrator,
    path_limit::CeilingPathLimitPolicy,
    policy::AddressFilterPolicy,
};
use yukari_hole_punching::external_driver::drive_entity_publisher;
use yukari_memory_network::SocketLink;

use super::{
    endpoint::{
        BaseClient, BaseClientChoices, BaseClientComposition, BaseParts, BaseServer,
        BaseServerChoices, BaseServerComposition, BuiltinClient, BuiltinClientChoices,
        BuiltinClientComposition, BuiltinParts, BuiltinServer, BuiltinServerChoices,
        BuiltinServerComposition, ClientStarts, ClientTokens, InMemory, ServerStarts, aead_tokens,
        client_crypto_capacities, client_tickets, endpoint_config, max_candidates, path_budget,
        retry_policy, server_crypto_capacities, target, thresholds, v1_config,
    },
    harness::{PunchRig, RigConfig, spawn_binding_driver, within},
};
use crate::common::TestForwarder;

pub type BuiltinRig =
    PunchRig<BuiltinServer, BuiltinServerComposition, BuiltinClient, BuiltinClientComposition>;
pub type ExternalRig =
    PunchRig<BaseServer, BaseServerComposition, BaseClient, BaseClientComposition>;

pub type BuiltinEntityPos = <BuiltinServerComposition as Lend<
    RootOf<BuiltinServerComposition>,
    Cap<YukariEntityCap<BuiltinServerChoices, BuiltinParts>>,
>>::Position;

pub type BuiltinClientPos = <<BuiltinClientComposition as Lend<
    RootOf<BuiltinClientComposition>,
    Cap<YukariClientCap<BuiltinClientChoices, BuiltinParts>>,
>>::Position as Pos>::Inner;

fn spawn_external_sources(
    cfg: &RigConfig,
    server_table: &SharedAddressTable<SocketLink<TokioClock>>,
    client_table: &SharedAddressTable<SocketLink<TokioClock>>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut source_tasks = Vec::new();
    for (binding, observer) in &cfg.server_bindings {
        if let Some(observer) = observer {
            let source = binding
                .external_address_source(*observer)
                .expect("server external_address_source");
            let reg = server_table.writer.register_source();
            source_tasks.push(tokio::task::spawn_local(async move {
                let _ = drive_external_address_source(source, reg).await;
            }));
        }
    }
    if let Some(observer) = cfg.client_binding.1 {
        let source = cfg
            .client_binding
            .0
            .external_address_source(observer)
            .expect("client external_address_source");
        let reg = client_table.writer.register_source();
        source_tasks.push(tokio::task::spawn_local(async move {
            let _ = drive_external_address_source(source, reg).await;
        }));
    }
    source_tasks
}

macro_rules! finish_rig_connect {
    (
        $server_endpoint:expr,
        $server_reflow:expr,
        $client_endpoint:expr,
        $client_reflow:expr,
        $cfg:expr,
        $tasks:expr
    ) => {{
        for (binding, _) in &$cfg.server_bindings {
            let (_, driver) = $server_endpoint
                .add_accepting_binding(binding.clone(), BindingDeclarations::default())
                .unwrap();
            $tasks.push(spawn_binding_driver(driver));
        }
        let mut incoming = $server_endpoint.incoming();

        // Client MUST use add_accepting_binding so symmetric NAT active probes from C'
        // are accepted and routed via peer_address_may_change = true.
        let (client_handle, client_driver) = $client_endpoint
            .add_accepting_binding(
                $cfg.client_binding.0.clone(),
                BindingDeclarations::default(),
            )
            .unwrap();
        let client_handle = Rc::new(client_handle);
        $tasks.push(tokio::task::spawn_local($server_reflow));
        $tasks.push(tokio::task::spawn_local($client_reflow));
        $tasks.push(spawn_binding_driver(client_driver));

        let outgoing = within(
            "client takes initial link",
            client_handle.connect($cfg.connect_to, target()),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        $tasks.push(tokio::task::spawn_local({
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
        $tasks.push(tokio::task::spawn_local({
            let server_state = server_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }
        }));

        (
            incoming,
            client_handle,
            server_state,
            client_state,
            server_conn,
            client_conn,
        )
    }};
}

macro_rules! finish_sides {
    ($server_conn:expr, $client_conn:expr) => {{
        within("client handshake", $client_conn.handshake_completed())
            .await
            .expect("client handshake completes");
        within("server handshake", $server_conn.handshake_completed())
            .await
            .expect("server handshake completes");
        let client_layer = $client_conn
            .established()
            .await
            .expect("client established");
        let server_layer = $server_conn
            .established()
            .await
            .expect("server established");
        let server = spawn_side!($server_conn, server_layer);
        let client = spawn_side!($client_conn, client_layer);
        (server, client)
    }};
}

impl BuiltinRig {
    pub async fn start(cfg: RigConfig, forwarder: Option<TestForwarder>) -> Self {
        let server_table = shared_address_table::<SocketLink<TokioClock>>();
        let client_table = shared_address_table::<SocketLink<TokioClock>>();
        let source_tasks = spawn_external_sources(&cfg, &server_table, &client_table);
        let mut tasks = Vec::new();

        let server_cfg = ServerConfig::new(
            ServerStarts,
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<BuiltinServerChoices, BuiltinParts>(),
                MultipathConnectionArgs {
                    budget: Some(path_budget(cfg.path_budget)),
                    policy: CeilingPathLimitPolicy,
                },
                YukariArgs::entity(cfg.quota, AddressFilterPolicy::default()),
                YukariOrchestratorArgs::entity(server_table.reader.clone()),
            ],
            aead_tokens(),
            retry_policy(),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, BuiltinServer, NoClient>::new(
            endpoint_config(0x5e5e_0000_0000_0000, server_cfg, ()),
        )
        .unwrap();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: client_tickets(),
            },
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<BuiltinClientChoices, BuiltinParts>(),
                MultipathConnectionArgs {
                    budget: Some(path_budget(cfg.path_budget)),
                    policy: mp::paths::budget::OnePathAtATime,
                },
                YukariArgs::client(
                    max_candidates(cfg.max_candidates),
                    cfg.quota,
                    AddressFilterPolicy::default(),
                ),
                YukariOrchestratorArgs::client(
                    cfg.orchestrator,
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

        let (incoming, client_handle, server_state, client_state, server_conn, client_conn) = finish_rig_connect!(
            server_endpoint,
            server_reflow,
            client_endpoint,
            client_reflow,
            cfg,
            tasks
        );

        Self::from_parts(
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            server_state,
            client_state,
            server_conn.clone(),
            client_conn.clone(),
            finish_sides!(server_conn, client_conn),
            forwarder,
            incoming,
            client_handle,
            tasks,
            source_tasks,
        )
    }

    pub fn lend_client<R>(
        &self,
        op: impl for<'a> FnOnce(
            &mut YukariClientGuard<'a, BuiltinClientChoices, BuiltinParts, BuiltinClientPos>,
        ) -> R,
    ) -> R {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<BuiltinClientChoices, BuiltinParts>>, (), _>(
                |loan| match loan {
                    ConnectionLoan::Live(mut guard) => op(&mut guard),
                    ConnectionLoan::Ended(_) => panic!("client connection already ended"),
                },
            )
    }

    pub fn lend_entity<R>(
        &self,
        op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, BuiltinServerChoices, BuiltinParts>) -> R,
    ) -> R {
        self.server_conn
            .lend_connection::<Cap<YukariEntityCap<BuiltinServerChoices, BuiltinParts>>, (), _>(
                |loan| match loan {
                    ConnectionLoan::Live(mut guard) => op(&mut guard),
                    ConnectionLoan::Ended(_) => panic!("server connection already ended"),
                },
            )
    }
}

impl ExternalRig {
    pub async fn start(cfg: RigConfig, forwarder: Option<TestForwarder>) -> Self {
        let server_table = shared_address_table::<SocketLink<TokioClock>>();
        let client_table = shared_address_table::<SocketLink<TokioClock>>();
        let source_tasks = spawn_external_sources(&cfg, &server_table, &client_table);
        let mut tasks = Vec::new();

        let server_cfg = ServerConfig::new(
            ServerStarts,
            server_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<BaseServerChoices, BaseParts>(),
                MultipathConnectionArgs {
                    budget: Some(path_budget(cfg.path_budget)),
                    policy: CeilingPathLimitPolicy,
                },
                YukariArgs::entity(cfg.quota, AddressFilterPolicy::default()),
            ],
            aead_tokens(),
            retry_policy(),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, BaseServer, NoClient>::new(
            endpoint_config(0x5e5e_1000_0000_0000, server_cfg, ()),
        )
        .unwrap();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: client_tickets(),
            },
            client_crypto_capacities(),
            thresholds(),
            list![
                v1_config::<BaseClientChoices, BaseParts>(),
                MultipathConnectionArgs {
                    budget: Some(path_budget(cfg.path_budget)),
                    policy: mp::paths::budget::OnePathAtATime,
                },
                YukariArgs::client(
                    max_candidates(cfg.max_candidates),
                    cfg.quota,
                    AddressFilterPolicy::default(),
                ),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, BaseClient>::new(
            endpoint_config(0xc11e_1000_0000_0000, (), client_cfg),
        )
        .unwrap();

        let (incoming, client_handle, server_state, client_state, server_conn, client_conn) = finish_rig_connect!(
            server_endpoint,
            server_reflow,
            client_endpoint,
            client_reflow,
            cfg,
            tasks
        );

        tasks.push(tokio::task::spawn_local(drive_entity_publisher(
            server_conn.clone(),
            server_table.reader.clone(),
        )));
        let connect_handle = Rc::clone(&client_handle);
        tasks.push(tokio::task::spawn_local(drive_client_orchestrator(
            client_conn.clone(),
            cfg.orchestrator,
            client_table.reader.clone(),
            client_table.reader.clone(),
            move |_local, peer| {
                let handle = Rc::clone(&connect_handle);
                async move {
                    handle
                        .connect(peer, target())
                        .await
                        .map(|o| o.link().clone())
                }
            },
        )));

        Self::from_parts(
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            server_state,
            client_state,
            server_conn.clone(),
            client_conn.clone(),
            finish_sides!(server_conn, client_conn),
            forwarder,
            incoming,
            client_handle,
            tasks,
            source_tasks,
        )
    }
}
