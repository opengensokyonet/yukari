//! Application-driven connections for cross-NAT hole-punching tests.

#![allow(dead_code)]

use std::rc::Rc;
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_clock_tokio::TokioClock;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Cap, Pos},
};
use nitori_hetero::list::list;
use sakuya_connection::{
    prelude::*,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as mp, MultipathConnectionArgs};
use sakuya_endpoint_v1::config::{BindingDeclarations, ClientConfig, ServerConnectionConfig};
use yukari_address::{
    driver::drive_external_address_source,
    shared::{SharedAddressTable, shared_address_table},
};
use yukari_connection::{
    YukariArgs,
    capabilities::{YukariClientCap, YukariClientGuard, YukariEntityCap, YukariEntityGuard},
    path_limit::CeilingPathLimitPolicy,
    policy::AddressFilterPolicy,
};
use yukari_hole_punching::external_driver::{
    drive_client_beside, drive_client_orchestrator, drive_entity_probes, drive_entity_publisher,
};
use yukari_memory_network::SocketLink;

use super::{
    endpoint::{
        BaseClient, BaseClientChoices, BaseClientComposition, BaseParts, BaseServer,
        BaseServerChoices, BaseServerComposition, ClientTokens, aead_tokens,
        client_crypto_capacities, endpoint_config, max_candidates, path_budget, retry_policy,
        server_crypto_capacities, target, thresholds, v1_config,
    },
    harness::{PunchRig, RigConfig, spawn_binding_driver, within},
};
use crate::common::TestForwarder;

pub type ExternalRig = PunchRig<BaseServerComposition, BaseClientComposition>;

pub type BaseEntityPos = <BaseServerComposition as Lend<
    RootOf<BaseServerComposition>,
    Cap<YukariEntityCap<BaseServerChoices, BaseParts>>,
>>::Position;

pub type BaseClientPos = <<BaseClientComposition as Lend<
    RootOf<BaseClientComposition>,
    Cap<YukariClientCap<BaseClientChoices, BaseParts>>,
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
        $service:expr,
        $incoming:ident,
        $server_cfg:expr,
        $client_endpoint:expr,
        $client_cfg:expr,
        $cfg:expr,
        $tasks:expr
    ) => {{
        for (binding, _) in &$cfg.server_bindings {
            let (_, driver) = $server_endpoint
                .add_accepting_binding(binding.clone(), BindingDeclarations::default())
                .unwrap();
            $tasks.push(spawn_binding_driver(driver));
        }

        // Client MUST use add_accepting_binding so symmetric NAT active probes from C'
        // are accepted and routed via peer_address_may_change = true.
        let (client_handle, client_driver) = $client_endpoint
            .add_accepting_binding(
                $cfg.client_binding.0.clone(),
                BindingDeclarations::default(),
            )
            .unwrap();
        let client_handle = Rc::new(client_handle);
        $tasks.push($service);
        $tasks.push(spawn_binding_driver(client_driver));

        let outgoing = within(
            "client takes initial link",
            client_handle.connect_link($cfg.connect_to),
        )
        .await
        .unwrap();
        let outgoing = outgoing.configure::<BaseClient>($client_cfg, target());
        let (client_state, client_ready) = start_transport!(
            client,
            outgoing.start().unwrap(),
            crate::host::client_handshake(crate::host::client_tickets()),
            $tasks
        );
        let client_conn =
            ConnectionHandle::new(client_state.clone()).expect("shared driver already claimed");

        let Some(input) = within("incoming connection", $incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let started = input.start::<BaseServer>($server_cfg).unwrap();
        let (server_state, server_ready) =
            start_transport!(server, started, crate::host::server_handshake(), $tasks);
        let server_conn =
            ConnectionHandle::new(server_state.clone()).expect("shared driver already claimed");

        (
            $incoming,
            client_handle,
            server_state,
            client_state,
            server_conn,
            client_conn,
            server_ready,
            client_ready,
        )
    }};
}

macro_rules! finish_sides {
    ($server_conn:expr, $client_conn:expr, $server_ready:expr, $client_ready:expr, $tasks:expr) => {{
        within("client handshake", $client_conn.handshake_completed())
            .await
            .expect("client handshake completes");
        within("server handshake", $server_conn.handshake_completed())
            .await
            .expect("server handshake completes");
        start_applications!(
            $server_conn,
            $client_conn,
            $server_ready,
            $client_ready,
            $tasks
        )
    }};
}

impl ExternalRig {
    pub fn lend_client<R>(
        &self,
        op: impl for<'a> FnOnce(
            &mut YukariClientGuard<'a, BaseClientChoices, BaseParts, BaseClientPos>,
        ) -> R,
    ) -> R {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<BaseClientChoices, BaseParts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(mut guard) => op(&mut guard),
                    ConnectionLoan::Ended(_) => panic!("client connection already ended"),
                }
            })
    }

    pub fn lend_entity<R>(
        &self,
        op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, BaseServerChoices, BaseParts>) -> R,
    ) -> R {
        self.server_conn
            .lend_yukari::<Cap<YukariEntityCap<BaseServerChoices, BaseParts>>, _>(|loan| match loan
            {
                ConnectionLoan::Live(mut guard) => op(&mut guard),
                ConnectionLoan::Ended(_) => panic!("server connection already ended"),
            })
    }
}

impl ExternalRig {
    pub async fn start(cfg: RigConfig, forwarder: Option<TestForwarder>) -> Self {
        Self::connect(cfg, forwarder, false).await
    }

    pub async fn start_with_binding(cfg: RigConfig, forwarder: Option<TestForwarder>) -> Self {
        Self::connect(cfg, forwarder, true).await
    }

    async fn connect(cfg: RigConfig, forwarder: Option<TestForwarder>, use_binding: bool) -> Self {
        let server_table = shared_address_table::<SocketLink<TokioClock>>();
        let client_table = shared_address_table::<SocketLink<TokioClock>>();
        let source_tasks = spawn_external_sources(&cfg, &server_table, &client_table);
        let mut tasks = Vec::new();

        let server_cfg = ServerConnectionConfig::new(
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
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_1000_0000_0000),
            aead_tokens(),
            retry_policy(),
            crate::hole_punching::harness::DEADLINE,
        );

        let client_cfg = ClientConfig::new(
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
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_1000_0000_0000));

        let (
            incoming,
            client_handle,
            server_state,
            client_state,
            server_conn,
            client_conn,
            server_ready,
            client_ready,
        ) = finish_rig_connect!(
            server_endpoint,
            service,
            incoming,
            server_cfg,
            client_endpoint,
            client_cfg,
            cfg,
            tasks
        );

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
        tasks.push(tokio::task::spawn_local(
            async move { publisher.await.unwrap() },
        ));
        if use_binding {
            let connect_handle = Rc::clone(&client_handle);
            tasks.push(tokio::task::spawn_local(drive_client_orchestrator(
                client_conn.clone(),
                cfg.orchestrator,
                client_table.reader.clone(),
                client_table.reader.clone(),
                move |_local, peer| {
                    let handle = Rc::clone(&connect_handle);
                    async move { handle.connect_link(peer).await.map(|o| o.link().clone()) }
                },
            )));
        } else {
            tasks.push(tokio::task::spawn_local(drive_client_beside(
                client_conn.clone(),
                cfg.orchestrator,
                client_table.reader.clone(),
                client_table.reader.clone(),
            )));
        }

        Self::from_parts(
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            server_state,
            client_state,
            server_conn.clone(),
            client_conn.clone(),
            finish_sides!(server_conn, client_conn, server_ready, client_ready, tasks),
            forwarder,
            incoming,
            client_handle,
            tasks,
            source_tasks,
        )
    }
}
