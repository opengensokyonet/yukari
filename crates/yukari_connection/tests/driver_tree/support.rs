//! End-to-end connection driver-tree harness and state inspection helpers.

use core::{net::SocketAddr, num::NonZeroU32, time::Duration};
use std::sync::Arc;

use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_driver::{
    call::RootOf,
    driver::{Lend, ViewField},
    need::{Cap, Pos, Ref, Under},
};
use nitori_hetero::list::{List, list};
use sakuya_connection::{
    clock::{InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    kind::{LogicalPath, Open, SendSide},
    prelude::*,
    v1::{
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        confirmation::HandshakeConfirmation,
        connection_ids::{PathDestinationConnectionIdsOf, ResetTokenRegistrarOf},
        driver_declarations::{PacketNumbers, PendingProbePings},
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{paths::State as PathState, preparation::PathTableOf};
use sakuya_endpoint_v1::{
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    endpoint::{BindingHandle, Endpoint},
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_test_support::network::{Impairments, MemoryBinding, MemoryNetwork};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::packet_number::PacketNumber;
use yukari_connection::capabilities::{
    YukariClientCap, YukariClientGuard, YukariClientPairCap, YukariClientPairGuard,
    YukariEntityCap, YukariEntityGuard,
};

use super::fixtures::{
    AppClose, Client, ClientChoices, ClientComposition, ClientStarts, ClientTokens, Handle,
    InMemory, Parts, Server, ServerChoices, ServerComposition, ServerStarts, SharedDriver, addr,
    aead_tokens, endpoint_config, multipath_args, spawn_binding_driver, standard_client_yukari,
    standard_entity_yukari, target, thresholds, wait_until, within,
};

pub struct Harness {
    pub net: MemoryNetwork<TokioClock>,
    pub server_addr: SocketAddr,
    pub client_addr: SocketAddr,
    pub server_endpoint: Endpoint<InMemory>,
    pub client_endpoint: Endpoint<InMemory>,
    pub client_binding: MemoryBinding<TokioClock>,
    pub client_handle: BindingHandle<MemoryBinding<TokioClock>, InMemory>,
    pub incoming: crate::host::Incoming<InMemory>,
    pub server_state: SharedDriver<ServerComposition>,
    pub client_state: SharedDriver<ClientComposition>,
    pub server_conn: Handle<ServerComposition>,
    pub client_conn: Handle<ClientComposition>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub type ClientYukariPos = <<ClientComposition as Lend<
    RootOf<ClientComposition>,
    Cap<YukariClientCap<ClientChoices, Parts>>,
>>::Position as Pos>::Inner;

pub type ClientPairPos = <<ClientComposition as Lend<
    RootOf<ClientComposition>,
    Cap<YukariClientPairCap<ClientChoices, Parts>>,
>>::Position as Pos>::Inner;

impl Harness {
    pub async fn connect_with(server_mp: bool, client_mp: bool, client_limit: u32) -> Self {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let net = MemoryNetwork::new(TokioClock, 1, server_addr, Impairments::default());

        let server_cfg = ServerConnectionConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![
                v1_config!(ServerChoices, Parts),
                multipath_args(server_mp),
                standard_entity_yukari(),
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_0000_0000_0000),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::driver_tree::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, super::fixtures::Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: Arc::new(TakeOnceTicketMap::new(
                    SystemClock,
                    Duration::from_secs(86_400),
                    4,
                )),
            },
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![
                v1_config!(ClientChoices, Parts),
                multipath_args(client_mp),
                standard_client_yukari(client_limit),
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_0000_0000_0000));
        let client_binding = net.bind(client_addr);
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                client_binding.clone(),
                BindingDeclarations::default(),
            )
            .unwrap();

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
        let outgoing = outgoing.configure::<Client>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(outgoing.start().unwrap());
        let client_conn = ConnectionHandle::new(client_state.clone());
        let client_driver = crate::host::spawn(client_work);
        tasks.push(client_driver);

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let configured = input.configure::<Server>(server_cfg);
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(configured.start().unwrap());
        let server_conn = ConnectionHandle::new(server_state.clone());
        let server_driver = crate::host::spawn(server_work);
        tasks.push(server_driver);

        within(
            "client handshake completed",
            client_conn.handshake_completed(),
        )
        .await
        .expect("client handshake completes");
        within(
            "server handshake completed",
            server_conn.handshake_completed(),
        )
        .await
        .expect("server handshake completes");

        let harness = Self {
            net,
            server_addr,
            client_addr,
            server_endpoint,
            client_endpoint,
            client_handle,
            client_binding,
            incoming,
            server_state,
            client_state,
            server_conn,
            client_conn,
            tasks,
        };
        wait_until("yukari negotiation settles on both ends", || {
            harness.lend_client(|g| g.negotiation().is_some())
                && harness.lend_entity(|g| g.negotiation().is_some())
        })
        .await;
        harness
    }

    pub async fn connect_enabled() -> Self {
        Self::connect_with(true, true, 8).await
    }

    pub fn add_client_binding(
        &mut self,
        bind_addr: SocketAddr,
    ) -> BindingHandle<MemoryBinding<TokioClock>, InMemory> {
        let (handle, driver) = self
            .client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                self.net.bind(bind_addr),
                BindingDeclarations::default(),
            )
            .unwrap();
        self.tasks.push(spawn_binding_driver(driver));
        handle
    }

    pub fn lend_client<R>(
        &self,
        op: impl for<'a> FnOnce(&mut YukariClientGuard<'a, ClientChoices, Parts, ClientYukariPos>) -> R,
    ) -> R {
        self.client_conn
            .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|loan| match loan
            {
                ConnectionLoan::Live(mut guard) => op(&mut guard),
                ConnectionLoan::Ended(_) => panic!("client connection already ended"),
            })
    }

    pub fn lend_client_pair<R>(
        &self,
        op: impl for<'a> FnOnce(YukariClientPairGuard<'a, ClientChoices, Parts, ClientPairPos>) -> R,
    ) -> R {
        self.client_conn
            .lend_connection::<Cap<YukariClientPairCap<ClientChoices, Parts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(guard) => op(guard),
                    ConnectionLoan::Ended(_) => panic!("client connection already ended"),
                }
            })
    }

    pub fn lend_entity<R>(
        &self,
        op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, ServerChoices, Parts>) -> R,
    ) -> R {
        self.server_conn
            .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|loan| match loan
            {
                ConnectionLoan::Live(mut guard) => op(&mut guard),
                ConnectionLoan::Ended(_) => panic!("server connection already ended"),
            })
    }

    pub fn client_path_ready_to_claim(&self, path: PathId) -> bool {
        let mut driver = self.client_state.borrow_mut();
        let confirmed = driver
            .lend::<RootOf<ClientComposition>, Cap<HandshakeConfirmation>, _>(
                &sakuya_connection::v1::driver_declarations::KeyAddress::here(),
                |c| c,
            )
            .unwrap()
            .unwrap();
        if confirmed != HandshakeConfirmation::Confirmed {
            return false;
        }
        let prepared = driver
            .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                ViewField::<PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .is_some_and(|paths| paths.state(path) == Some(PathState::Prepared))
            })
            .unwrap()
            .unwrap_or(false);
        if !prepared {
            return false;
        }
        let logical_started = driver
            .operate(&LogicalPath::<ClientChoices, Parts>::at(path), |_| ())
            .unwrap()
            .is_some();
        if !logical_started {
            return false;
        }
        type ClientLinks = Under<PacketNumbers, List![Ref<PendingProbePings>]>;
        let Some(Some(link)) = driver
            .lend::<LogicalPath<ClientChoices, Parts>, ClientLinks, _>(
                &LogicalPath::<ClientChoices, Parts>::at(PathId::ZERO),
                |links| links.iter().map(|(link, _)| link.clone()).next(),
            )
            .unwrap()
        else {
            return false;
        };
        driver
            .operate(&SendSide::<ClientChoices, Parts>::at(path), |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
                DestinationConnectionIdStrategy::<
                    LinkIdOf<ClientChoices>,
                    InstantOf<ClientChoices>,
                    ResetTokenRegistrarOf<ClientChoices>,
                >::offer(ids.destination(), &link)
                .next()
                .is_some()
            })
            .unwrap()
            .unwrap_or(false)
    }

    pub fn client_path_state(&self, path: PathId) -> Option<PathState> {
        self.client_state
            .borrow_mut()
            .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                ViewField::<PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .and_then(|paths| paths.state(path))
            })
            .unwrap()
            .flatten()
    }

    pub fn server_path_state(&self, path: PathId) -> Option<PathState> {
        self.server_state
            .borrow_mut()
            .operate(&Open::<ServerChoices, Parts>::at(), |view| {
                ViewField::<PathTableOf<ServerChoices>>::field(&view)
                    .paths()
                    .and_then(|paths| paths.state(path))
            })
            .unwrap()
            .flatten()
    }

    pub fn ping_client_path_zero(&self) {
        self.client_state
            .borrow_mut()
            .lend::<RootOf<ClientComposition>, nitori_driver::need::Requests<
                nitori_driver::request::NodeRequest<
                    sakuya_connection::kind::Connection<ClientChoices, Parts>,
                    sakuya_connection::kind::Connection<ClientChoices, Parts>,
                >,
            >, _>(
                &sakuya_connection::v1::driver_declarations::KeyAddress::here(),
                |requests| {
                    requests.push(nitori_driver::request::NodeRequest::new(
                        sakuya_connection::v1::driver_declarations::KeyAddress::here(),
                        sakuya_connection::kind::ConnectionRequest::PingPath { path: PathId::ZERO },
                    ));
                },
            )
            .unwrap();
    }

    pub fn client_largest_acked(&self, path: PathId) -> Option<PacketNumber> {
        self.client_state
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::LogicalPath::<ClientChoices, Parts>::at(path),
                |view| {
                    ViewField::<PacketNumbers>::field(&view)
                        .0
                        .get(PacketNumberSpaceKind::ApplicationData)
                        .and_then(|space| space.largest_acked())
                },
            )
            .unwrap()
            .flatten()
    }

    pub async fn shut_down(self) {
        assert_auxiliary_peer_unused(&self.net);
        let Self {
            net: _,
            server_addr: _,
            client_addr: _,
            server_endpoint,
            client_endpoint,
            client_handle,
            client_binding,
            incoming,
            server_state: _,
            client_state: _,
            server_conn: _,
            client_conn,
            tasks,
        } = self;
        client_conn.close(AppClose(0));
        let _ = within("client closed on shutdown", client_conn.closed()).await;
        drop((incoming, client_handle, client_binding));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("driver task ended", task).await.unwrap();
        }
    }
}

fn auxiliary_peer() -> SocketAddr {
    addr("203.0.113.254:4444")
}

/// Give another client binding a real connection entry without consuming
/// the prepared path or validating the peer used by the pairing under test.
pub async fn attach_client_source(
    state: &SharedDriver<ClientComposition>,
    handle: &BindingHandle<MemoryBinding<TokioClock>, InMemory>,
) {
    use nitori_driver::{need::Requests, request::NodeRequest, structure::KeyAddress};
    use sakuya_connection::{
        kind::{ConnectionRequest, LinkPathStart},
        role::{ActiveLinkPath, LinkPathInitialRole},
        v1::{amplification::AddressValidation, close_request::DatagramAcceptance},
    };
    use sakuya_link::Link as _;

    type Root = RootOf<ClientComposition>;
    type Active = Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<ClientChoices>>>>;

    let link = within("auxiliary link", handle.connect_link(auxiliary_peer()))
        .await
        .unwrap()
        .link()
        .clone();
    let active = || {
        state
            .borrow_mut()
            .lend::<Root, Active, _>(&KeyAddress::here(), |links| {
                links.iter().find_map(|(&path, active)| {
                    (path == PathId::ZERO)
                        .then(|| active.link().cloned())
                        .flatten()
                })
            })
            .unwrap()
            .flatten()
            .expect("path zero has an active link")
    };
    let original = active();
    assert_ne!(original.binding, link.id().binding);
    state
        .borrow_mut()
        .lend::<Root, Requests<NodeRequest<Root, Root>>, _>(&KeyAddress::here(), |requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLinkPath {
                    path: PathId::ZERO,
                    link: link.id().clone(),
                    start: LinkPathStart {
                        link,
                        role: LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: false,
                    },
                },
            ));
        })
        .unwrap()
        .expect("live client root");
    assert_eq!(active(), original);
}

pub fn assert_auxiliary_peer_unused(net: &MemoryNetwork<TokioClock>) {
    assert!(net.sent_to(auxiliary_peer()).is_empty());
}

pub fn pair_addrs(
    entity: SocketAddr,
    client: SocketAddr,
) -> yukari_wire::frame::pair_path::PairAddresses {
    match (entity, client) {
        (SocketAddr::V4(entity), SocketAddr::V4(client)) => {
            yukari_wire::frame::pair_path::PairAddresses::V4 { entity, client }
        }
        (SocketAddr::V6(entity), SocketAddr::V6(client)) => {
            yukari_wire::frame::pair_path::PairAddresses::V6 { entity, client }
        }
        _ => panic!("mismatched address families"),
    }
}

pub struct CustomEndpoints {
    pub net: MemoryNetwork<TokioClock>,
    pub server_addr: SocketAddr,
    pub server_endpoint: Endpoint<InMemory>,
    pub client_endpoint: Endpoint<InMemory>,
    pub client_handle: BindingHandle<MemoryBinding<TokioClock>, InMemory>,
    pub server_state: SharedDriver<ServerComposition>,
    pub client_state: SharedDriver<ClientComposition>,
    pub server_conn: Handle<ServerComposition>,
    pub client_conn: Handle<ClientComposition>,
    pub incoming: crate::host::Incoming<InMemory>,
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl CustomEndpoints {
    pub async fn start(
        seed: u64,
        server_thresholds: sakuya_recovery_v1::loss::LossThresholds,
        client_thresholds: sakuya_recovery_v1::loss::LossThresholds,
        server_yukari: yukari_connection::YukariArgs,
        client_yukari: yukari_connection::YukariArgs,
    ) -> Self {
        Self::start_impaired(
            Impairments::default(),
            seed,
            server_thresholds,
            client_thresholds,
            server_yukari,
            client_yukari,
        )
        .await
    }

    pub async fn start_impaired(
        impairments: Impairments,
        seed: u64,
        server_thresholds: sakuya_recovery_v1::loss::LossThresholds,
        client_thresholds: sakuya_recovery_v1::loss::LossThresholds,
        server_yukari: yukari_connection::YukariArgs,
        client_yukari: yukari_connection::YukariArgs,
    ) -> Self {
        let server_addr = addr("198.51.100.1:443");
        let client_addr = addr("192.0.2.1:50000");
        let net = MemoryNetwork::new(TokioClock, seed, server_addr, impairments);

        let server_cfg = ServerConnectionConfig::new(
            ServerStarts,
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            server_thresholds,
            list![
                v1_config!(ServerChoices, Parts),
                multipath_args(true),
                server_yukari,
            ],
        )
        .unwrap();
        let crate::host::Listening {
            endpoint: server_endpoint,
            mut incoming,
            service,
        } = crate::host::server(
            endpoint_config(0x5e5e_0000_0000_0000 + seed),
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
            crate::driver_tree::fixtures::DEADLINE,
        );
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding::<_, super::fixtures::Primary>(
                net.bind(server_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

        let client_cfg = ClientConfig::new(
            ClientStarts {
                tickets: Arc::new(TakeOnceTicketMap::new(
                    SystemClock,
                    Duration::from_secs(86_400),
                    4,
                )),
            },
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            client_thresholds,
            list![
                v1_config!(ClientChoices, Parts),
                multipath_args(true),
                client_yukari,
            ],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let client_endpoint = crate::host::client(endpoint_config(0xc11e_0000_0000_0000 + seed));
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding::<_, super::fixtures::Primary>(
                net.bind(client_addr),
                BindingDeclarations::default(),
            )
            .unwrap();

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
        let outgoing = outgoing.configure::<Client>(client_cfg, target());
        let sakuya_test_support::driving::SharedStart {
            connection: client_state,
            driver: client_work,
        } = crate::host::share(outgoing.start().unwrap());
        let client_conn = ConnectionHandle::new(client_state.clone());
        tasks.push(crate::host::spawn(client_work));

        let Some(input) = within("incoming connection", incoming.recv()).await else {
            panic!("server stopped accepting");
        };
        let configured = input.configure::<Server>(server_cfg);
        let sakuya_test_support::driving::SharedStart {
            connection: server_state,
            driver: server_work,
        } = crate::host::share(configured.start().unwrap());
        let server_conn = ConnectionHandle::new(server_state.clone());
        tasks.push(crate::host::spawn(server_work));

        Self {
            net,
            server_addr,
            server_endpoint,
            client_endpoint,
            client_handle,
            server_state,
            client_state,
            server_conn,
            client_conn,
            incoming,
            tasks,
        }
    }

    pub fn client_path_state(&self, path: PathId) -> Option<PathState> {
        self.client_state
            .borrow_mut()
            .operate(&Open::<ClientChoices, Parts>::at(), |view| {
                ViewField::<PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .and_then(|paths| paths.state(path))
            })
            .unwrap()
            .flatten()
    }

    pub fn server_path_state(&self, path: PathId) -> Option<PathState> {
        self.server_state
            .borrow_mut()
            .operate(&Open::<ServerChoices, Parts>::at(), |view| {
                ViewField::<PathTableOf<ServerChoices>>::field(&view)
                    .paths()
                    .and_then(|paths| paths.state(path))
            })
            .unwrap()
            .flatten()
    }

    pub async fn wait_handshakes_and_yukari(&self) {
        within("client handshake", self.client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", self.server_conn.handshake_completed())
            .await
            .unwrap();
        wait_until("yukari enabled on both ends", || {
            self.client_conn
                .lend_connection::<Cap<YukariClientCap<ClientChoices, Parts>>, (), _>(|l| match l {
                    ConnectionLoan::Live(mut g) => g.negotiation().is_some(),
                    _ => false,
                })
                && self
                    .server_conn
                    .lend_connection::<Cap<YukariEntityCap<ServerChoices, Parts>>, (), _>(|l| {
                        match l {
                            ConnectionLoan::Live(g) => g.negotiation().is_some(),
                            _ => false,
                        }
                    })
        })
        .await;
    }

    pub async fn shut_down(self, close_client: bool) {
        self.shut_down_within(close_client, super::fixtures::DEADLINE)
            .await;
    }

    pub async fn shut_down_within(self, close_client: bool, task_deadline: Duration) {
        assert_auxiliary_peer_unused(&self.net);
        if close_client {
            self.client_conn.close(AppClose(0));
            let _ = within("client closed on shutdown", self.client_conn.closed()).await;
        }
        drop((self.incoming, self.client_handle));
        self.server_endpoint.close();
        self.client_endpoint.close();
        for task in self.tasks {
            tokio::time::timeout(task_deadline, task)
                .await
                .unwrap_or_else(|_| panic!("driver task ended within {task_deadline:?}"))
                .unwrap();
        }
    }
}

/// Drive one pending request through ordinary public loans, without an
/// orchestration dependency. Other observers keep independent subscriptions.
pub async fn submit_entity_probe(
    connection: &Handle<ServerComposition>,
    id: PathId,
    local: core::net::SocketAddr,
) -> yukari_connection::capabilities::PairedPath<InstantOf<ServerChoices>> {
    use yukari_connection::capabilities::{
        EntityProbeObservation, EntityProbeOutcome, ProbeFailure, StartEntityProbeError,
        YukariEntityProbeCap,
    };
    type Inspect = Cap<YukariEntityCap<ServerChoices, Parts>>;
    type Submit = Cap<YukariEntityProbeCap<ServerChoices, Parts>>;
    let read = || {
        connection.lend_connection::<Inspect, (), _>(|loan| {
            let ConnectionLoan::Live(guard) = loan else {
                panic!("server ended")
            };
            guard
                .pending_probes()
                .into_iter()
                .find(|probe| probe.path_id() == id)
        })
    };
    wait_until("pending entity probe", || read().is_some()).await;
    let probe = read().unwrap();
    let other = read().unwrap();
    assert!(probe.same_request(&other));
    let EntityProbeObservation::Waiting(changed) = other.observe() else {
        panic!("probe already resolved")
    };
    let attempt = connection.lend_connection::<Submit, (), _>(|loan| {
        let ConnectionLoan::Live(mut guard) = loan else {
            panic!("server ended")
        };
        let source = guard.links(&probe, local).remove(0);
        guard.connect_beside(&probe, &source).unwrap()
    });
    let link = within("probe link", attempt).await.unwrap();
    let submit = |request: &_, link| {
        connection.lend_connection::<Submit, (), _>(|loan| {
            let ConnectionLoan::Live(guard) = loan else {
                panic!("server ended")
            };
            guard.submit(request, link)
        })
    };
    let path = submit(&probe, link.clone()).unwrap();
    assert!(matches!(
        submit(&other, link),
        Err(StartEntityProbeError::Stale)
    ));
    assert!(!connection.lend_connection::<Submit, (), _>(|loan| {
        let ConnectionLoan::Live(guard) = loan else {
            panic!("server ended")
        };
        guard.skip(&other, ProbeFailure::Unavailable)
    }));
    assert!(read().is_none());
    within("probe observer notified", changed).await;
    let EntityProbeObservation::Decided(EntityProbeOutcome::Started { path: observed, .. }) =
        other.observe()
    else {
        panic!("probe was not submitted")
    };
    assert_eq!(observed.path_id(), id);
    assert_eq!(path.snapshot(), observed.snapshot());
    path
}
