//! End-to-end connection driver-tree harness and state inspection helpers.

use core::{future::poll_fn, net::SocketAddr, num::NonZeroU32, pin::Pin, time::Duration};
use std::{cell::RefCell, rc::Rc, sync::Arc};

use futures_core::Stream;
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
    shared::SharedConnectionDriver,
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
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConfig,
        ServerCryptoReceiveCapacities,
    },
    endpoint::{BindingHandle, Endpoint},
    incoming::{Incoming, IncomingStream},
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{NoClient, NoServer},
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
    aead_tokens, endpoint_config, multipath_args, standard_client_yukari, standard_entity_yukari,
    target, thresholds, wait_until, within,
};

pub struct Harness {
    pub net: MemoryNetwork<TokioClock>,
    pub server_addr: SocketAddr,
    pub client_addr: SocketAddr,
    pub server_endpoint: Endpoint<InMemory, Server, NoClient>,
    pub client_endpoint: Endpoint<InMemory, NoServer, Client>,
    pub client_handle: BindingHandle<MemoryBinding<TokioClock>, InMemory, Client>,
    pub incoming: IncomingStream<InMemory, Server>,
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

        let server_cfg = ServerConfig::new(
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
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server_endpoint, server_reflow) = Endpoint::<InMemory, Server, NoClient>::new(
            endpoint_config(0x5e5e_0000_0000_0000, server_cfg, ()),
        )
        .unwrap();
        let (_, server_binding_driver) = server_endpoint
            .add_accepting_binding(net.bind(server_addr), BindingDeclarations::default())
            .unwrap();
        let mut incoming = server_endpoint.incoming();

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
        let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, Client>::new(
            endpoint_config(0xc11e_0000_0000_0000, (), client_cfg),
        )
        .unwrap();
        let (client_handle, client_binding_driver) = client_endpoint
            .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
            .unwrap();

        let mut tasks = vec![
            tokio::task::spawn_local(server_reflow),
            tokio::task::spawn_local(server_binding_driver),
            tokio::task::spawn_local(client_reflow),
            tokio::task::spawn_local(client_binding_driver),
        ];

        let outgoing = within(
            "client takes initial link",
            client_handle.connect(server_addr, target()),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        let client_driver = tokio::task::spawn_local({
            let client_state = client_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(client_state).await;
            }
        });
        tasks.push(client_driver);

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
        let server_driver = tokio::task::spawn_local({
            let server_state = server_state.clone();
            async move {
                let _ = SharedConnectionDriver::new(server_state).await;
            }
        });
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
    ) -> BindingHandle<MemoryBinding<TokioClock>, InMemory, Client> {
        let (handle, driver) = self
            .client_endpoint
            .add_connect_only_binding(self.net.bind(bind_addr), BindingDeclarations::default())
            .unwrap();
        self.tasks.push(tokio::task::spawn_local(driver));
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
        let Self {
            net: _,
            server_addr: _,
            client_addr: _,
            server_endpoint,
            client_endpoint,
            client_handle,
            incoming,
            server_state: _,
            client_state: _,
            server_conn: _,
            client_conn,
            tasks,
        } = self;
        client_conn.close(AppClose(0));
        let _ = within("client closed on shutdown", client_conn.closed()).await;
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("driver task ended", task).await.unwrap();
        }
    }
}
