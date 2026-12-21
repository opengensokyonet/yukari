//! Shared runtime, stream handles, connection inspection, and test rig
//! operations for cross-NAT hole-punching tests.

#![allow(dead_code)]

use core::{future::Future, net::SocketAddr, time::Duration};
use std::{cell::RefCell, fmt, rc::Rc};

use nitori_clock_tokio::TokioClock;
use nitori_driver::{
    driver::{Lend, OperationView, ViewField},
    need::{Keyed, Pos, Ref, Under},
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::LinkIdOf,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::{self, Open},
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    v1::{
        self,
        application_handles::connection::{ConnectionAccess, ConnectionHandle},
        close::LocalCloseCause,
        close_request::DatagramAcceptance,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    application::{AbandonPaths, AwaitPathValidation},
    paths::State as PathState,
    preparation::PathTableOf,
};
use sakuya_endpoint_v1::{
    endpoint::{BindingHandle, Endpoint},
    incoming::IncomingStream,
    role::{AcceptingServerRole, ClientRole, NoClient, NoServer},
};
use sakuya_link::Link;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_address::shared::SharedAddressTable;
use yukari_connection::{capabilities::LocalSocketAddr, quota::ProbeQuotaConfig};
use yukari_hole_punching::policy::OrchestratorConfig;
use yukari_memory_network::{
    Attachment, DatagramOutcome, FORWARDER_REGISTRATION_PAYLOAD, HostId, RealmId, Socket,
    SocketLink,
};

use super::endpoint::{AppClose, InMemory};
pub use super::rigs::ExternalRig;
use crate::common::{TestForwarder, TestLinkBinding, TestNetwork};

pub const DEADLINE: Duration = Duration::from_secs(15);
pub const ANSWER_PREFIX: &[u8] = b"echo:";

// ---- Runtime & application stream handles ----

pub fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    within(what, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

pub(super) enum Command {
    Ask {
        request: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>,
    },
    Close(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    IdleTimeout,
    PeerApplication(u64),
    PeerTransport(TransportErrorCode),
    LocalApplication(u64),
    Other(String),
}

pub(super) fn closed_as<E, H, R>(reason: &CloseReason<LocalCloseCause<E, H, AppClose, R>>) -> Closed
where
    E: fmt::Debug,
    H: fmt::Debug,
    R: fmt::Debug,
{
    match reason {
        CloseReason::IdleTimeout => Closed::IdleTimeout,
        CloseReason::Peer(ImmediateClose::Application(close)) => {
            Closed::PeerApplication(close.code.get().get())
        }
        CloseReason::Peer(ImmediateClose::Transport(close)) => Closed::PeerTransport(close.code),
        CloseReason::Local(cause) => match &**cause {
            LocalCloseCause::Application(AppClose(code)) => {
                Closed::LocalApplication(u64::from(*code))
            }
            other => Closed::Other(format!("{other:?}")),
        },
        other => Closed::Other(format!("{other:?}")),
    }
}

pub struct Side {
    pub(super) commands: tokio::sync::mpsc::UnboundedSender<Command>,
    pub(super) closed: tokio::sync::watch::Receiver<Option<Closed>>,
}

impl Side {
    pub fn ask_later(
        &self,
        request: &[u8],
    ) -> tokio::sync::oneshot::Receiver<Result<Vec<u8>, String>> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.commands
            .send(Command::Ask {
                request: request.to_vec(),
                reply,
            })
            .expect("application accepts commands");
        answer
    }

    pub async fn ask_for(
        &self,
        request: &[u8],
        deadline: Duration,
    ) -> Option<Result<Vec<u8>, String>> {
        match tokio::time::timeout(deadline, self.ask_later(request)).await {
            Ok(answer) => Some(answer.expect("application answers")),
            Err(_) => None,
        }
    }

    pub async fn ask(&self, request: &[u8]) -> Vec<u8> {
        self.ask_for(request, DEADLINE)
            .await
            .unwrap_or_else(|| panic!("an answer within {DEADLINE:?}"))
            .expect("stream answered")
    }

    pub fn close(&self, code: u32) {
        self.commands
            .send(Command::Close(code))
            .expect("application accepts commands");
    }

    pub fn closed(&self) -> Option<Closed> {
        self.closed.borrow().clone()
    }

    pub async fn closed_within(&self, deadline: Duration) -> Option<Closed> {
        let mut closed = self.closed.clone();
        tokio::time::timeout(deadline, closed.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?
            .clone()
    }
}

macro_rules! read_all {
    ($reader:expr) => {{
        use nitori_io::ReadChunkHostExt as _;
        let mut all = Vec::new();
        loop {
            match $reader
                .read_chunk_unpin(::core::num::NonZeroUsize::new(64).unwrap())
                .await
            {
                Ok(Some(nitori_io::ChunkSegment {
                    chunk,
                    metadata: (),
                })) => all.extend_from_slice(&chunk),
                Ok(None) => break Ok(all),
                Err(error) => break Err(format!("{error:?}")),
            }
        }
    }};
}

macro_rules! spawn_side {
    ($handle:expr, $layer:expr) => {{
        use nitori_io::calls::WriteAllHostExt as _;
        use sakuya_connection::prelude::*;
        use $crate::hole_punching::harness::{Closed, Command, Side};
        let handle = Rc::new($handle);
        let layer = Rc::new($layer);
        let (commands, mut inbox) = tokio::sync::mpsc::unbounded_channel::<Command>();
        let (closed_sender, closed) = tokio::sync::watch::channel(None::<Closed>);
        {
            let handle = Rc::clone(&handle);
            tokio::task::spawn_local(async move {
                let reason = handle.closed().await;
                closed_sender
                    .send_replace(Some($crate::hole_punching::harness::closed_as(&reason)));
            });
        }
        {
            let layer = Rc::clone(&layer);
            tokio::task::spawn_local(async move {
                while let Ok((mut writer, mut reader)) = layer.accept_bi().await {
                    tokio::task::spawn_local(async move {
                        let Ok(request) = read_all!(reader) else {
                            return;
                        };
                        let mut answer = $crate::hole_punching::harness::ANSWER_PREFIX.to_vec();
                        answer.extend_from_slice(&request);
                        if writer
                            .write_all_unpin(::bytes::Bytes::from(answer), ())
                            .await
                            .is_ok()
                        {
                            let _ = writer.close();
                        }
                    });
                }
            });
        }
        tokio::task::spawn_local(async move {
            while let Some(command) = inbox.recv().await {
                match command {
                    Command::Ask { request, reply } => {
                        let layer = Rc::clone(&layer);
                        tokio::task::spawn_local(async move {
                            let answer = async {
                                let (mut writer, mut reader) =
                                    layer.try_open_bi().map_err(|e| format!("{e:?}"))?;
                                writer
                                    .write_all_unpin(::bytes::Bytes::from(request), ())
                                    .await
                                    .map_err(|e| format!("{e:?}"))?;
                                writer.close().map_err(|e| format!("{e:?}"))?;
                                read_all!(reader)
                            }
                            .await;
                            let _ = reply.send(answer);
                        });
                    }
                    Command::Close(code) => {
                        handle.close($crate::hole_punching::endpoint::AppClose(code))
                    }
                }
            }
        });
        Side { commands, closed }
    }};
}

// ---- Connection inspection helpers ----

pub fn path_state<C>(state: &Rc<RefCell<ConnectionDriver<C>>>, path: PathId) -> Option<PathState>
where
    C: ConnectionComposition<Choices: v1::Choices<Host: MultipathChoices>>,
    C::Protocol: LogicalPathKeys<Key = PathId>,
    C::Driver: OperationView<Open<C::Choices, C::Protocol>>,
    for<'a> <C::Driver as OperationView<Open<C::Choices, C::Protocol>>>::View<'a>:
        ViewField<PathTableOf<C::Choices>>,
{
    state
        .borrow_mut()
        .operate(&Open::<C::Choices, C::Protocol>::at(), |view| {
            ViewField::<PathTableOf<C::Choices>>::field(&view)
                .paths()
                .and_then(|paths| paths.state(path))
        })
        .unwrap()
        .flatten()
}

pub fn active_peer_addr<C>(
    state: &Rc<RefCell<ConnectionDriver<C>>>,
    path: PathId,
) -> Option<SocketAddr>
where
    C: ConnectionComposition<Choices: v1::Choices<Link: Link<Peer: LocalSocketAddr>>>,
    C::Protocol: LogicalPathKeys<Key = PathId> + 'static,
    C::Driver: Lend<
            kind::Connection<C::Choices, C::Protocol>,
            Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<C::Choices>>>>,
        >,
    <C::Driver as Lend<
        kind::Connection<C::Choices, C::Protocol>,
        Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<C::Choices>>>>,
    >>::Position: Pos<Shape = Keyed<PathId>>,
{
    state
        .borrow_mut()
        .lend::<kind::Connection<C::Choices, C::Protocol>, Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<C::Choices>>>>, _>(
            &KeyAddress::here(),
            |actives| {
                actives.iter().find_map(|(&p, active)| {
                    (p == path)
                        .then(|| active.link().and_then(|id| id.peer.as_socket_addr()))
                        .flatten()
                })
            },
        )
        .unwrap()
        .flatten()
}

// ---- End-to-end rig ----

pub struct RigConfig {
    pub server_bindings: Vec<(TestLinkBinding, Option<SocketAddr>)>,
    pub client_binding: (TestLinkBinding, Option<SocketAddr>),
    pub connect_to: SocketAddr,
    pub path_budget: u64,
    pub max_candidates: u32,
    pub quota: ProbeQuotaConfig,
    pub orchestrator: OrchestratorConfig,
}

impl RigConfig {
    pub fn standard(
        server_binding: TestLinkBinding,
        client_binding: TestLinkBinding,
        forwarder_addr: SocketAddr,
    ) -> Self {
        Self {
            server_bindings: vec![(server_binding, Some(forwarder_addr))],
            client_binding: (client_binding, Some(forwarder_addr)),
            connect_to: forwarder_addr,
            path_budget: 8,
            max_candidates: 8,
            quota: ProbeQuotaConfig::standard(),
            orchestrator: OrchestratorConfig::standard(),
        }
    }
}

pub type Handle<C> = ConnectionHandle<Rc<RefCell<ConnectionDriver<C>>>>;

pub struct PunchRig<S, SC, C, CC>
where
    S: AcceptingServerRole<InMemory>,
    C: ClientRole<InMemory>,
    SC: ConnectionComposition,
    CC: ConnectionComposition,
{
    pub server_endpoint: Endpoint<InMemory, S, NoClient>,
    pub client_endpoint: Endpoint<InMemory, NoServer, C>,
    pub server_table: SharedAddressTable<SocketLink<TokioClock>>,
    pub client_table: SharedAddressTable<SocketLink<TokioClock>>,
    pub server_state: Rc<RefCell<ConnectionDriver<SC>>>,
    pub client_state: Rc<RefCell<ConnectionDriver<CC>>>,
    pub server_conn: Handle<SC>,
    pub client_conn: Handle<CC>,
    pub server: Side,
    pub client: Side,
    pub forwarder: Option<TestForwarder>,
    incoming: IncomingStream<InMemory, S>,
    client_handle: Rc<BindingHandle<TestLinkBinding, InMemory, C>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    source_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl<S, SC, C, CC> PunchRig<S, SC, C, CC>
where
    S: AcceptingServerRole<InMemory>,
    C: ClientRole<InMemory>,
    SC: ConnectionAccess<
        Choices: v1::Choices<
            Side: v1::common_choices::ServerSideTypes,
            Host: MultipathChoices,
            Clock = TokioClock,
            Link: Link<Peer: LocalSocketAddr>,
        >,
    >,
    CC: ConnectionAccess<
        Choices: v1::Choices<
            Side: v1::common_choices::ClientSideTypes,
            Host: MultipathChoices,
            Clock = TokioClock,
            Link: Link<Peer: LocalSocketAddr>,
        >,
    >,
    SC::Protocol: LogicalPathKeys<Key = PathId>
        + sakuya_connection::start::PartStarts<SC::Choices, SC::Protocol>
        + sakuya_connection::error::ConnectionErrorsOf
        + 'static,
    CC::Protocol: LogicalPathKeys<Key = PathId>
        + sakuya_connection::start::PartStarts<CC::Choices, CC::Protocol>
        + sakuya_connection::error::ConnectionErrorsOf
        + 'static,
    SC::Driver: OperationView<Open<SC::Choices, SC::Protocol>>
        + Lend<
            kind::Connection<SC::Choices, SC::Protocol>,
            Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<SC::Choices>>>>,
        >,
    CC::Driver: OperationView<Open<CC::Choices, CC::Protocol>>
        + Lend<
            kind::Connection<CC::Choices, CC::Protocol>,
            Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<CC::Choices>>>>,
        >,
    for<'a> <SC::Driver as OperationView<Open<SC::Choices, SC::Protocol>>>::View<'a>:
        ViewField<PathTableOf<SC::Choices>>,
    for<'a> <CC::Driver as OperationView<Open<CC::Choices, CC::Protocol>>>::View<'a>:
        ViewField<PathTableOf<CC::Choices>>,
    <SC::Driver as Lend<
        kind::Connection<SC::Choices, SC::Protocol>,
        Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<SC::Choices>>>>,
    >>::Position: Pos<Shape = Keyed<PathId>>,
    <CC::Driver as Lend<
        kind::Connection<CC::Choices, CC::Protocol>,
        Under<DatagramAcceptance, Ref<ActiveLinkPath<LinkIdOf<CC::Choices>>>>,
    >>::Position: Pos<Shape = Keyed<PathId>>,
    Handle<SC>: AwaitPathValidation + AbandonPaths,
    Handle<CC>: AwaitPathValidation + AbandonPaths,
{
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_parts(
        server_endpoint: Endpoint<InMemory, S, NoClient>,
        client_endpoint: Endpoint<InMemory, NoServer, C>,
        server_table: SharedAddressTable<SocketLink<TokioClock>>,
        client_table: SharedAddressTable<SocketLink<TokioClock>>,
        server_state: Rc<RefCell<ConnectionDriver<SC>>>,
        client_state: Rc<RefCell<ConnectionDriver<CC>>>,
        server_conn: Handle<SC>,
        client_conn: Handle<CC>,
        (server, client): (Side, Side),
        forwarder: Option<TestForwarder>,
        incoming: IncomingStream<InMemory, S>,
        client_handle: Rc<BindingHandle<TestLinkBinding, InMemory, C>>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
        source_tasks: Vec<tokio::task::JoinHandle<()>>,
    ) -> Self {
        Self {
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            server_state,
            client_state,
            server_conn,
            client_conn,
            server,
            client,
            forwarder,
            incoming,
            client_handle,
            tasks,
            source_tasks,
        }
    }

    pub fn client_path_state(&self, path: PathId) -> Option<PathState> {
        path_state(&self.client_state, path)
    }

    pub fn server_path_state(&self, path: PathId) -> Option<PathState> {
        path_state(&self.server_state, path)
    }

    pub fn client_active_peer(&self, path: PathId) -> Option<SocketAddr> {
        active_peer_addr(&self.client_state, path)
    }

    pub fn server_active_peer(&self, path: PathId) -> Option<SocketAddr> {
        active_peer_addr(&self.server_state, path)
    }

    pub async fn wait_path_open_and_validated(&self, path: PathId) {
        wait_until(&format!("path {} open on both ends", path.get()), || {
            self.client_path_state(path) == Some(PathState::Open)
                && self.server_path_state(path) == Some(PathState::Open)
        })
        .await;
        assert!(
            within(
                &format!("client path {} validated", path.get()),
                self.client_conn.path_validated(path),
            )
            .await
            .is_ok(),
            "client path {} validation failed",
            path.get()
        );
        assert!(
            within(
                &format!("server path {} validated", path.get()),
                self.server_conn.path_validated(path),
            )
            .await
            .is_ok(),
            "server path {} validation failed",
            path.get()
        );
    }

    pub async fn sever_forwarder_and_verify_direct(
        &mut self,
        net: &TestNetwork,
        forwarder_host: HostId,
        forwarder_realm: RealmId,
        direct_path: PathId,
    ) {
        let forwarder_addr = self.forwarder.as_ref().map(|f| f.local_addr());
        self.client_conn
            .abandon_path(PathId::ZERO, TransportErrorCode::NO_ERROR);
        within(
            "client stops sending on path 0",
            self.client_conn.path_sending_stopped(PathId::ZERO),
        )
        .await;
        wait_until("path 0 retired on both ends", || {
            self.client_path_state(PathId::ZERO).is_none()
                && self.server_path_state(PathId::ZERO).is_none()
        })
        .await;

        net.set_connected(
            Attachment::Host {
                host: forwarder_host,
                realm: forwarder_realm,
            },
            false,
        )
        .expect("disconnect forwarder");
        drop(self.forwarder.take());

        let mark = net.fates().len();
        assert_eq!(self.client.ask(b"direct-c2s").await, b"echo:direct-c2s");
        assert_eq!(self.server.ask(b"direct-s2c").await, b"echo:direct-s2c");

        let delivered: Vec<_> = net.fates()[mark..]
            .iter()
            .filter(|f| matches!(f.outcome, DatagramOutcome::Delivered { .. }))
            .copied()
            .collect();
        assert!(!delivered.is_empty(), "expected direct datagrams");
        if let Some(fwd) = forwarder_addr {
            assert!(
                delivered
                    .iter()
                    .all(|f| f.source != fwd && f.destination != fwd),
                "traffic touched forwarder after severing: {delivered:?}"
            );
        }
        assert_eq!(self.client_path_state(direct_path), Some(PathState::Open));
        assert_eq!(self.server_path_state(direct_path), Some(PathState::Open));
    }

    pub async fn shut_down(self) {
        self.client.close(0);
        let _ = within(
            "client closed on shutdown",
            self.client.closed_within(DEADLINE),
        )
        .await;
        self.shut_down_already_closed().await;
    }

    pub async fn shut_down_already_closed(self) {
        let Self {
            server_endpoint,
            client_endpoint,
            server_table,
            client_table,
            incoming,
            client_handle,
            tasks,
            source_tasks,
            forwarder,
            ..
        } = self;
        for task in source_tasks {
            task.abort();
        }
        drop((
            incoming,
            client_handle,
            server_table,
            client_table,
            forwarder,
        ));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("task ended", task).await.unwrap();
        }
    }
}

pub fn register_forwarder(server_socket: &Socket<TokioClock>, forwarder_addr: SocketAddr) {
    server_socket
        .send_to(FORWARDER_REGISTRATION_PAYLOAD, forwarder_addr)
        .expect("register with forwarder");
}

/// Runs a binding's driver on the local set until it stops; why it stopped is
/// not what the tests that use this look at.
pub fn spawn_binding_driver<D>(driver: D) -> tokio::task::JoinHandle<()>
where
    D: Future + 'static,
{
    tokio::task::spawn_local(async move {
        let _ = driver.await;
    })
}
