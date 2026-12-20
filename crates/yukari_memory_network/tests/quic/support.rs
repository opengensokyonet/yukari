//! What the end-to-end tests share: the composition of a `sakuya` client
//! endpoint and server endpoint on the sockets of the network in memory, and
//! what a test does with their connections.
//!
//! The composition follows the one of `sakuya_test_support`'s first
//! connection, with the link bindings of [`yukari_memory_network`] in the
//! place of UDP. The server presents an Ed25519 certificate for
//! example.com, issued by a test root that the client trusts.

use core::{
    fmt,
    future::{Future, poll_fn},
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    time::Duration,
};
use std::{
    cell::RefCell,
    hash::RandomState,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use futures_core::Stream;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshake, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::AnchorStore,
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use nitori_sync::MutexSynchronization;
use sakuya_connection::{
    prelude::*,
    shared::SharedConnectionDriver,
    v1::{
        self, application_handles::connection::ConnectionHandle, close::LocalCloseCause,
        retry::ContinueOnRetry,
    },
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::{BindingHandle, Endpoint},
    handshake::{ClientHandshakeConfig, ServerHandshakeConfig},
    incoming::{Incoming, IncomingStream},
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::ServerConnectionChoices,
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, NoClient, NoServer},
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use sakuya_test_support::{
    pki,
    verify::{TestRootsVerifier, test_roots_verifier},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
            InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

use crate::common::TestLinkBinding;

/// How long a step that must happen may take, on the paused clock.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// The idle timeout the endpoints' connections declare.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

// ---- the endpoint's choices ----

/// The endpoints of the tests: link bindings of the network in memory.
pub struct InMemory;

type InMemorySynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

impl EndpointChoices for InMemory {
    type Links = Sum![yukari_memory_network::SocketLink<TokioClock>];
    type Bindings = List![TestLinkBinding];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
        CountingConnectionIds,
    >;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = InMemorySynchronization;
}

/// Connection IDs of eight bytes from a counter shared by the endpoint.
#[derive(Clone)]
pub struct CountingConnectionIds(Arc<AtomicU64>);

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let cid = NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

// ---- the connections' choices ----

/// The application's error type for closing.
#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(pub u32);

impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the application closed with {}", self.0)
    }
}

impl std::error::Error for AppClose {}

impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
        sakuya_wire_v1::application_error::ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

/// What the tests choose of version 1: their application error, and the
/// default of everything else.
pub struct Mine;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Mine {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Mine {}

type ServerChoices =
    ServerConnectionChoices<InMemory, Mine, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices =
    ClientConnectionChoices<InMemory, Mine, ClientStarts, ClientTokens, ContinueOnRetry>;

type Parts = List![v1::Part];

struct ServerComposition;
struct ClientComposition;

type Server = AcceptingServer<
    ServerComposition,
    Parts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;
type ClientTokens = BoundedAddressTokenStore<ServerTarget, InMemorySynchronization>;
type Client =
    ConnectingClient<ClientComposition, Parts, ClientStarts, ClientTokens, ContinueOnRetry>;
sakuya_connection::composition!(impl for ServerComposition: ServerChoices => sakuya_v1_test_server);
sakuya_connection::composition!(impl for ClientComposition: ClientChoices => sakuya_v1_test_client);

// ---- the handshakes ----

type TlsSynchronization = MutexSynchronization;

type ServerEngine = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        SystemClock,
        TlsSynchronization,
        RandomState,
    >,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    SystemClock,
    (),
>;

type ClientEngine = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
    TestRootsVerifier<AwsLcBackend, SystemClock, TlsSynchronization>,
    NoClientCertificate,
    SystemClock,
    (),
>;

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// Makes each server connection's engine afresh.
#[derive(Clone)]
pub struct ServerStarts;

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerEngine;

    fn start(&self) -> ServerEngine {
        let mut targets = SniTargets::new();
        targets.insert("example.com", "web", vec![h3()]);
        ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                GroupPreference::KeyShareFirst,
            ),
            ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                TicketLifetime::new(3600).unwrap(),
                false,
                16,
            ),
            PassThroughLayers,
            targets,
            CertifiedKey::new(
                vec![Bytes::from(pki::leaf(2, 1, "example.com"))],
                pki::key(2),
            )
            .unwrap(),
            NoCertificateRequest,
            SystemClock,
            (),
            ServerHandshakeSettings::default(),
        )
    }

    fn limits(&self) -> MessageLimits {
        ServerHandshakeSettings::default().limits
    }

    fn requests_client_certificate(&self) -> bool {
        false
    }
}

/// Makes each client connection's engine, which trusts the test root.
#[derive(Clone)]
pub struct ClientStarts {
    tickets: Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
}

impl ClientHandshakeConfig for ClientStarts {
    type ServerName = ServerTarget;
    type Start = ClientEngine;

    fn start(&self, server_name: &ServerTarget) -> ClientEngine {
        let roots = AnchorStore::from_certificates([pki::root(1).as_slice()]).unwrap();
        ClientHandshake::new(
            AwsLcBackend,
            PreferenceOffering::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            Arc::clone(&self.tickets),
            test_roots_verifier(AwsLcBackend, roots, SystemClock),
            NoClientCertificate,
            SystemClock,
            (),
            server_name.clone(),
            Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            ClientHandshakeSettings::default(),
        )
    }

    fn limits(&self) -> MessageLimits {
        ClientHandshakeSettings::default().limits
    }
}

// ---- the configurations ----

macro_rules! v1_config {
    ($t:ty) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(
            IDLE_TIMEOUT.as_millis() as u32,
        )));
        // each side lets the other open a few bidirectional streams and send
        // a little on them
        parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
        parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
        parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            16_384,
        )));
        parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(8).unwrap()));
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, Parts> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

fn endpoint_config<S, C>(server: S::Config, client: C::Config) -> EndpointConfig<InMemory, S, C>
where
    S: sakuya_endpoint_v1::role::ServerRole<InMemory>,
    C: sakuya_endpoint_v1::role::ClientRole<InMemory>,
{
    EndpointConfig {
        server,
        client,
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                CountingConnectionIds(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: NonZeroUsize::new(1024).unwrap(),
                    attempts: NonZeroUsize::new(1).unwrap(),
                },
            ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

fn server_config() -> ServerConfig<
    ServerChoices,
    Parts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
> {
    let tokens = AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap();
    ServerConfig::new(
        ServerStarts,
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        list![v1_config!(ServerChoices)],
        tokens,
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    )
    .unwrap()
}

fn client_config() -> ClientConfig<ClientChoices, Parts, ClientStarts, ClientTokens, ContinueOnRetry>
{
    ClientConfig::new(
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
        list![v1_config!(ClientChoices)],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap()
}

// ==== running ====

/// Runs `test` on a current-thread runtime whose time is paused, with a local
/// set for the endpoints' drivers.
pub fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

/// `future`, which must be ready within [`DEADLINE`] of the paused clock.
pub async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

/// What an application on one side of a connection is told to do.
enum Command {
    /// Opens a stream, sends `request` on it and gives what the other side
    /// answers.
    Ask {
        request: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>,
    },
    /// Closes the connection with the application error `code`.
    Close(u32),
}

/// How a connection ended on one side, as far as the tests tell the endings
/// apart: the variants that `sakuya`'s reason for closing has, by what each
/// is, not by how it prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    /// The side's idle timer ran out.
    IdleTimeout,
    /// The other side closed the connection, its application with this
    /// error code.
    PeerApplication(u64),
    /// This side's application closed the connection with this error code.
    LocalApplication(u64),
    /// Any other ending, as the library prints it: for the message of a
    /// failed assertion, not for comparing.
    Other(String),
}

/// What a connection's reason for closing is, in the terms of [`Closed`].
fn closed_as<E, H, R>(reason: &CloseReason<LocalCloseCause<E, H, AppClose, R>>) -> Closed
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
        CloseReason::Local(cause) => match &**cause {
            LocalCloseCause::Application(AppClose(code)) => {
                Closed::LocalApplication(u64::from(*code))
            }
            other => Closed::Other(format!("{other:?}")),
        },
        other => Closed::Other(format!("{other:?}")),
    }
}

/// One side of a connection, as the tests use it: an application that
/// answers every stream the other side opens with the request prefixed by
/// [`ANSWER_PREFIX`], and asks on streams of its own when told.
///
/// The application's tasks run on the local set. They end when the
/// connection does, or, for the one that takes commands, when the side is
/// dropped.
pub struct Side {
    commands: tokio::sync::mpsc::UnboundedSender<Command>,
    closed: tokio::sync::watch::Receiver<Option<Closed>>,
}

/// What an application puts before the request it answers.
pub const ANSWER_PREFIX: &[u8] = b"echo:";

impl Side {
    /// Asks on a new stream; the answer comes when it comes.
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
            .expect("the application takes commands");
        answer
    }

    /// Asks on a new stream and waits for the answer for up to `deadline` of
    /// the paused clock; `None` when none came.
    pub async fn ask_for(
        &self,
        request: &[u8],
        deadline: Duration,
    ) -> Option<Result<Vec<u8>, String>> {
        match tokio::time::timeout(deadline, self.ask_later(request)).await {
            Ok(answer) => Some(answer.expect("the application answers")),
            Err(_) => None,
        }
    }

    /// Asks on a new stream and waits for the answer within [`DEADLINE`].
    pub async fn ask(&self, request: &[u8]) -> Vec<u8> {
        self.ask_for(request, DEADLINE)
            .await
            .unwrap_or_else(|| panic!("an answer within {DEADLINE:?}"))
            .expect("the stream is answered")
    }

    /// Closes the connection with the application error `code`.
    pub fn close(&self, code: u32) {
        self.commands
            .send(Command::Close(code))
            .expect("the application takes commands");
    }

    /// How the connection ended on this side, once it has.
    pub fn closed(&self) -> Option<Closed> {
        self.closed.borrow().clone()
    }

    /// How the connection ends on this side, waiting up to `deadline` of the
    /// paused clock.
    pub async fn closed_within(&self, deadline: Duration) -> Option<Closed> {
        let mut closed = self.closed.clone();
        tokio::time::timeout(deadline, closed.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?
            .clone()
    }
}

/// The two sides of a connection that completed its handshake.
pub struct Connection {
    pub client: Side,
    pub server: Side,
    #[expect(dead_code, reason = "kept so that the connection's drivers are owned")]
    drivers: Vec<tokio::task::JoinHandle<()>>,
}

/// Reads a stream to its end.
macro_rules! read_all {
    ($reader:expr) => {{
        let mut all = Vec::new();
        loop {
            match $reader
                .read_chunk_unpin(NonZeroUsize::new(64).unwrap())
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

/// Starts the application of one side, on its connection handle and
/// established layer.
macro_rules! spawn_side {
    ($handle:expr, $layer:expr) => {{
        let handle = Rc::new($handle);
        let layer = Rc::new($layer);
        let (commands, mut inbox) = tokio::sync::mpsc::unbounded_channel::<Command>();
        let (closed_sender, closed) = tokio::sync::watch::channel(None::<Closed>);
        {
            let handle = Rc::clone(&handle);
            tokio::task::spawn_local(async move {
                let reason = handle.closed().await;
                closed_sender.send_replace(Some(closed_as(&reason)));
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
                        let mut answer = ANSWER_PREFIX.to_vec();
                        answer.extend_from_slice(&request);
                        if writer
                            .write_all_unpin(Bytes::from(answer), ())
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
                                    .write_all_unpin(Bytes::from(request), ())
                                    .await
                                    .map_err(|e| format!("{e:?}"))?;
                                writer.close().map_err(|e| format!("{e:?}"))?;
                                read_all!(reader)
                            }
                            .await;
                            let _ = reply.send(answer);
                        });
                    }
                    Command::Close(code) => handle.close(AppClose(code)),
                }
            }
        });
        Side { commands, closed }
    }};
}

type ServerEndpoint = Endpoint<InMemory, Server, NoClient>;
type ClientEndpoint = Endpoint<InMemory, NoServer, Client>;

/// The server endpoint and the client endpoint, each on a socket of the
/// network, with the tasks that drive them.
pub struct Endpoints {
    server: ServerEndpoint,
    incoming: IncomingStream<InMemory, Server>,
    client: ClientEndpoint,
    client_handle: BindingHandle<TestLinkBinding, InMemory, Client>,
    drivers: Vec<tokio::task::JoinHandle<()>>,
}

impl Endpoints {
    /// A server endpoint on `server_binding`, which accepts links, and a
    /// client endpoint on `client_binding`, which connects.
    pub fn start(server_binding: TestLinkBinding, client_binding: TestLinkBinding) -> Self {
        let (server, server_reflow) =
            ServerEndpoint::new(endpoint_config(server_config(), ())).unwrap();
        let (_, server_driver) = server
            .add_accepting_binding(server_binding, BindingDeclarations::default())
            .unwrap();
        let incoming = server.incoming();
        let (client, client_reflow) =
            ClientEndpoint::new(endpoint_config((), client_config())).unwrap();
        let (client_handle, client_driver) = client
            .add_connect_only_binding(client_binding, BindingDeclarations::default())
            .unwrap();
        Self {
            server,
            incoming,
            client,
            client_handle,
            drivers: vec![
                tokio::task::spawn_local(server_reflow),
                spawn_binding_driver(server_driver),
                tokio::task::spawn_local(client_reflow),
                spawn_binding_driver(client_driver),
            ],
        }
    }

    /// The client connects to `peer`, the server accepts, and the handshake
    /// of both completes.
    pub async fn connect(&mut self, peer: SocketAddr) -> Connection {
        let outgoing = within(
            "the client takes a link",
            self.client_handle
                .connect(peer, ServerTarget::from_host_name("example.com").unwrap()),
        )
        .await
        .unwrap();
        let client = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_handle = ConnectionHandle::new(client.clone());
        let client_driver = tokio::task::spawn_local(async move {
            let _ = SharedConnectionDriver::new(client).await;
        });

        let Some(Incoming::Terminable(half)) = within(
            "an incoming connection",
            poll_fn(|cx| Pin::new(&mut self.incoming).poll_next(cx)),
        )
        .await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        let server = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_handle = ConnectionHandle::new(server.clone());
        let server_driver = tokio::task::spawn_local(async move {
            let _ = SharedConnectionDriver::new(server).await;
        });

        within(
            "the client's handshake completes",
            client_handle.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        within(
            "the server's handshake completes",
            server_handle.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");
        let client_layer = client_handle
            .established()
            .await
            .expect("the client's handshake completed");
        let server_layer = server_handle
            .established()
            .await
            .expect("the server's handshake completed");
        Connection {
            client: spawn_side!(client_handle, client_layer),
            server: spawn_side!(server_handle, server_layer),
            drivers: vec![client_driver, server_driver],
        }
    }

    /// Closes both endpoints and waits for their drivers.
    pub async fn shut_down(self) {
        let Self {
            server,
            incoming,
            client,
            client_handle,
            drivers,
        } = self;
        drop((incoming, client_handle));
        server.close();
        client.close();
        for driver in drivers {
            within("an endpoint driver ends", driver).await.unwrap();
        }
    }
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
