//! Endpoint admission and external TLS for the tests.

use std::{cell::RefCell, future::Future, hash::RandomState, rc::Rc, sync::Arc, time::Duration};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{ClientHandshakeConfiguration, ClientHandshakeSettings},
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::AnchorStore,
};
use nitori_crypto::NamedGroup;

use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_sync::MutexSynchronization;
use sakuya_connection::{
    connection_driver::Connection,
    v1::handshake::{HandshakeConnection, Started},
};
use sakuya_endpoint_v1::{
    address_token::{AddressTokens, AeadAddressTokens},
    choices::{EndpointChoices, PeerOf},
    config::EndpointConfig,
    endpoint::Endpoint,
    incoming::registered::ReadyInput,
    quota::ServerQuotas,
    retry::LoadStatelessRetryPolicy,
    unmatched::{
        RoutingConfig,
        admission::{Admission, ServerLoad},
        queue::{QueuedReceiver, queued},
        serving::{InitialService, initial_server, serve_versions},
    },
};
use sakuya_test_support::{
    driving::{self, SharedStart, TestHandshake},
    pki,
    verify::{TestRootsVerifier, test_roots_verifier},
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};

type Tokens = AeadAddressTokens<AwsLcBackend>;

/// Admitted connections whose Initial packet has arrived.
pub type Incoming<E> = mpsc::Receiver<ReadyInput<E, Tokens>>;

/// A listening endpoint and the tasks and queue that serve new connections.
pub struct Listening<E: EndpointChoices>
where
    Tokens: AddressTokens<PeerOf<E>>,
{
    /// The endpoint to attach accepting bindings to.
    pub endpoint: Endpoint<E>,
    /// Connections ready for the test to start.
    pub incoming: Incoming<E>,
    /// The local task running admission, Retry and version negotiation.
    pub service: JoinHandle<()>,
}

/// Starts a server that waits up to `deadline` for each admitted connection's Initial.
pub fn server<E>(
    config: EndpointConfig<E>,
    tokens: Tokens,
    retry: LoadStatelessRetryPolicy,
    deadline: Duration,
) -> Listening<E>
where
    E: EndpointChoices<Unmatched = QueuedReceiver<E>>,
    Tokens: AddressTokens<PeerOf<E>>,
{
    let limits = ServerQuotas::default();
    let queues = queued::<E>(limits.version_negotiation_queue_capacity);
    let endpoint = Endpoint::<E>::new(config, RoutingConfig::default(), queues.receiver).unwrap();
    let InitialService {
        mut server,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, limits.used_new_tokens_capacity),
        retry,
        limits.retry_send_set_capacity,
    );
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        limits.version_negotiation_send_set_capacity,
    );
    let capacity = limits.incoming_queue_capacity;
    let (ready, incoming) = mpsc::channel(capacity.get());
    let receive = async move {
        let mut waits = JoinSet::<(bool, Option<ReadyInput<E, Tokens>>)>::new();
        let mut early = 0_usize;
        loop {
            let waiting = waits.len() + (capacity.get() - ready.capacity());
            tokio::select! {
                biased;
                () = ready.closed() => break,
                Some(finished) = waits.join_next(), if !waits.is_empty() => {
                    let (born_early, result) = finished.unwrap();
                    early -= usize::from(born_early);
                    if let Some(input) = result
                        && ready.send(input).await.is_err()
                    {
                        break;
                    }
                }
                next = server.next(|| ServerLoad { waiting, capacity }) => {
                    let Some(next) = next else { break };
                    let Ok(input) = next else { continue };
                    let born_early = input.facts().born_from_zero_rtt;
                    // A full set must not prevent the next queued Initial
                    // from being offered to an existing 0-RTT registration.
                    if waiting >= capacity.get() || (born_early && early >= limits.zero_rtt_incoming_limit) {
                        continue;
                    }
                    early += usize::from(born_early);
                    waits.spawn_local(async move {
                        let ready = tokio::time::timeout(deadline, input.initial_arrived())
                            .await.ok().and_then(Result::ok);
                        (born_early, ready)
                    });
                }
            }
        }
        waits.shutdown().await;
    };
    let service = tokio::task::spawn_local(async move {
        tokio::join!(receive, replies.run(), versions.replies.run());
    });
    Listening {
        endpoint,
        incoming,
        service,
    }
}

/// Builds a client endpoint with the queue for unmatched packets paused.
pub fn client<E: EndpointChoices<Unmatched = QueuedReceiver<E>>>(
    config: EndpointConfig<E>,
) -> Endpoint<E> {
    let queues = queued::<E>(std::num::NonZeroUsize::MIN);
    queues.control.pause();
    Endpoint::<E>::new(config, RoutingConfig::default(), queues.receiver).unwrap()
}

/// Pairs a started connection with its handshake and shares it with the local driver.
pub fn share<C: HandshakeConnection>(
    started: Started<C>,
    handshake: impl TestHandshake<C>,
) -> SharedStart<Rc<RefCell<Connection<C>>>> {
    driving::share(started, handshake, |connection| {
        Rc::new(RefCell::new(connection))
    })
}

/// Runs a driver on the local task set and discards its result.
pub fn spawn(driver: impl Future + 'static) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let _ = driver.await;
    })
}

// ---- the handshakes ----

/// The tickets a client keeps, each of which can be taken once.
pub type ClientTickets = Arc<TakeOnceTicketMap<SystemClock, MutexSynchronization, RandomState>>;

/// What a server runs its handshakes with.
pub type ServerHandshake = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        SystemClock,
        MutexSynchronization,
        RandomState,
    >,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    SystemClock,
    (),
    (),
    (),
>;

/// What a client runs its handshakes with.
pub type ClientHandshake = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<MutexSynchronization, RandomState>,
    ClientTickets,
    TestRootsVerifier<AwsLcBackend, SystemClock, MutexSynchronization>,
    SystemClock,
    (),
    (),
>;

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// A server for example.com, with a certificate issued by the test root and
/// a table of tickets of its own.
pub fn server_handshake() -> ServerHandshake {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            GroupPreference::KeyShareFirst,
        ),
        tickets: ZeroRttOnceTicketTable::new(
            AwsLcBackend,
            SystemClock,
            2,
            TicketLifetime::new(3600).unwrap(),
            false,
            16,
        ),
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(
            vec![Bytes::from(pki::leaf(2, 1, "example.com"))],
            pki::key(2),
        )
        .unwrap(),
        clock: SystemClock,
        key_log: (),
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    }
}

/// An empty store of tickets.
pub fn client_tickets() -> ClientTickets {
    Arc::new(TakeOnceTicketMap::new(
        SystemClock,
        Duration::from_secs(86_400),
        4,
    ))
}

/// A client of example.com that trusts the test root alone.
pub fn client_handshake(tickets: ClientTickets) -> ClientHandshake {
    let roots = AnchorStore::from_certificates([pki::root(1).as_slice()]).unwrap();
    ClientHandshakeConfiguration {
        backend: AwsLcBackend,
        offering: PreferenceOffering::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        tickets,
        verifier: test_roots_verifier(AwsLcBackend, roots, SystemClock),
        clock: SystemClock,
        key_log: (),
        protocol_configuration: (),
        target: ServerTarget::from_host_name("example.com").unwrap(),
        application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        settings: ClientHandshakeSettings::default(),
    }
}
