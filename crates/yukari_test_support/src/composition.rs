//! A client and a server with the multipath and Yukari parts, and what their
//! tests give them.
//!
//! The limits on time differ between the test targets, so each keeps its own.

use core::{
    fmt,
    future::Future,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use std::{
    hash::RandomState,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{list::List, sum::Sum};
use sakuya_connection::v1::{self, retry::ContinueOnRetry};
use sakuya_connection_multipath::{
    self as mp, MultipathChoices, MultipathConnectionArgs,
    paths::budget::{OnePathAtATime, PathBudget},
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::EndpointConfig,
    part::PassThroughPart,
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_test_support::network::MemoryLink;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken};
use yukari_connection::{
    Part as YukariPart, YukariArgs, policy::AddressFilterPolicy, quota::ProbeQuotaConfig,
};
use yukari_wire::transport_parameter::MaxCandidateAddresses;

/// Endpoint choices with two in-memory link slots and a Tokio clock.
pub struct InMemory;

/// Single-threaded synchronization for the endpoint and its token store.
pub type InMemorySynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

/// The slot of the links that bindings use. The other one carries the same
/// transport, for pairing through a new binding in another slot.
pub type Primary = nitori_hetero::position::In<0>;

impl EndpointChoices for InMemory {
    type Links = Sum![MemoryLink<TokioClock>, MemoryLink<TokioClock>];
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

/// Generates eight-byte connection IDs from a counter shared by all clones.
#[derive(Clone)]
pub struct CountingConnectionIds(
    /// The next ID to issue, encoded in network byte order on the wire.
    pub Arc<AtomicU64>,
);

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

/// An application close sent by a test peer.
#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(
    /// The application error code.
    pub u32,
);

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

/// Handshake, application close and multipath choices shared by both peers.
pub struct Host;
sakuya_test_support::handshake_types!(Host, server crate::host::ServerHandshake, client crate::host::ClientHandshake);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Host {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Host {}
impl MultipathChoices for Host {}

/// Server connection settings with an issuer for address validation tokens.
pub type ServerChoices = ServerConnectionChoices<InMemory, Host, AeadNewTokenIssuer<AwsLcBackend>>;
/// Client connection settings that let the handshake continue after Retry.
pub type ClientChoices = ClientConnectionChoices<InMemory, Host, ClientTokens, ContinueOnRetry>;
/// Connection parts in the order expected by the configuration lists.
pub type Parts = List![v1::Part, mp::Part, YukariPart];
/// Endpoint parts that pass the multipath and Yukari settings to each connection.
pub type EndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>,
];

/// Server implementation of the shared connection parts.
pub struct ServerComposition;
/// Client implementation of the shared connection parts.
pub struct ClientComposition;

/// Accepts test connections and validates address tokens.
pub type Server =
    AcceptingServer<ServerComposition, EndpointParts, AeadAddressTokens<AwsLcBackend>>;
/// Client address token store keyed by server target.
pub type ClientTokens = BoundedAddressTokenStore<ServerTarget, InMemorySynchronization>;
/// Opens test connections using the client's stored address tokens.
pub type Client = ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;

sakuya_connection::composition!(impl for ServerComposition: server ServerChoices, [v1::Part, mp::Part, yukari_connection::Part]);
sakuya_connection::composition!(impl for ClientComposition: client ClientChoices, [v1::Part, mp::Part, yukari_connection::Part]);

/// Recommended loss detection thresholds for a one-millisecond timer granularity.
pub fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

/// Configures one path at a time, with a path budget only when multipath is enabled.
pub fn multipath_args(enabled: bool) -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: enabled.then(|| PathBudget::new(NonZeroU64::new(4).unwrap(), None).unwrap()),
        policy: OnePathAtATime,
    }
}

/// Encodes the candidate address limit as a transport parameter.
pub fn max_candidates(limit: u32) -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::from_u32(limit)).unwrap()
}

/// Client settings with the given candidate limit and standard probe quota.
pub fn standard_client_yukari(limit: u32) -> YukariArgs {
    YukariArgs::client(
        max_candidates(limit),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    )
}

/// Entity settings with the standard probe quota and default address filter.
pub fn standard_entity_yukari() -> YukariArgs {
    YukariArgs::entity(ProbeQuotaConfig::standard(), AddressFilterPolicy::default())
}

/// Configures an in-memory endpoint whose first connection ID is `counter_seed`.
pub fn endpoint_config(counter_seed: u64) -> EndpointConfig<InMemory> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                CountingConnectionIds(Arc::new(AtomicU64::new(counter_seed))),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: NonZeroUsize::new(1024).unwrap(),
                    attempts: NonZeroUsize::new(1).unwrap(),
                },
            ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

/// Creates an address token service with a fresh key for each call.
pub fn aead_tokens() -> AeadAddressTokens<AwsLcBackend> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap()
}

/// Runs a test on a local Tokio task set with time initially paused.
pub fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

/// Parses a socket address, failing the test if the literal is invalid.
pub fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

/// The server name covered by the test certificate for `example.com`.
pub fn target() -> ServerTarget {
    ServerTarget::from_host_name("example.com").unwrap()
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
