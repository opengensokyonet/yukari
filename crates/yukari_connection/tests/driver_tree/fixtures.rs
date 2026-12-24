//! Shared in-memory endpoint, TLS, configuration, and async runtime fixtures
//! for `driver_tree` end-to-end tests.

use core::{
    fmt,
    future::Future,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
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

use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{list::List, sum::Sum};
use sakuya_connection::connection_driver::ConnectionDriver;
use sakuya_connection::v1::{
    self, application_handles::connection::ConnectionHandle, retry::ContinueOnRetry,
};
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

pub const DEADLINE: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct InMemory;

pub type InMemorySynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

// All ordinary fixture bindings use the first slot. The second carries
// the same transport for pairing through a new binding in another slot.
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

#[derive(Clone)]
pub struct CountingConnectionIds(pub Arc<AtomicU64>);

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

pub struct Host;
sakuya_test_support::handshake_types!(Host, server crate::host::ServerHandshake, client crate::host::ClientHandshake);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Host {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Host {}
impl MultipathChoices for Host {}

pub type ServerChoices = ServerConnectionChoices<InMemory, Host, AeadNewTokenIssuer<AwsLcBackend>>;
pub type ClientChoices = ClientConnectionChoices<InMemory, Host, ClientTokens, ContinueOnRetry>;
pub type Parts = List![v1::Part, mp::Part, YukariPart];
pub type EndpointParts = List![
    v1::Part,
    sakuya_endpoint_v1::part::PassThroughPart<mp::Part>,
    sakuya_endpoint_v1::part::PassThroughPart<YukariPart>
];

pub struct ServerComposition;
pub struct ClientComposition;

pub type Server =
    AcceptingServer<ServerComposition, EndpointParts, AeadAddressTokens<AwsLcBackend>>;
pub type ClientTokens = BoundedAddressTokenStore<ServerTarget, InMemorySynchronization>;
pub type Client = ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;

sakuya_connection::composition!(impl for ServerComposition: server ServerChoices, [v1::Part, mp::Part, yukari_connection::Part]);
sakuya_connection::composition!(impl for ClientComposition: client ClientChoices, [v1::Part, mp::Part, yukari_connection::Part]);

macro_rules! v1_config {
    ($t:ty, $p:ty) => {{
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Vec<u8>>::new();
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout::new(
                sakuya_var_int::VarInt::from_u32(
                    $crate::driver_tree::fixtures::IDLE_TIMEOUT.as_millis() as u32,
                ),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxData::new(
                sakuya_var_int::VarInt::from_u32(65_536),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiLocal::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamDataBidiRemote::new(
                sakuya_var_int::VarInt::from_u32(16_384),
            ),
        );
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::InitialMaxStreamsBidi::new(
                sakuya_wire_v1::stream_count::StreamCount::new(8).unwrap(),
            ),
        );
        sakuya_endpoint_v1::v1::ConnectionConfig::<$t, $p> {
            transport_parameters: parameters.known,
            ..Default::default()
        }
    }};
}

pub fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

pub fn multipath_args(enabled: bool) -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: enabled.then(|| PathBudget::new(NonZeroU64::new(4).unwrap(), None).unwrap()),
        policy: OnePathAtATime,
    }
}

pub fn max_candidates(limit: u32) -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::from_u32(limit)).unwrap()
}

pub fn standard_client_yukari(limit: u32) -> YukariArgs {
    YukariArgs::client(
        max_candidates(limit),
        ProbeQuotaConfig::standard(),
        AddressFilterPolicy::default(),
    )
}

pub fn standard_entity_yukari() -> YukariArgs {
    YukariArgs::entity(ProbeQuotaConfig::standard(), AddressFilterPolicy::default())
}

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

pub fn aead_tokens() -> AeadAddressTokens<AwsLcBackend> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap()
}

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

pub type SharedDriver<C> = Rc<RefCell<ConnectionDriver<C>>>;
pub type Handle<C> = ConnectionHandle<SharedDriver<C>>;

pub fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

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
