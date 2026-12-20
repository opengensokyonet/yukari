//! Shared in-memory endpoint, composition, and runtime fixtures for
//! `orchestrators` integration tests.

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

use bytes::Bytes;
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
use nitori_driver::driver::ViewField;
use nitori_hetero::{list::List, sum::Sum};
use nitori_sync::MutexSynchronization;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::Open,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_connection_multipath::{
    self as mp, MultipathChoices, MultipathConnectionArgs,
    paths::{
        State as PathState,
        budget::{OnePathAtATime, PathBudget},
    },
    preparation::PathTableOf,
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::EndpointConfig,
    handshake::{ClientHandshakeConfig, ServerHandshakeConfig},
    part::PassThroughPart,
    retry::LoadStatelessRetryPolicy,
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_test_support::{
    network::{MemoryBinding, MemoryLink},
    pki,
    verify::{TestRootsVerifier, test_roots_verifier},
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken};
use yukari_address::{
    external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges,
    published::PublishedCandidateAddresses,
};
use yukari_connection::{
    NoAddressLink, OrchestratorPart, Part as YukariPart, YukariArgs, YukariOrchestratorChoices,
    policy::AddressFilterPolicy, quota::ProbeQuotaConfig,
};
use yukari_wire::transport_parameter::MaxCandidateAddresses;

pub const DEADLINE: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct InMemory;

pub type InMemorySynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

impl EndpointChoices for InMemory {
    type Links = Sum![MemoryLink<TokioClock>];
    type Bindings = List![MemoryBinding<TokioClock>];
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

pub struct BaseHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for BaseHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for BaseHost {}
impl MultipathChoices for BaseHost {}

pub struct SharedServerHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for SharedServerHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
    for SharedServerHost
{
}
impl MultipathChoices for SharedServerHost {}
impl YukariOrchestratorChoices for SharedServerHost {
    type AddressLink = MemoryLink<TokioClock>;
    type PublishedCandidateAddresses =
        yukari_address::shared::SharedAddressReader<MemoryLink<TokioClock>>;
}

pub struct SharedClientHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for SharedClientHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
    for SharedClientHost
{
}
impl MultipathChoices for SharedClientHost {}
impl YukariOrchestratorChoices for SharedClientHost {
    type AddressLink = MemoryLink<TokioClock>;
    type LocalNetworkChanges = yukari_address::shared::SharedAddressReader<MemoryLink<TokioClock>>;
    type ExternalAddressLookup =
        yukari_address::shared::SharedAddressReader<MemoryLink<TokioClock>>;
}

pub struct StubServerHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for StubServerHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
    for StubServerHost
{
}
impl MultipathChoices for StubServerHost {}

pub struct StubClientHost;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
    for StubClientHost
{
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
    for StubClientHost
{
}
impl MultipathChoices for StubClientHost {}

#[derive(Clone, Default)]
pub struct CountingAddressStub {
    pub network_epoch_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub wait_network_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub observation_version_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub visit_external_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub wait_external_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub published_version_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub visit_published_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub wait_published_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingAddressStub {
    pub fn total_wait_calls(&self) -> usize {
        self.wait_network_calls.load(Ordering::SeqCst)
            + self.wait_external_calls.load(Ordering::SeqCst)
            + self.wait_published_calls.load(Ordering::SeqCst)
    }

    pub fn total_visit_calls(&self) -> usize {
        self.visit_external_calls.load(Ordering::SeqCst)
            + self.visit_published_calls.load(Ordering::SeqCst)
    }

    pub fn assert_untouched(&self) {
        assert_eq!(self.network_epoch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.observation_version_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.published_version_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.total_wait_calls(), 0);
        assert_eq!(self.total_visit_calls(), 0);
    }
}

impl LocalNetworkChanges for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<u64>>;

    fn network_epoch(&self) -> u64 {
        self.network_epoch_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn wait_network_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        self.wait_network_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

impl ExternalAddressLookup<NoAddressLink> for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<u64>>;

    fn observation_version(&self, _local: &SocketAddr) -> u64 {
        self.observation_version_calls
            .fetch_add(1, Ordering::SeqCst);
        0
    }

    fn visit_external_addresses(
        &self,
        _local: &SocketAddr,
        _visit: impl FnMut(&SocketAddr),
    ) -> u64 {
        self.visit_external_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn wait_external_change<'a>(
        &'a self,
        _local: &'a SocketAddr,
        _seen: u64,
    ) -> Self::WaitChange<'a> {
        self.wait_external_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

impl PublishedCandidateAddresses<NoAddressLink> for CountingAddressStub {
    type WaitChange<'a> = core::future::Ready<Option<u64>>;

    fn published_version(&self) -> u64 {
        self.published_version_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn visit_published_candidates(
        &self,
        _visit: impl FnMut(yukari_address::published::CandidateAddressRef<'_, NoAddressLink>),
    ) -> u64 {
        self.visit_published_calls.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn wait_published_change(&self, _seen: u64) -> Self::WaitChange<'_> {
        self.wait_published_calls.fetch_add(1, Ordering::SeqCst);
        core::future::ready(None)
    }
}

impl YukariOrchestratorChoices for StubServerHost {
    type PublishedCandidateAddresses = CountingAddressStub;
}

impl YukariOrchestratorChoices for StubClientHost {
    type LocalNetworkChanges = CountingAddressStub;
    type ExternalAddressLookup = CountingAddressStub;
}

pub type ClientTokens = BoundedAddressTokenStore<ServerTarget, InMemorySynchronization>;

pub type BaseServerChoices =
    ServerConnectionChoices<InMemory, BaseHost, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
pub type BaseClientChoices =
    ClientConnectionChoices<InMemory, BaseHost, ClientStarts, ClientTokens, ContinueOnRetry>;
pub type BaseParts = List![v1::Part, mp::Part, YukariPart];
pub type BaseEndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>,
];

pub struct BaseServerComposition;
pub struct BaseClientComposition;

sakuya_connection::composition!(impl for BaseServerComposition: server BaseServerChoices, [v1::Part, mp::Part, yukari_connection::Part]);
sakuya_connection::composition!(impl for BaseClientComposition: client BaseClientChoices, [v1::Part, mp::Part, yukari_connection::Part]);

pub type BaseServer = AcceptingServer<
    BaseServerComposition,
    BaseEndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;
pub type BaseClient = ConnectingClient<
    BaseClientComposition,
    BaseEndpointParts,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;

pub type BuiltinServerChoices = ServerConnectionChoices<
    InMemory,
    SharedServerHost,
    ServerStarts,
    AeadNewTokenIssuer<AwsLcBackend>,
>;
pub type BuiltinClientChoices = ClientConnectionChoices<
    InMemory,
    SharedClientHost,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;
pub type BuiltinParts = List![v1::Part, mp::Part, YukariPart, OrchestratorPart];
pub type BuiltinEndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>,
    PassThroughPart<OrchestratorPart>,
];

pub struct BuiltinServerComposition;
pub struct BuiltinClientComposition;

sakuya_connection::composition!(impl for BuiltinServerComposition: server BuiltinServerChoices, [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]);
sakuya_connection::composition!(impl for BuiltinClientComposition: client BuiltinClientChoices, [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]);

pub type BuiltinServer = AcceptingServer<
    BuiltinServerComposition,
    BuiltinEndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;
pub type BuiltinClient = ConnectingClient<
    BuiltinClientComposition,
    BuiltinEndpointParts,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;

pub type StubServerChoices = ServerConnectionChoices<
    InMemory,
    StubServerHost,
    ServerStarts,
    AeadNewTokenIssuer<AwsLcBackend>,
>;
pub type StubClientChoices =
    ClientConnectionChoices<InMemory, StubClientHost, ClientStarts, ClientTokens, ContinueOnRetry>;

pub struct StubServerComposition;
pub struct StubClientComposition;

sakuya_connection::composition!(impl for StubServerComposition: server StubServerChoices, [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]);
sakuya_connection::composition!(impl for StubClientComposition: client StubClientChoices, [v1::Part, mp::Part, yukari_connection::Part, yukari_connection::OrchestratorPart]);

pub type StubServer = AcceptingServer<
    StubServerComposition,
    BuiltinEndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;
pub type StubClient = ConnectingClient<
    StubClientComposition,
    BuiltinEndpointParts,
    ClientStarts,
    ClientTokens,
    ContinueOnRetry,
>;

pub type TlsSynchronization = MutexSynchronization;

pub type ServerEngine = ServerHandshake<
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

pub type ClientEngine = ClientHandshake<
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

#[derive(Clone)]
pub struct ClientStarts {
    pub tickets: Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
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

macro_rules! v1_config {
    ($t:ty, $p:ty) => {{
        let mut parameters =
            sakuya_wire_v1::transport_parameters::TransportParameters::<Vec<u8>>::new();
        parameters.set(
            sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout::new(
                sakuya_var_int::VarInt::from_u32(
                    $crate::orchestrators::fixtures::IDLE_TIMEOUT.as_millis() as u32,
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

pub fn endpoint_config<S, C>(
    counter_seed: u64,
    server: S::Config,
    client: C::Config,
) -> EndpointConfig<InMemory, S, C>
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

pub fn path_state<C>(state: &Rc<RefCell<ConnectionDriver<C>>>, path: PathId) -> Option<PathState>
where
    C: sakuya_connection::connection_driver::ConnectionComposition<
            Choices: sakuya_connection::v1::Choices<Host: MultipathChoices>,
        >,
    C::Protocol: sakuya_connection::share::LogicalPathKeys<Key = PathId>,
    C::Driver: nitori_driver::driver::OperationView<Open<C::Choices, C::Protocol>>,
    for<'a> <C::Driver as nitori_driver::driver::OperationView<Open<C::Choices, C::Protocol>>>::View<'a>:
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
