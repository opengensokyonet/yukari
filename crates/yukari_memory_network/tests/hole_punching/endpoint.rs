//! In-memory endpoint choices, TLS handshake engines, and QUIC/Yukari
//! configuration helpers for cross-NAT hole-punching tests.

#![allow(dead_code)]

use core::{
    fmt,
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};
use std::{
    hash::RandomState,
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
use nitori_hetero::{list::List, sum::Sum};
use nitori_sync::MutexSynchronization;
use sakuya_connection::v1::{self, retry::ContinueOnRetry};
use sakuya_connection_multipath::{self as mp, MultipathChoices, paths::budget::PathBudget};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer,
    },
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{ClientCryptoReceiveCapacities, EndpointConfig, ServerCryptoReceiveCapacities},
    handshake::{ClientHandshakeConfig, ServerHandshakeConfig},
    part::PassThroughPart,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
};
use sakuya_recovery_v1::loss::LossThresholds;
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
use yukari_address::shared::SharedAddressReader;
use yukari_connection::{
    OrchestratorPart, Part as YukariPart, YukariOrchestratorChoices,
    path_limit::CeilingPathLimitPolicy,
};
use yukari_memory_network::SocketLink;
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use crate::common::TestLinkBinding;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct InMemory;

pub type InMemorySynchronization =
    sakuya_endpoint_v1::synchronization::RefCellEndpointSynchronization<RandomState>;

impl EndpointChoices for InMemory {
    type Links = Sum![SocketLink<TokioClock>];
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

// ---- Host choices ----

macro_rules! impl_v1_host {
    ($host:ty) => {
        impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T>
            for $host
        {
            type ApplicationError = AppClose;
        }
        impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T>
            for $host
        {
        }
    };
}

pub struct BuiltinServerHost;
impl_v1_host!(BuiltinServerHost);
impl MultipathChoices for BuiltinServerHost {
    type PathLimitPolicy = CeilingPathLimitPolicy;
}
impl YukariOrchestratorChoices for BuiltinServerHost {
    type AddressLink = SocketLink<TokioClock>;
    type PublishedCandidateAddresses = SharedAddressReader<SocketLink<TokioClock>>;
}

pub struct BuiltinClientHost;
impl_v1_host!(BuiltinClientHost);
impl MultipathChoices for BuiltinClientHost {}
impl YukariOrchestratorChoices for BuiltinClientHost {
    type AddressLink = SocketLink<TokioClock>;
    type LocalNetworkChanges = SharedAddressReader<SocketLink<TokioClock>>;
    type ExternalAddressLookup = SharedAddressReader<SocketLink<TokioClock>>;
}

pub struct BaseServerHost;
impl_v1_host!(BaseServerHost);
impl MultipathChoices for BaseServerHost {
    type PathLimitPolicy = CeilingPathLimitPolicy;
}

pub struct BaseClientHost;
impl_v1_host!(BaseClientHost);
impl MultipathChoices for BaseClientHost {}

pub type ClientTokens = BoundedAddressTokenStore<ServerTarget, InMemorySynchronization>;

pub type BuiltinServerChoices = ServerConnectionChoices<
    InMemory,
    BuiltinServerHost,
    ServerStarts,
    AeadNewTokenIssuer<AwsLcBackend>,
>;
pub type BuiltinClientChoices = ClientConnectionChoices<
    InMemory,
    BuiltinClientHost,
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

pub type BaseServerChoices = ServerConnectionChoices<
    InMemory,
    BaseServerHost,
    ServerStarts,
    AeadNewTokenIssuer<AwsLcBackend>,
>;
pub type BaseClientChoices =
    ClientConnectionChoices<InMemory, BaseClientHost, ClientStarts, ClientTokens, ContinueOnRetry>;
pub type BaseParts = List![v1::Part, mp::Part, YukariPart];
pub type BaseEndpointParts = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<YukariPart>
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

// ---- Handshakes & configurations ----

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
    pub(super) tickets: Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>>,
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

pub(super) fn v1_config<T, P>() -> sakuya_endpoint_v1::v1::ConnectionConfig<T, P>
where
    T: v1::Choices + v1::common_choices::V1Choices,
    P: sakuya_connection::protocol::ProtocolList,
    sakuya_endpoint_v1::v1::ConnectionConfig<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(
        IDLE_TIMEOUT.as_millis() as u32,
    )));
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(8).unwrap()));
    sakuya_endpoint_v1::v1::ConnectionConfig::<T, P> {
        transport_parameters: parameters.known,
        ..Default::default()
    }
}

pub(super) fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

pub fn max_candidates(limit: u32) -> MaxCandidateAddresses {
    MaxCandidateAddresses::new(VarInt::from_u32(limit)).unwrap()
}

pub(super) fn path_budget(capacity: u64) -> PathBudget {
    PathBudget::new(core::num::NonZeroU64::new(capacity).unwrap(), None).unwrap()
}

pub(super) fn endpoint_config<S, C>(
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

pub(super) fn aead_tokens() -> AeadAddressTokens<AwsLcBackend> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap()
}

pub(super) fn client_tickets()
-> Arc<TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>> {
    Arc::new(TakeOnceTicketMap::new(
        SystemClock,
        Duration::from_secs(86_400),
        4,
    ))
}

pub(super) fn server_crypto_capacities() -> ServerCryptoReceiveCapacities {
    ServerCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 4096,
    }
}

pub(super) fn client_crypto_capacities() -> ClientCryptoReceiveCapacities {
    ClientCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 64 * 1024 + 4,
        one_rtt: 16 * 1024 + 4,
    }
}

pub(super) fn retry_policy() -> LoadStatelessRetryPolicy {
    LoadStatelessRetryPolicy::new(CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap())
}

pub fn target() -> ServerTarget {
    ServerTarget::from_host_name("example.com").unwrap()
}
