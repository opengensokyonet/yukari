//! One binding for both connections. The traversal composition does not
//! advertise address discovery, even when the provider uses the same host.

use kasen_handshake::{client::ServerTarget, clock::SystemClock};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::Random as _;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
use sakuya_connection::v1::{self, retry::ContinueOnRetry};
use sakuya_connection_address_discovery::{self as qad, AddressDiscoveryConnectionArgs};
use sakuya_connection_multipath::{self as mp, MultipathChoices, MultipathConnectionArgs};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{AeadAddressTokens, AeadNewTokenIssuer},
    choices::EndpointChoices,
    client_token::BoundedAddressTokenStore,
    config::{
        ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig, ServerConnectionConfig,
        ServerCryptoReceiveCapacities,
    },
    issuer::generator::{ConnectionIdLimits, DeduplicatingConnectionIdGenerator},
    part::PassThroughPart,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, ClientConnectionChoices, ConnectingClient, ServerConnectionChoices},
    synchronization::RefCellEndpointSynchronization,
};
use sakuya_link::LinkBinding;
use sakuya_var_int::VarInt;
use sakuya_wire_address_discovery::AddressDiscovery;
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    transport_parameters::{TransportParameters, integer::MaxIdleTimeout},
};
use std::{
    hash::RandomState,
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};
use yukari_connection::path_limit::CeilingPathLimitPolicy;
use yukari_test_support::{
    composition::{
        AppClose, aead_tokens, multipath_args, standard_client_yukari, standard_entity_yukari,
        thresholds,
    },
    host,
};

#[cfg(not(test))]
pub(super) type Binding = sakuya_udp_tokio::UdpBinding<TokioClock>;
#[cfg(test)]
pub(super) type Binding = yukari_memory_network::SocketLinkBinding<TokioClock>;
pub(super) type SocketLink = <Binding as LinkBinding>::Link;
pub(crate) struct Network;
type EndpointSync = RefCellEndpointSynchronization<RandomState>;
impl EndpointChoices for Network {
    type Links = Sum![SocketLink];
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = DeduplicatingConnectionIdGenerator<RandomIds>;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = EndpointSync;
}

#[derive(Clone)]
pub(crate) struct RandomIds;
impl ConnectionIdGenerator for RandomIds {
    type Config = Self;
    fn new(_: &Self) -> Self {
        Self
    }
    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        // The generator trait is infallible. A broken OS RNG is fatal.
        let id: [u8; 8] = AwsLcBackend.random().expect("system random bytes");
        let reset = AwsLcBackend.random().expect("system random bytes");
        (
            NonEmptyCid::try_from(&id[..]).expect("eight-byte CID"),
            StatelessResetToken::new(reset),
        )
    }
    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}
fn config() -> EndpointConfig<Network> {
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: DeduplicatingConnectionIdGenerator::new(
            RandomIds,
            ConnectionIdLimits {
                total: NonZeroUsize::new(1024).unwrap(),
                attempts: NonZeroUsize::new(4).unwrap(),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}
pub(super) fn listen() -> host::Listening<Network> {
    host::server(
        config(),
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
        Duration::from_secs(5),
    )
}
pub(super) fn client() -> sakuya_endpoint_v1::endpoint::Endpoint<Network> {
    host::client(config())
}

pub(crate) struct ClientHost;
pub(crate) struct ServerHost;
sakuya_test_support::handshake_types!(ClientHost, client host::ClientHandshake);
sakuya_test_support::handshake_types!(ServerHost, server host::ServerHandshake);
macro_rules! host_choices {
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
host_choices!(ClientHost);
host_choices!(ServerHost);
impl MultipathChoices for ClientHost {}
impl MultipathChoices for ServerHost {
    type PathLimitPolicy = CeilingPathLimitPolicy;
}

type ClientTokens = BoundedAddressTokenStore<ServerTarget, EndpointSync>;
pub(super) type Tokens = AeadAddressTokens<AwsLcBackend>;
pub(super) type ClientChoices =
    ClientConnectionChoices<Network, ClientHost, ClientTokens, ContinueOnRetry>;
pub(super) type ServerChoices =
    ServerConnectionChoices<Network, ServerHost, AeadNewTokenIssuer<AwsLcBackend>>;
type QadParts = List![v1::Part, qad::Part];
pub(super) type QadEndpoint = List![v1::Part, PassThroughPart<qad::Part>];
pub(super) type Parts = List![v1::Part, mp::Part, yukari_connection::Part];
pub(super) type Traversal = List![
    v1::Part,
    PassThroughPart<mp::Part>,
    PassThroughPart<yukari_connection::Part>
];

pub(crate) struct ProviderComposition;
pub(crate) struct ReceiverComposition;
pub(crate) struct ClientComposition;
pub(crate) struct EntityComposition;
sakuya_connection::composition!(impl for ProviderComposition: server ServerChoices, [v1::Part, qad::Part]);
sakuya_connection::composition!(impl for ReceiverComposition: client ClientChoices, [v1::Part, qad::Part]);
sakuya_connection::composition!(impl for ClientComposition: client ClientChoices, [v1::Part, mp::Part, yukari_connection::Part]);
sakuya_connection::composition!(impl for EntityComposition: server ServerChoices, [v1::Part, mp::Part, yukari_connection::Part]);
pub(super) type Provider = AcceptingServer<ProviderComposition, QadEndpoint, Tokens>;
pub(super) type Receiver =
    ConnectingClient<ReceiverComposition, QadEndpoint, ClientTokens, ContinueOnRetry>;
pub(super) type Entity = AcceptingServer<EntityComposition, Traversal, Tokens>;
pub(super) type Client =
    ConnectingClient<ClientComposition, Traversal, ClientTokens, ContinueOnRetry>;

fn transport<T, P>() -> sakuya_endpoint_v1::v1::ConnectionConfig<T, P>
where
    T: v1::Choices + v1::common_choices::V1Choices,
    P: sakuya_connection::protocol::ProtocolList,
    sakuya_endpoint_v1::v1::ConnectionConfig<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(60_000)));
    sakuya_endpoint_v1::v1::ConnectionConfig {
        transport_parameters: parameters.known,
        ..Default::default()
    }
}
const CLIENT_CRYPTO: ClientCryptoReceiveCapacities = ClientCryptoReceiveCapacities {
    initial: 16 * 1024 + 4,
    handshake: 64 * 1024 + 4,
    one_rtt: 16 * 1024 + 4,
};
const SERVER_CRYPTO: ServerCryptoReceiveCapacities = ServerCryptoReceiveCapacities {
    initial: 16 * 1024 + 4,
    handshake: 4096,
};
pub(super) fn provider_config(provide: bool) -> ServerConnectionConfig<ServerChoices, QadEndpoint> {
    ServerConnectionConfig::new(
        SERVER_CRYPTO,
        thresholds(),
        list![
            transport::<ServerChoices, QadParts>(),
            AddressDiscoveryConnectionArgs {
                participation: provide.then_some(AddressDiscovery::Provides)
            }
        ],
    )
    .expect("fixed provider configuration")
}
pub(super) fn receiver_config()
-> ClientConfig<ClientChoices, QadEndpoint, ClientTokens, ContinueOnRetry> {
    ClientConfig::new(
        CLIENT_CRYPTO,
        thresholds(),
        list![
            transport::<ClientChoices, QadParts>(),
            AddressDiscoveryConnectionArgs {
                participation: Some(AddressDiscovery::Receives)
            }
        ],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .expect("fixed discovery configuration")
}
pub(super) fn entity_config() -> ServerConnectionConfig<ServerChoices, Traversal> {
    ServerConnectionConfig::new(
        SERVER_CRYPTO,
        thresholds(),
        list![
            transport::<ServerChoices, Parts>(),
            MultipathConnectionArgs {
                budget: multipath_args(true).budget,
                policy: CeilingPathLimitPolicy
            },
            standard_entity_yukari()
        ],
    )
    .expect("fixed entity configuration")
}
pub(super) fn client_config()
-> ClientConfig<ClientChoices, Traversal, ClientTokens, ContinueOnRetry> {
    ClientConfig::new(
        CLIENT_CRYPTO,
        thresholds(),
        list![
            transport::<ClientChoices, Parts>(),
            multipath_args(true),
            standard_client_yukari(4)
        ],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .expect("fixed traversal configuration")
}
