//! Minimal rogue protocol part and server harness used in driver-tree tests
//! to emit `max_candidate_addresses` from a server without triggering
//! server-side self-close in `NegotiateYukari`.

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    num::NonZeroU32,
    pin::Pin,
    time::Duration,
};
use std::{cell::RefCell, rc::Rc, sync::Arc};

use bytes::{Buf, Bytes};
use futures_core::Stream;
use kasen_handshake::{client::ticket::TakeOnceTicketMap, clock::SystemClock};
use nitori_bytes::SplitTo;
use nitori_clock_tokio::TokioClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    capability::Contribution, component::Part as DriverPart, driver::Driver, id::Numbered,
    nitori_hetero::List,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    kind,
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    shared::SharedConnectionDriver,
    start::PartStart,
    v1::{
        self, Choices,
        application_handles::connection::ConnectionHandle,
        close::TransportClose,
        events::SharedEventsPart,
        parameters::{
            AcceptedZeroRttParametersPart, LocalParameterResumers, LocalParameterWriters,
            LocalTransportParameters, LocalTransportParametersArgs, PartResumedParametersPolicy,
            PartSlots, RememberedParameterLimits, ResumePartParameters, UseConfiguredParameters,
            WritePartParameters,
        },
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath as mp;
use sakuya_endpoint_v1::{
    address_token::AeadAddressTokens,
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, ServerConfig,
        ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    incoming::Incoming,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    role::{AcceptingServer, NoClient, NoServer},
};
use sakuya_test_support::network::{Impairments, MemoryNetwork};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, PartsError, Sum, Sum0, list};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameFieldsError, FrameKind, FrameSetPart, FrameTypeValues},
    parameters::{
        KeyedParameter, ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersOf,
        ParametersPart,
    },
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use yukari_wire::{
    Part as WirePart, frame::codec::ReadFieldsError, transport_parameter::MaxCandidateAddresses,
};

use super::fixtures::{
    Client, ClientChoices, ClientComposition, ClientStarts, ClientTokens, Handle, InMemory, Parts,
    ServerChoices, ServerStarts, addr, aead_tokens, endpoint_config, max_candidates,
    multipath_args, spawn_binding_driver, standard_client_yukari, target, thresholds, within,
};

type MaxCandErr = <MaxCandidateAddresses as KeyedParameter>::ValueError;

#[derive(Debug)]
pub enum RogueError {
    FrameFields(ReadFieldsError),
    ParamValue(MaxCandErr),
}

impl fmt::Display for RogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameFields(e) => fmt::Display::fmt(e, f),
            Self::ParamValue(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl core::error::Error for RogueError {}

impl TransportClose for RogueError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::FrameFields(e) => e.transport_error_code(),
            Self::ParamValue(_) => TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::FrameFields(e) => Some(e.frame_type()),
            Self::ParamValue(_) => None,
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct RoguePart;

impl<Prev: Protocol> ProtocolStep<Prev> for RoguePart {
    type Output = Prev;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RogueYukariArgs(pub Option<MaxCandidateAddresses>);

impl<T, P> PartStart<T, P> for RoguePart {
    type Input = RogueYukariArgs;
    type Start = ();
    type RootStart = ();
    type DriverArgs = RogueYukariArgs;
}

impl<T, P> PartKeeps<T, P> for RoguePart {
    type Remains = ();
}

impl<T, P, Q: nitori_driver::call::Composition> RetainPart<T, P, Q> for RoguePart {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl SharedEventsPart for RoguePart {
    type SharedEvent = !;
}

impl<L> ConnectionErrorPart<L> for RoguePart {
    type ConnectionError = RogueError;
}

impl<L> FrameFieldsErrorPart<L> for RoguePart {
    fn fields_error(source: ReadFieldsError) -> RogueError {
        RogueError::FrameFields(source)
    }
}

impl<L> TransportParameterValueErrorPart<Sum![MaxCandErr], L> for RoguePart {
    fn value_error(_: VarInt, source: PartsError<Sum![MaxCandErr]>) -> RogueError {
        RogueError::ParamValue(source.0.extract())
    }
}

impl ParametersPart<TransportParameterSpace> for RoguePart {
    type Parameters = <WirePart as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl ParameterOffset<TransportParameterSpace, MaxCandidateAddresses> for RoguePart {
    type Offset = ParameterOffsetOf<WirePart, TransportParameterSpace, MaxCandidateAddresses>;
    type LocalIndex =
        ParameterLocalIndexOf<WirePart, TransportParameterSpace, MaxCandidateAddresses>;
}

impl LocalTransportParametersArgs<RoguePart> for RogueYukariArgs {
    type ResumedParametersPolicy = UseConfiguredParameters;

    fn configured(&self) -> PartSlots<RoguePart> {
        list![self.0]
    }

    fn resumed_parameters_policy(&self) -> UseConfiguredParameters {
        UseConfiguredParameters
    }
}

impl RememberedParameterLimits for RoguePart {
    fn limits_kept(_: &PartSlots<Self>, _: &PartSlots<Self>) -> bool {
        true
    }
}

impl<L, S: Lookup<Option<MaxCandidateAddresses>, J>, J> AcceptedZeroRttParametersPart<L, S, (J,)>
    for RoguePart
{
    fn check_accepted(_: &S, _: &S) -> Result<(), RogueError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmptyFrameKind {}

impl FrameKind for EmptyFrameKind {
    fn can_appear_in(self, _: EncryptionLevel) -> bool {
        match self {}
    }

    fn is_ack_eliciting(self) -> bool {
        match self {}
    }

    fn counts_in_flight(self) -> bool {
        match self {}
    }

    fn is_probing(self) -> bool {
        match self {}
    }

    fn receivable_by(self, _: Role) -> bool {
        match self {}
    }
}

impl FrameSetPart for RoguePart {
    type Run<D> = Sum0;
    type Kind = EmptyFrameKind;
    type TypeValue = Sum0;
    type FieldsError = ReadFieldsError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(value: Sum0) -> EmptyFrameKind {
        match value {}
    }

    fn run_kind<D>(frame: &Sum0) -> EmptyFrameKind {
        match *frame {}
    }

    fn read_run<S: Buf + SplitTo>(_: &mut S, value: Sum0) -> Result<Sum0, ReadFieldsError> {
        match value {}
    }
}

impl SendIntentPart for RoguePart {
    type SendIntents = Sum0;
    type FrameSources = nitori_hetero::list::List0;

    fn intent_item(intent: &Self::SendIntents) -> FrameSourceItemsOf<'_, Self> {
        match *intent {}
    }
}

impl<K: PacketKind> FrameSourcePart<K> for RoguePart {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'_, Self>> {
        match *intent {}
    }
}

pub struct RogueDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for RogueDriverPart<T, P> {
    type Number = <RoguePart as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for RogueDriverPart<T, P>
    where
        T: Choices,
        P: sakuya_connection::share::LogicalPathKeys
            + sakuya_connection::start::PartStarts<T, P>
            + sakuya_connection::part::FirstParameterPosition<crate::driver_tree::rogue_part::RoguePart>
            + ParametersOf<TransportParameterSpace>
            + 'static,
    {
        type Args = RogueYukariArgs;
        type Contributions = List![
            Contribution<LocalParameterWriters, WritePartParameters<crate::driver_tree::rogue_part::RoguePart>>,
            Contribution<LocalParameterResumers, ResumePartParameters<crate::driver_tree::rogue_part::RoguePart, UseConfiguredParameters>>,
        ];
        constructors [
            kind::Open<T, P>: [
                One<LocalTransportParameters<crate::driver_tree::rogue_part::RoguePart>>,
            ],
            kind::Handshake<T, P>: [
                One<PartResumedParametersPolicy<crate::driver_tree::rogue_part::RoguePart, UseConfiguredParameters>>,
            ],
        ];
    }
}

pub mod decls {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_tree::rogue_part::RogueDriverPart;
}

#[macro_export]
macro_rules! __rogue_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_tree::rogue_part::decls::*;
        } [RogueDriverPart<Choices, Protocol>] [empty] []] }
    };
}

pub use crate::__rogue_part_entry as RoguePart;

pub type RogueEndpointParts = List![
    v1::Part,
    sakuya_endpoint_v1::part::PassThroughPart<mp::Part>,
    sakuya_endpoint_v1::part::PassThroughPart<self::RoguePart>
];

pub struct RogueServerComposition;

pub type RogueServer = AcceptingServer<
    RogueServerComposition,
    RogueEndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;

sakuya_connection::composition!(impl for RogueServerComposition: server ServerChoices, [v1::Part, mp::Part, crate::driver_tree::rogue_part::RoguePart]);

pub async fn connect_rogue_server_with_param(
    advertised_limit: u32,
) -> (
    Handle<RogueServerComposition>,
    Handle<ClientComposition>,
    impl Future<Output = ()>,
) {
    type RogueParts = List![v1::Part, mp::Part, self::RoguePart];

    let server_addr = addr("198.51.100.1:443");
    let client_addr = addr("192.0.2.1:50000");
    let net = MemoryNetwork::new(TokioClock, 2, server_addr, Impairments::default());

    let server_cfg = ServerConfig::new(
        ServerStarts,
        ServerCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 4096,
        },
        thresholds(),
        list![
            v1_config!(ServerChoices, RogueParts),
            multipath_args(true),
            RogueYukariArgs(Some(max_candidates(advertised_limit))),
        ],
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    )
    .unwrap();
    let (server_endpoint, server_reflow) = Endpoint::<InMemory, RogueServer, NoClient>::new(
        endpoint_config(0x5e5e_1000_0000_0000, server_cfg, ()),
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
            multipath_args(true),
            standard_client_yukari(8),
        ],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap();
    let (client_endpoint, client_reflow) = Endpoint::<InMemory, NoServer, Client>::new(
        endpoint_config(0xc11e_1000_0000_0000, (), client_cfg),
    )
    .unwrap();
    let (client_handle, client_binding_driver) = client_endpoint
        .add_connect_only_binding(net.bind(client_addr), BindingDeclarations::default())
        .unwrap();

    let mut tasks = vec![
        tokio::task::spawn_local(server_reflow),
        spawn_binding_driver(server_binding_driver),
        tokio::task::spawn_local(client_reflow),
        spawn_binding_driver(client_binding_driver),
    ];

    let outgoing = within(
        "client takes link to rogue server",
        client_handle.connect(server_addr, target()),
    )
    .await
    .unwrap();
    let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
    let client_conn = ConnectionHandle::new(client_state.clone());
    let client_driver = tokio::task::spawn_local(async move {
        let _ = SharedConnectionDriver::new(client_state).await;
    });
    tasks.push(client_driver);

    let Some(Incoming::Terminable(half)) = within(
        "incoming connection on rogue server",
        poll_fn(|cx| Pin::new(&mut incoming).poll_next(cx)),
    )
    .await
    else {
        panic!("rogue server stopped accepting");
    };
    let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
    let server_conn = ConnectionHandle::new(server_state.clone());
    let server_driver = tokio::task::spawn_local(async move {
        let _ = SharedConnectionDriver::new(server_state).await;
    });
    tasks.push(server_driver);

    let cleanup = async move {
        drop((incoming, client_handle));
        server_endpoint.close();
        client_endpoint.close();
        for task in tasks {
            within("rogue driver task ended", task).await.unwrap();
        }
    };
    (server_conn, client_conn, cleanup)
}
