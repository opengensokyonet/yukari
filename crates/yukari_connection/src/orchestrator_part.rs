//! Optional built-in connection driver part for Yukari client orchestration
//! and entity candidate publishing.

mod client_call;
mod entity_call;

use core::{future::Pending, marker::PhantomData, net::SocketAddr, time::Duration};

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::Driver,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::list::List0,
};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    connection_driver::{FindPartRetained, PartKeeps, RetainPart, Retained},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, ConnectionErrorsOf},
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    kind,
    part::PartPosition,
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStart, PartStarts},
    v1::{
        Choices, HostOf,
        events::SharedEventsPart,
        parameters::{PartSlots, RememberedParameterLimits},
    },
};
use sakuya_connection_multipath::{MultipathChoices, Part as MultipathPart, paths::PathAdmissions};
use sakuya_link::{Link, LinkId, OutgoingDatagram, ReceivedDatagram, SendAcceptance};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, Sum0};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    transport_parameters::TransportParameterSpace,
};
use yukari_address::{
    external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges,
    published::PublishedCandidateAddresses,
};

use crate::{Part, local_addr::LocalSocketAddr, policy::OrchestratorConfig};

#[nitori_driver::reexport_declarations(CallKind)]
pub use client_call::ClientOrchestratorCallWithNeeds;
#[nitori_driver::reexport_declarations(CallKind)]
pub use entity_call::EntityPublisherCallWithNeeds;

/// Zero-cost uninhabited placeholder [`Link`] for [`YukariOrchestratorChoices`]
/// hosts that leave unused address-source associated types at `()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAddressLink(!);

impl Link for NoAddressLink {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a> = &'a mut [u8];
    type Instant = Duration;
    type RecvError = !;
    type Recv<'a> = Pending<Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>;
    type Ended = Pending<Self::RecvError>;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type Send<'a> = Pending<Result<SendAcceptance<Self::Instant>, Self::SendError>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<Self::Local, Self::Peer> {
        match self.0 {}
    }

    fn may_mark_ecn(&self) -> bool {
        match self.0 {}
    }

    fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
        match self.0 {}
    }

    fn recv(&self) -> Self::Recv<'_> {
        match self.0 {}
    }

    fn ended(&self) -> Self::Ended {
        match self.0 {}
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        match self.0 {}
    }

    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        match self.0 {}
    }
}

/// Host choices selecting the three address-source types used by the optional
/// [`OrchestratorPart`].
///
/// Unused sides default to `()` with [`NoAddressLink`], so a client host only
/// needs to configure [`LocalNetworkChanges`](Self::LocalNetworkChanges) and
/// [`ExternalAddressLookup`](Self::ExternalAddressLookup), while a server host
/// only needs [`PublishedCandidateAddresses`](Self::PublishedCandidateAddresses).
pub trait YukariOrchestratorChoices: 'static {
    /// Link type used to parameterize [`ExternalAddressLookup`](Self::ExternalAddressLookup)
    /// and [`PublishedCandidateAddresses`](Self::PublishedCandidateAddresses).
    type AddressLink: Link<Local = SocketAddr, Peer = SocketAddr> + 'static = NoAddressLink;
    /// Layer 1 local network change source (client side).
    type LocalNetworkChanges: LocalNetworkChanges + Clone + 'static = ();
    /// Layer 2 per-local external address lookup (client side).
    type ExternalAddressLookup: ExternalAddressLookup<Self::AddressLink> + Clone + 'static = ();
    /// Layer 3 entity candidate address publisher source (server side).
    type PublishedCandidateAddresses: PublishedCandidateAddresses<Self::AddressLink>
        + Clone
        + 'static = ();
}

/// Selected [`YukariOrchestratorChoices::AddressLink`] for choices `T`.
pub type AddressLinkOf<T> = <HostOf<T> as YukariOrchestratorChoices>::AddressLink;

/// Selected [`YukariOrchestratorChoices::LocalNetworkChanges`] for choices `T`.
pub type LocalNetworkChangesOf<T> = <HostOf<T> as YukariOrchestratorChoices>::LocalNetworkChanges;

/// Selected [`YukariOrchestratorChoices::ExternalAddressLookup`] for choices `T`.
pub type ExternalAddressLookupOf<T> =
    <HostOf<T> as YukariOrchestratorChoices>::ExternalAddressLookup;

/// Selected [`YukariOrchestratorChoices::PublishedCandidateAddresses`] for choices `T`.
pub type PublishedCandidateAddressesOf<T> =
    <HostOf<T> as YukariOrchestratorChoices>::PublishedCandidateAddresses;

/// Construction arguments for [`OrchestratorPart`], compatible with
/// `sakuya_endpoint_v1::part::PassThroughPart<OrchestratorPart>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YukariOrchestratorArgs<N, E, P> {
    /// The client's timing; an entity has none.
    config: Option<OrchestratorConfig>,
    network_changes: N,
    external_lookup: E,
    published_addresses: P,
}

impl<N, E> YukariOrchestratorArgs<N, E, ()> {
    /// Creates orchestrator arguments for a client connection.
    pub const fn client(
        config: OrchestratorConfig,
        network_changes: N,
        external_lookup: E,
    ) -> Self {
        Self {
            config: Some(config),
            network_changes,
            external_lookup,
            published_addresses: (),
        }
    }
}

impl<P> YukariOrchestratorArgs<(), (), P> {
    /// Creates orchestrator arguments for an entity (server) connection.
    ///
    /// These arguments carry no client timing configuration. If the host's
    /// source types also allow them on a client, that client does not run
    /// the built-in orchestrator.
    pub const fn entity(published_addresses: P) -> Self {
        Self {
            config: None,
            network_changes: (),
            external_lookup: (),
            published_addresses,
        }
    }
}

impl<N, E, P> YukariOrchestratorArgs<N, E, P> {
    /// Returns the client orchestrator configuration; entity arguments have
    /// none.
    pub const fn config(&self) -> Option<&OrchestratorConfig> {
        self.config.as_ref()
    }

    /// Returns the local network change source.
    pub const fn network_changes(&self) -> &N {
        &self.network_changes
    }

    /// Returns the external address lookup source.
    pub const fn external_lookup(&self) -> &E {
        &self.external_lookup
    }

    /// Returns the entity published candidate address source.
    pub const fn published_addresses(&self) -> &P {
        &self.published_addresses
    }
}

/// Optional built-in Yukari orchestrator and publisher connection part.
///
/// Installing this part in `composition!` after [`Part`](crate::Part) runs
/// client-side [`ClientOrchestrator`](crate::orchestrator::ClientOrchestrator)
/// and entity-side [`PublishTable`](crate::publish_table::PublishTable)
/// synchronization automatically inside the connection tree. Omitting it leaves
/// the connection tree free of orchestrator state and calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct OrchestratorPart;

impl<Prev: Protocol> ProtocolStep<Prev> for OrchestratorPart {
    type Output = Prev;
}

impl<T, P> PartStart<T, P> for OrchestratorPart
where
    T: Choices<Host: YukariOrchestratorChoices>,
{
    type Input = YukariOrchestratorArgs<
        LocalNetworkChangesOf<T>,
        ExternalAddressLookupOf<T>,
        PublishedCandidateAddressesOf<T>,
    >;
    type Start = ();
    type RootStart = ();
    type DriverArgs = Self::Input;
}

impl<T, P> PartKeeps<T, P> for OrchestratorPart {
    type Remains = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for OrchestratorPart {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl SharedEventsPart for OrchestratorPart {
    type SharedEvent = !;
}

impl ParametersPart<TransportParameterSpace> for OrchestratorPart {
    type Parameters = List0;
}

impl<K: KeyedParameter<Space = TransportParameterSpace>> ParameterOffset<TransportParameterSpace, K>
    for OrchestratorPart
{
    type Offset = List0;
    type LocalIndex = In<0>;
}

impl RememberedParameterLimits for OrchestratorPart {
    fn limits_kept(_: &PartSlots<Self>, _: &PartSlots<Self>) -> bool {
        true
    }
}

impl FrameSetPart for OrchestratorPart {
    type Run<D> = Sum0;
    type Kind = Sum0;
    type TypeValue = Sum0;
    type FieldsError = Sum0;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(value: Sum0) -> Sum0 {
        match value {}
    }

    fn run_kind<D>(run: &Sum0) -> Sum0 {
        match *run {}
    }

    fn read_run<S: Buf + SplitTo>(_: &mut S, value: Sum0) -> Result<Sum0, Sum0> {
        match value {}
    }
}

impl<L> ConnectionErrorPart<L> for OrchestratorPart {
    type ConnectionError = !;
}

impl<L> FrameFieldsErrorPart<L> for OrchestratorPart {
    fn fields_error(error: Sum0) -> ! {
        match error {}
    }
}

impl SendIntentPart for OrchestratorPart {
    type SendIntents = Sum0;
    type FrameSources = List0;

    fn intent_item(intent: &Sum0) -> Sum0 {
        match *intent {}
    }
}

impl<K: PacketKind> FrameSourcePart<K> for OrchestratorPart {
    fn item(intent: &Sum0) -> Option<FrameSourceItemsOf<'_, Self>> {
        match *intent {}
    }
}

/// Connection-node component holding the cloned orchestrator sources from
/// [`YukariOrchestratorArgs`].
pub struct OrchestratorSources<N, E, P> {
    args: YukariOrchestratorArgs<N, E, P>,
}

/// [`OrchestratorSources`] specialized for choices `T`.
pub type OrchestratorSourcesOf<T> = OrchestratorSources<
    LocalNetworkChangesOf<T>,
    ExternalAddressLookupOf<T>,
    PublishedCandidateAddressesOf<T>,
>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct OrchestratorSources;
}

impl<N, E, P> Numbered for OrchestratorSources<N, E, P> {
    type Number = <number::OrchestratorSources as Numbered>::Number;
}

impl<N, E, P> OrchestratorSources<N, E, P> {
    pub(crate) const fn args(&self) -> &YukariOrchestratorArgs<N, E, P> {
        &self.args
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for OrchestratorSourcesOf<T>
where
    T: Choices<Host: YukariOrchestratorChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<
            L,
            Args = YukariOrchestratorArgs<
                LocalNetworkChangesOf<T>,
                ExternalAddressLookupOf<T>,
                PublishedCandidateAddressesOf<T>,
            >,
        >,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &YukariOrchestratorArgs<
            LocalNetworkChangesOf<T>,
            ExternalAddressLookupOf<T>,
            PublishedCandidateAddressesOf<T>,
        >,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { args: own.clone() }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for OrchestratorSourcesOf<T>
where
    T: Choices<Host: YukariOrchestratorChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<
            L,
            Args = YukariOrchestratorArgs<
                LocalNetworkChangesOf<T>,
                ExternalAddressLookupOf<T>,
                PublishedCandidateAddressesOf<T>,
            >,
        >,
    L: PartList<L>,
{
}

/// The optional Yukari orchestrator driver part in a connection composition.
pub struct YukariOrchestratorDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for YukariOrchestratorDriverPart<T, P> {
    type Number = <OrchestratorPart as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for YukariOrchestratorDriverPart<T, P>
    where
        T: Choices<
            Host: MultipathChoices + YukariOrchestratorChoices,
            Clock: 'static,
            Link: Link<
                Local: LocalSocketAddr + Sum + 'static,
                Peer: LocalSocketAddr + Sum + 'static,
            >,
        >,
        P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + FindPartRetained<Part, T, P>
            + FindPartRetained<MultipathPart, T, P>
            + PartPosition<OrchestratorPart>
            + 'static,
    {
        type Args = YukariOrchestratorArgs<
            LocalNetworkChangesOf<T>,
            ExternalAddressLookupOf<T>,
            PublishedCandidateAddressesOf<T>,
        >;
        type Contributions = List0;
        constructors [
            kind::Connection<T, P>: [
                One<OrchestratorSourcesOf<T>>,
            ],
        ];
        calls [
            kind::Connection<T, P>: [
                ClientOrchestratorCallWithNeeds<T, P>,
                EntityPublisherCallWithNeeds<T, P>,
            ],
        ];
    }
}

/// Include [`OrchestratorPart`] in `sakuya_connection::composition!`.
#[doc(hidden)]
#[macro_export]
macro_rules! __yukari_orchestrator_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::orchestrator_declarations::*;
        } [YukariOrchestratorDriverPart<Choices, Protocol>]
          [empty]
          []] }
    };
}
