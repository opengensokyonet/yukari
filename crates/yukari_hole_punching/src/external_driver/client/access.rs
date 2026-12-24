//! Access to the client side of a shared connection.

use nitori_driver::{
    driver::Lend,
    need::{Cap, Clock, Pos, Ref, SequentialNeeds},
    nitori_hetero::List,
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{Choices, ClientSide, CloseCauseOf, close::CloseReasonRecord},
};
use sakuya_connection_multipath::{
    MultipathChoices, Part as MultipathPart,
    application::PathAccess,
    paths::{ClaimPathPosition, PathAdmissions},
};
use sakuya_link::Link;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use yukari_connection::{
    Part,
    capabilities::{
        BeginPairAndProbeError, LocalSocketAddr, PairedPath, YukariClientCap, YukariClientCapNeeds,
        YukariClientPairCap, YukariClientPairCapNeeds, YukariClientPairGuard, YukariClientPosition,
    },
};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

pub(super) type ChoicesOf<S> =
    <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
pub(super) type ProtocolOf<S> =
    <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
pub(super) type DriverOf<S> =
    <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

/// Monotonic clock type of shared connection `S`.
pub type ClockOf<S> = <ChoicesOf<S> as ConnectionChoices>::Clock;

/// Link type of shared connection `S`.
pub type LinkOf<S> = <ChoicesOf<S> as ConnectionChoices>::Link;

/// Needs borrowed per external client orchestrator poll.
#[doc(hidden)]
pub type ClientCheckNeeds<T, P> = SequentialNeeds<
    List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Cap<YukariClientCap<T, P>>,
    ],
>;

type Head<Q> = <Q as Pos>::Head;
type Tail<Q> = <Q as Pos>::Tail;
type Inner<Q> = <Q as Pos>::Inner;

pub(super) type ClientGuardPos<Q, T, P> =
    Inner<Head<Tail<Inner<<Q as Lend<kind::Connection<T, P>, ClientCheckNeeds<T, P>>>::Position>>>>;
pub(super) type ClientPairPos<Q, T, P> =
    Inner<<Q as Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>>::Position>;

/// Hides nested [`Pos`] bounds of [`YukariClientCap`] and
/// [`YukariClientPairCap`] behind a blanket impl so callers only require
/// [`YukariClientAccess`].
#[doc(hidden)]
pub trait YukariClientOperations<T, P>:
    Lend<
        kind::Connection<T, P>,
        ClientCheckNeeds<T, P>,
        Position: Pos<Inner: Pos<Tail: Pos<Head: Pos<Inner: YukariClientPosition<T, P>>>>>,
    > + Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>
    + Lend<kind::Connection<T, P>, Clock<<T as ConnectionChoices>::Clock>>
where
    T: Choices<
            Side: ClientSide,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + FindPartRetained<MultipathPart, T, P>
        + 'static,
{
    fn begin_pair_and_track(
        guard: YukariClientPairGuard<'_, T, P, ClientPairPos<Self, T, P>>,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> Result<PairedPath<InstantOf<T>>, BeginPairAndProbeError<CloseCauseOf<T, P>>>;
}

impl<Q, T, P> YukariClientOperations<T, P> for Q
where
    T: Choices<
            Side: ClientSide,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + FindPartRetained<MultipathPart, T, P>
        + 'static,
    Q: Lend<kind::Connection<T, P>, ClientCheckNeeds<T, P>>
        + Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>
        + Lend<kind::Connection<T, P>, Clock<<T as ConnectionChoices>::Clock>>,
    ClientGuardPos<Q, T, P>: YukariClientPosition<T, P>,
    ClientPairPos<Q, T, P>: Pos<Inner: Pos<Tail: Pos<Head: Pos<Inner: ClaimPathPosition<T, P>>>>>,
    YukariClientCapNeeds<T, P>: Sized,
    YukariClientPairCapNeeds<T, P>: Sized,
{
    fn begin_pair_and_track(
        guard: YukariClientPairGuard<'_, T, P, ClientPairPos<Self, T, P>>,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> Result<PairedPath<InstantOf<T>>, BeginPairAndProbeError<CloseCauseOf<T, P>>> {
        guard.begin_pair_and_track(link, addresses, reachability, generation)
    }
}

/// Composition access bound required by [`drive_client_orchestrator`](super::drive_client_orchestrator).
///
/// Automatically implemented for every client composition containing
/// `v1::Part`, `sakuya_connection_multipath::Part`, and
/// [`yukari_connection::Part`].
pub trait YukariClientAccess:
    PathAccess<
        Choices: Choices<
            Side: ClientSide,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
        >,
        Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
                      + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + FindPartRetained<Part, Self::Choices, Self::Protocol>
                      + FindPartRetained<MultipathPart, Self::Choices, Self::Protocol>
                      + 'static,
        Driver: YukariClientOperations<Self::Choices, Self::Protocol>,
    >
{
}

impl<C> YukariClientAccess for C where
    C: PathAccess<
            Choices: Choices<
                Side: ClientSide,
                Host: MultipathChoices,
                Clock: 'static,
                Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
            >,
            Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
                          + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + FindPartRetained<Part, Self::Choices, Self::Protocol>
                          + FindPartRetained<MultipathPart, Self::Choices, Self::Protocol>
                          + 'static,
            Driver: YukariClientOperations<Self::Choices, Self::Protocol>,
        >
{
}
