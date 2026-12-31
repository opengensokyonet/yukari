//! Retention, path validation, logical path lifecycle, and deferred close
//! reactions for Yukari.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{
        At, Cap, Clock, Defer, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under,
        View,
    },
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeEnding, NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    kind::{self, ConnectionRequest, PathEntryKey, RetentionStart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf,
        application_handles::connection::ConnectionHandleStateOf,
        close::{
            CloseReasonRecord, LocalCloseCause,
            roles_driver::{CloseDisposition, CloseFromAnyNode},
        },
        close_request::DatagramAcceptance,
        component_events::CloseReasonWritten,
        driver_declarations::PacketNumbers,
        path_validation::{
            AdditionalPathValidationFailed, PathValidationOutcome, ValidationOutcomeReached,
        },
        send::PendingProbePings,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    driver_declarations::LocalAbandonRecord,
    paths::{PathIdStatus, PathTableOf, State as PathState},
};
use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    Part,
    driver_state::{PathAbandonment, YukariStateOf, entity_path_status},
    error::ConnectionError,
    local_addr::LocalSocketAddr,
    pairing::EntityPathStatus,
    sending::YukariControlPending,
};

/// Stores the peer's `PATH_ABANDON` transport error code on a
/// [`kind::Retention<T, P>`] node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionAbandonError(pub TransportErrorCode);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RetentionAbandonError;
}

impl Numbered for RetentionAbandonError {
    type Number = <number::RetentionAbandonError as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Retention<T, P>> for RetentionAbandonError
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        start: &mut RetentionStart<InstantOf<T>>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(start.error)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Retention<T, P>> for RetentionAbandonError
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
}

/// Observes a peer-initiated path abandonment entering retention and updates
/// client pairing state.
pub struct ObserveRetentionAbandon<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Retention<T, P>>> for ObserveRetentionAbandon<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<RetentionAbandonError>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, error, state, clock]: View<'_, Self::Needs, I>, (): ()) {
        state.on_path_abandoned(key.0, error.0, clock.now());
    }
}

/// Observes path validation outcomes to notify client orchestrators when an
/// additional path completes validation.
pub struct ObserveValidationOutcome<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ValidationOutcomeReached> for ObserveValidationOutcome<T, P>
where
    T: Choices<Clock: 'static, Link: Link<Peer: LocalSocketAddr>>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        OwnKey<LinkIdOf<T>>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        list_pat![key, link, state, clock]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        if outcome == PathValidationOutcome::Validated {
            let opaque_link = link.clone().map(|_| (), |_| ());
            let peer_ip = link.peer.as_socket_addr().map(|addr| addr.ip());
            state.on_link_path_validated(key.0, Some(&opaque_link), peer_ip, clock.now());
        }
    }
}

/// Observes irrecoverable additional-path validation failures and updates
/// client pairing state.
pub struct ObserveValidationFailed<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<AdditionalPathValidationFailed> for ObserveValidationFailed<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        list_pat![key, state, clock]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        state.on_path_validation_failed(
            key.0,
            PathAbandonment::ValidationFailed {
                at: clock.now(),
                outcome,
            },
        );
    }
}

/// Wakes entity active-probe tasks when a link path starts so probes for paths
/// that have left `Prepared` cancel without head-of-line blocking.
pub struct ObserveLinkPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for ObserveLinkPathStarted<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(list_pat![key, state]: View<'_, Self::Needs, I>, (): ()) {
        state.on_link_path_started(key.0);
    }
}

/// Observes link path teardown to abandon an opening candidate logical path
/// once its last candidate link path ends without ever validating.
pub struct ObserveLinkPathEnding<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ObserveLinkPathEnding<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        OwnKey<LinkIdOf<T>>,
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<PendingProbePings>]>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![
            close_reason,
            own_link,
            key,
            tables,
            links,
            state,
            clock,
            requests
        ]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        let opaque_link = own_link.clone().map(|_| (), |_| ());
        state.on_link_path_ended(key.0, &opaque_link);
        if close_reason.is_written() {
            return;
        }
        let is_claimed = tables
            .iter()
            .next()
            .and_then(|(_, table)| table.paths())
            .and_then(|paths| paths.state(key.0))
            == Some(PathState::Claimed);
        if !is_claimed {
            return;
        }
        let has_other_links = links.iter().any(|(_, list_pat![id, _])| *id != own_link);
        if has_other_links {
            return;
        }
        if let Some(wakes) = state.on_opening_candidates_exhausted(key.0, clock.now()) {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AbandonPath {
                    path: key.0,
                    error: PATH_UNSTABLE_OR_POOR,
                },
            ));
            drop(wakes);
        }
    }
}

/// Observes logical path startup to flush deferred entity `AbandonPath` and
/// `PAIR_PATH` decisions queued before the path node started, and wakes
/// observers waiting for a prepared path.
pub struct ObserveLogicalPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for ObserveLogicalPathStarted<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Mut<YukariStateOf<T>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![key, tables, clock, state, requests]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        let current_status = tables
            .iter()
            .next()
            .and_then(|(_, table)| table.paths())
            .map_or(EntityPathStatus::UnusedOrPrepared, |paths| {
                entity_path_status(paths, key.0)
            });
        if let Some(error) =
            state.on_logical_path_started(key.0, current_status, clock.now(), |at, by| {
                clock.checked_add(at, by)
            })
        {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AbandonPath { path: key.0, error },
            ));
        }
        state.wake_observers();
    }
}

/// Observes local abandonment startup to stop retransmissions on the client and
/// cancel pending probes on the entity.
pub struct ObserveLocalAbandon<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LocalAbandon<T, P>>> for ObserveLocalAbandon<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<LocalAbandonRecord>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, record, tables, state, clock]: View<'_, Self::Needs, I>, (): ()) {
        let is_live = tables
            .iter()
            .next()
            .and_then(|(_, table)| table.paths())
            .is_some_and(|paths| matches!(paths.target(key.0), PathIdStatus::Live(_)));
        if is_live {
            state.on_local_path_abandoned(key.0, record.error(), clock.now());
        } else if let Some(client) = state.client_mut()
            && !client.pairing.is_abandoned(key.0)
        {
            // Peer-initiated PATH_ABANDON starts an AnswerAbandon before AddRetention:
            // stop PAIR_PATH immediately while preserving tracked_paths so
            // ObserveRetentionAbandon can emit the peer's exact error code.
            client
                .pairing
                .on_path_abandoned(key.0, PATH_UNSTABLE_OR_POOR);
        }
    }
}

/// Observes path entry teardown to reclaim any residual entity pairing/probe
/// state (or client fallback retirement).
pub struct ObservePathEntryEnding<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::PathEntry<T, P>>> for ObservePathEntryEnding<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, state, clock]: View<'_, Self::Needs, I>, (): ()) {
        state.on_path_entry_ended(key.0, clock.now());
    }
}

/// Wakes Yukari observers when a connection link entry starts.
pub struct ObserveLinkEntryStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkEntry<T, P>>> for ObserveLinkEntryStarted<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = Mut<YukariStateOf<T>>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, (): ()) {
        state.wake_observers();
    }
}

/// Wakes Yukari observers when a connection link entry ends.
pub struct ObserveLinkEntryEnding<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkEntry<T, P>>> for ObserveLinkEntryEnding<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![OwnKey<LinkIdOf<T>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(list_pat![link, state]: View<'_, Self::Needs, I>, (): ()) {
        let opaque_link = link.clone().map(|_| (), |_| ());
        state.on_link_entry_ended(&opaque_link);
        state.wake_observers();
    }
}

/// Wakes Yukari observers when a peer destination connection ID becomes
/// available for an additional path.
pub struct ObserveDestinationIdsChanged<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<sakuya_connection::v1::component_events::DestinationConnectionIdsChanged>
    for ObserveDestinationIdsChanged<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(list_pat![key, state]: View<'_, Self::Needs, I>, (): ()) {
        if key.0 != PathId::ZERO {
            state.wake_observers();
        }
    }
}

/// Observes logical path teardown to clean up per-path pairing state.
pub struct ObserveLogicalPathEnding<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LogicalPath<T, P>>> for ObserveLogicalPathEnding<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(list_pat![key, state, clock]: View<'_, Self::Needs, I>, (): ()) {
        state.on_path_retired(key.0, clock.now());
    }
}

/// Wakes Yukari observers and entity probe tasks when the connection begins
/// closing.
pub struct WakeYukariOnClose<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<CloseReasonWritten> for WakeYukariOnClose<T, P>
where
    T: Choices<Clock: 'static>,
    P: 'static,
{
    type Needs = List![
        Mut<YukariStateOf<T>>,
        Clock<<T as ConnectionChoices>::Clock>
    ];

    fn run<I: Pos>(list_pat![state, clock]: View<'_, Self::Needs, I>, (): ()) {
        let at = clock.now();
        state.close_observers(|| Some(at));
    }
}

/// Connection-node actor processing deferred outbound-control wakes,
/// startup local-configuration failures, and `PAIRING_REQUIRED` closes
/// requested from outside the tree.
#[derive(Default, nitori_driver::id::Numbered)]
pub struct YukariCloseActor;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for YukariCloseActor
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for YukariCloseActor
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<YukariStateOf<T>>,
                At<DatagramAcceptance, Defer<YukariControlPending>>,
            ],
            Cap<CloseFromAnyNode<T, P>>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (close_action, next) = steps.next(|list_pat![state, pending]| {
            if state.take_control_pending() {
                pending.defer();
            }
            if state.take_local_config_failed() {
                Some((
                    ConnectionError::Negotiation {
                        source: crate::negotiation::NegotiationError::UnexpectedLocalParameter,
                    },
                    true,
                ))
            } else if state.take_pairing_required_close() {
                Some((ConnectionError::PairingRequired, false))
            } else {
                None
            }
        });
        if let Some((connection_error, end_immediately)) = close_action {
            next.next(|mut closing| {
                let error = PartsError(P::ConnectionErrors::inject(connection_error));
                let cause = LocalCloseCause::Connection(error);
                if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
                    closing.notify_close();
                    if end_immediately {
                        closing.end_connection();
                    } else {
                        closing.begin_closing();
                    }
                }
            });
        }
    }
}

/// Use the connection's deferred notification queue for every Yukari observation.
pub struct AttachObserverDelivery<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for AttachObserverDelivery<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = List![Mut<YukariStateOf<T>>, Ref<ConnectionHandleStateOf<T, P>>];

    fn run<I: Pos>(list_pat![state, handle]: View<'_, Self::Needs, I>, (): ()) {
        state.attach_delivery(handle.deferred_wakes());
    }
}
