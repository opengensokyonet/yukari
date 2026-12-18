//! Retention, path validation, logical path lifecycle, and deferred close
//! reactions for Yukari.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{
        At, Cap, Defer, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under, View,
        WakerOf,
    },
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeEnding, NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{InstantOf, LinkIdOf},
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    kind::{self, ConnectionRequest, PathEntryKey, RetentionStart},
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf,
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
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    Part, driver_state::YukariStateOf, error::ConnectionError, sending::YukariControlPending,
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
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<RetentionAbandonError>,
        Mut<YukariStateOf<T>>,
    ];

    fn run<I: Pos>(list_pat![key, error, state]: View<'_, Self::Needs, I>, (): ()) {
        state.on_path_abandoned(key.0, Some(error.0));
    }
}

/// Observes path validation outcomes to notify client orchestrators when an
/// additional path completes validation.
pub struct ObserveValidationOutcome<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ValidationOutcomeReached> for ObserveValidationOutcome<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(
        list_pat![key, state]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        if outcome == PathValidationOutcome::Validated {
            state.on_path_validated(key.0);
        }
    }
}

/// Observes irrecoverable additional-path validation failures and updates
/// client pairing state.
pub struct ObserveValidationFailed<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<AdditionalPathValidationFailed> for ObserveValidationFailed<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(
        list_pat![key, state]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        state.on_path_validation_failed(key.0, outcome);
    }
}

/// Observes link path teardown to abandon an opening candidate logical path
/// once its last candidate link path ends without ever validating.
pub struct ObserveLinkPathEnding<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ObserveLinkPathEnding<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        OwnKey<LinkIdOf<T>>,
        Ref<PathEntryKey<P>>,
        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
        Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<PendingProbePings>]>,
        Mut<YukariStateOf<T>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![close_reason, own_link, key, sides, links, state, requests]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        if close_reason.is_written() {
            return;
        }
        let has_inactive_send_side = sides
            .iter()
            .next()
            .is_some_and(|(_, active)| active.link().is_none());
        if !has_inactive_send_side {
            return;
        }
        let has_other_links = links.iter().any(|(_, list_pat![id, _])| *id != own_link);
        if has_other_links {
            return;
        }
        if state.on_opening_candidates_exhausted(key.0) {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AbandonPath {
                    path: key.0,
                    error: PATH_UNSTABLE_OR_POOR,
                },
            ));
        }
    }
}

/// Observes logical path startup to flush any deferred entity `AbandonPath`
/// decision queued before the path node started, and wakes client observers
/// waiting for a prepared path.
pub struct ObserveLogicalPathStarted<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for ObserveLogicalPathStarted<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Mut<YukariStateOf<T>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(list_pat![key, state, requests]: View<'_, Self::Needs, I>, (): ()) {
        if let Some(error) = state.on_logical_path_started(key.0) {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AbandonPath { path: key.0, error },
            ));
        }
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
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<YukariStateOf<T>>];

    fn run<I: Pos>(list_pat![key, state]: View<'_, Self::Needs, I>, (): ()) {
        state.on_path_retired(key.0);
    }
}

/// Wakes Yukari observers and entity probe tasks when the connection begins
/// closing.
pub struct WakeYukariOnClose<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<CloseReasonWritten> for WakeYukariOnClose<T, P>
where
    T: Choices,
    P: 'static,
{
    type Needs = Mut<YukariStateOf<T>>;

    fn run<I: Pos>(state: View<'_, Self::Needs, I>, (): ()) {
        state.wake_observers();
        state.wake_probe();
    }
}

/// Connection-node actor processing deferred outbound-control wakes and
/// `PAIRING_REQUIRED` closes requested from outside the tree.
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
        let (should_close, next) = steps.next(|list_pat![state, pending]| {
            if state.take_control_pending() {
                pending.defer();
            }
            state.take_pairing_required_close()
        });
        if should_close {
            next.next(|mut closing| {
                let error = PartsError(P::ConnectionErrors::inject(
                    ConnectionError::PairingRequired,
                ));
                let cause = LocalCloseCause::Connection(error);
                if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
                    closing.notify_close();
                    closing.begin_closing();
                }
            });
        }
    }
}

/// Captures [`WakerOf<YukariCloseActor>`] inside [`YukariState`](crate::driver_state::YukariState)
/// when the connection node starts.
pub struct KeepYukariActorWaker<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for KeepYukariActorWaker<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![Mut<YukariStateOf<T>>, WakerOf<YukariCloseActor>];

    fn run<I: Pos>(list_pat![state, waker]: View<'_, Self::Needs, I>, (): ()) {
        state.set_actor_waker(waker);
    }
}
