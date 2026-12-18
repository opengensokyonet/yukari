//! Driver part declaration and composition entry macro for Yukari.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Contribution,
    component::Part as DriverPart,
    id::Numbered,
    nitori_hetero::List,
    react::{NodeEnding, NodeStarted},
};
use sakuya_connection::{
    connection_driver::FindPartRetained,
    dispatch::FrameReceivers,
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    feedback::FrameFeedback,
    frame_source::driver::FrameWriters,
    kind,
    part::FirstParameterPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{
            CloseReasonWritten, DestinationConnectionIdsChanged, HandshakeConfirmed,
            LocalTransportParametersSent, PeerTransportParametersKnown,
        },
        driver_declarations::WakeLinkPlanners,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            PartResumedParametersPolicy, ResumePartParameters, UseConfiguredParameters,
            WritePartParameters,
        },
        path_validation::{AdditionalPathValidationFailed, ValidationOutcomeReached},
        send::pending_driver::DriverContents,
        socket_link_connector::SocketLinkConnector,
    },
};
use sakuya_connection_multipath::{MultipathChoices, paths::PathAdmissions};
use sakuya_link::Link;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use crate::{
    Part, YukariArgs,
    dispatch::ReceiveYukariFrames,
    driver_state::YukariStateOf,
    entity_probe_call::EntityActiveProbeCallWithNeeds,
    error::ConnectionError,
    feedback::ReturnYukariControl,
    local_addr::LocalSocketAddr,
    negotiation_driver::{
        NegotiateYukari, ScheduleYukariNegotiation, ValidateLocalYukariOffer,
        YukariNegotiationCheck,
    },
    retention_driver::{
        KeepYukariActorWaker, ObserveDestinationIdsChanged, ObserveLinkEntryEnding,
        ObserveLinkEntryStarted, ObserveLinkPathEnding, ObserveLinkPathStarted,
        ObserveLocalAbandon, ObserveLogicalPathEnding, ObserveLogicalPathStarted,
        ObservePathEntryEnding, ObserveRetentionAbandon, ObserveValidationFailed,
        ObserveValidationOutcome, RetentionAbandonError, WakeYukariOnClose, YukariCloseActor,
    },
    sending::{GatherYukariControl, WriteYukariControl, YukariControlPending},
};

/// The Yukari driver part in a connection composition.
pub struct YukariDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for YukariDriverPart<T, P> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for YukariDriverPart<T, P>
    where
        T: Choices<Host: MultipathChoices, Clock: 'static, Link: Link<Local: LocalSocketAddr>>,
        T::SocketLinkConnector: SocketLinkConnector<T::Link>,
        P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
            + PartStarts<T, P>
            + ConnectionErrorsOf
            + ConnectionErrorPosition<Part>
            + FirstParameterPosition<Part>
            + ParametersOf<TransportParameterSpace>
            + FindPartRetained<Part, T, P>
            + 'static,
        TransportParameterSlots<P>:
            Lookup<Option<MaxCandidateAddresses>, <P as FirstParameterPosition<Part>>::Index>
            + 'static,
        P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    {
        type Args = YukariArgs;
        type Contributions = List![
            Contribution<FrameReceivers, ReceiveYukariFrames<T, P>>,
            Contribution<DriverContents, GatherYukariControl<T, P>>,
            Contribution<FrameWriters, WriteYukariControl<T, P>>,
            Contribution<FrameFeedback, ReturnYukariControl<T, P>>,
            Contribution<LocalParameterWriters, WritePartParameters<yukari_connection::Part>>,
            Contribution<LocalParameterResumers, ResumePartParameters<yukari_connection::Part, UseConfiguredParameters>>,
        ];
        components [
            kind::Retention<T, P>: [RetentionAbandonError],
        ];
        constructors [
            kind::Connection<T, P>: [
                One<YukariStateOf<T>>,
                One<YukariCloseActor>,
            ],
            kind::Open<T, P>: [
                One<LocalTransportParameters<yukari_connection::Part>>,
            ],
            kind::Handshake<T, P>: [
                One<PartResumedParametersPolicy<yukari_connection::Part, UseConfiguredParameters>>,
            ],
        ];
        calls [
            kind::Connection<T, P>: [
                EntityActiveProbeCallWithNeeds<T, P>,
            ],
        ];
        reactions [
            kind::Connection<T, P>: [
                NodeStarted<kind::Connection<T, P>> => KeepYukariActorWaker<T, P>,
                LocalTransportParametersSent => ScheduleYukariNegotiation<LocalTransportParametersSent>,
                PeerTransportParametersKnown => ScheduleYukariNegotiation<PeerTransportParametersKnown>,
                HandshakeConfirmed => ScheduleYukariNegotiation<HandshakeConfirmed>,
                YukariNegotiationCheck => NegotiateYukari<T, P>,
                YukariControlPending => WakeLinkPlanners<T, P, YukariControlPending, DatagramAcceptance>,
                CloseReasonWritten => WakeYukariOnClose<T, P>,
            ],
            kind::Open<T, P>: [
                NodeStarted<kind::Open<T, P>> => ValidateLocalYukariOffer<T, P>,
            ],
            kind::LinkEntry<T, P>: [
                NodeStarted<kind::LinkEntry<T, P>> => ObserveLinkEntryStarted<T, P>,
                NodeEnding<kind::LinkEntry<T, P>> => ObserveLinkEntryEnding<T, P>,
            ],
            kind::Retention<T, P>: [
                NodeStarted<kind::Retention<T, P>> => ObserveRetentionAbandon<T, P>,
            ],
            kind::PathEntry<T, P>: [
                DestinationConnectionIdsChanged => ObserveDestinationIdsChanged<T, P>,
                NodeEnding<kind::PathEntry<T, P>> => ObservePathEntryEnding<T, P>,
            ],
            kind::LocalAbandon<T, P>: [
                NodeStarted<kind::LocalAbandon<T, P>> => ObserveLocalAbandon<T, P>,
            ],
            kind::LogicalPath<T, P>: [
                NodeStarted<kind::LogicalPath<T, P>> => ObserveLogicalPathStarted<T, P>,
                NodeEnding<kind::LogicalPath<T, P>> => ObserveLogicalPathEnding<T, P>,
            ],
            kind::LinkPath<T, P>: [
                NodeStarted<kind::LinkPath<T, P>> => ObserveLinkPathStarted<T, P>,
                ValidationOutcomeReached => ObserveValidationOutcome<T, P>,
                AdditionalPathValidationFailed => ObserveValidationFailed<T, P>,
                NodeEnding<kind::LinkPath<T, P>> => ObserveLinkPathEnding<T, P>,
            ],
        ];
    }
}

/// Include the Yukari part and its connection state in `sakuya_connection::composition!`.
#[doc(hidden)]
#[macro_export]
macro_rules! __yukari_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_declarations::*;
        } [YukariDriverPart<Choices, Protocol>]
          [write Mut<YukariStateOf<Choices>>]
          [[RetainedYukariControl<Choices, Protocol>]]] }
    };
}
