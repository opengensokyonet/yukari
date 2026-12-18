//! Handshake parameter negotiation driver reactions for Yukari.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    need::{Cap, Clock, Defer, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Deferred, NodeStarted, Reaction, ReactionPoint},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    kind,
    part::FirstParameterPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        close::{
            LocalCloseCause,
            roles_driver::{CloseDisposition, CloseFromAnyNode},
        },
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        parameters::{LocalTransportParameters, PeerTransportParameters},
    },
};
use sakuya_connection_multipath::{MultipathChoices, paths::PathTableOf};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup, PartsError};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use yukari_wire::transport_parameter::MaxCandidateAddresses;

use crate::{
    Part,
    driver_state::YukariStateOf,
    error::ConnectionError,
    negotiation::{NegotiationError, NegotiationInput, negotiate},
};

fn close_with_negotiation_error<T, P>(
    mut closing: impl CloseDisposition<T, P>,
    source: NegotiationError,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    let error = PartsError(P::ConnectionErrors::inject(ConnectionError::Negotiation {
        source,
    }));
    let cause = LocalCloseCause::Connection(error);
    if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
        closing.notify_close();
        closing.begin_closing();
    }
}

/// Validates at `Open` startup that a server has not been misconfigured with a
/// local `max_candidate_addresses` transport parameter, stripping it before any
/// parameter can be serialized on the wire and closing with `INTERNAL_ERROR`.
pub struct ValidateLocalYukariOffer<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Open<T, P>>> for ValidateLocalYukariOffer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<YukariStateOf<T>>,
                Mut<LocalTransportParameters<yukari_connection::Part>>,
            ],
            Cap<CloseFromAnyNode<T, P>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let (invalid, next) = steps.next(|list_pat![state, local]| {
            if <T::Side as CommonSide>::ROLE == Role::Server
                && local.configured().is_some_and(|slots| slots.0.is_some())
            {
                *local = LocalTransportParameters::Configured(sakuya_wire::parts::list![None]);
                state.fail_local_configuration();
                true
            } else {
                false
            }
        });
        if invalid {
            next.next(|closing| {
                close_with_negotiation_error::<T, P>(
                    closing,
                    NegotiationError::UnexpectedLocalParameter,
                );
            });
        }
    }
}

/// Deferred reaction point scheduled when local parameters, peer parameters, or
/// handshake confirmation advance, ensuring multipath negotiation settles first.
#[derive(nitori_driver::id::Numbered)]
pub struct YukariNegotiationCheck;

impl ReactionPoint for YukariNegotiationCheck {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// Schedules [`YukariNegotiationCheck`] from immediate handshake parameter or
/// confirmation reaction points `E`.
pub struct ScheduleYukariNegotiation<E>(PhantomData<fn() -> E>);

#[nitori_driver::export_needs(export)]
impl<E> Reaction<E> for ScheduleYukariNegotiation<E>
where
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = Defer<YukariNegotiationCheck>;

    fn run<I: Pos>(pending: View<'_, Self::Needs, I>, (): ()) {
        pending.defer();
    }
}

/// Evaluates Yukari negotiation once multipath status, local sent parameters,
/// and peer known parameters have all settled.
pub struct NegotiateYukari<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<YukariNegotiationCheck> for NegotiateYukari<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + FirstParameterPosition<Part>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<MaxCandidateAddresses>, <P as FirstParameterPosition<Part>>::Index> + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<YukariStateOf<T>>,
                Under<
                    DatagramAcceptance,
                    List![
                        Ref<PathTableOf<T>>,
                        Ref<LocalTransportParameters<yukari_connection::Part>>,
                        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                    ],
                >,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Cap<CloseFromAnyNode<T, P>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let (outcome, next) = steps.next(|list_pat![state, open, clock]| {
            if !state.is_negotiating() {
                if state.is_enabled() {
                    state.wake_observers();
                }
                return None;
            }
            let (_, list_pat![path_table, local, peer]) = open.iter().next()?;
            if !path_table.is_negotiated() && !path_table.is_single_path() {
                return None;
            }
            let sent = local.sent()?;
            let known = peer.known()?;
            let peer_param = *Lookup::<
                Option<MaxCandidateAddresses>,
                <P as FirstParameterPosition<Part>>::Index,
            >::get(known);
            let input = NegotiationInput {
                role: <T::Side as CommonSide>::ROLE,
                multipath_negotiated: path_table.is_negotiated(),
                local_max_candidate_addresses: sent.0,
                peer_max_candidate_addresses: peer_param,
            };
            match negotiate(input) {
                Ok(negotiated) => {
                    state.finish_negotiation(
                        <T::Side as CommonSide>::ROLE,
                        negotiated,
                        clock.now(),
                    );
                    None
                }
                Err(source) => Some(source),
            }
        });

        if let Some(source) = outcome {
            next.next(|closing| close_with_negotiation_error::<T, P>(closing, source));
        }
    }
}
