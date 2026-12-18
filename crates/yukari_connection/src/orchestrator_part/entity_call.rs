//! Connection-node call driving entity-side candidate address publishing.

use core::{future::poll_fn, marker::PhantomData, task::Poll};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    need::{At, Defer, Mut, Ref},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, close::CloseReasonRecord, close_request::DatagramAcceptance,
        common_choices::CommonSide,
    },
};
use sakuya_connection_multipath::{MultipathChoices, paths::PathAdmissions};
use sakuya_link::Link;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;

use crate::{
    driver_state::{LocalOf, YukariStateOf},
    local_addr::FromSocketAddr,
    negotiation::NegotiationState,
    orchestrator_bridge::{
        WaitOutcome, collect_published_candidates, sync_entity_desired, wait_entity_triggers,
    },
    orchestrator_part::{AddressLinkOf, OrchestratorSourcesOf, YukariOrchestratorChoices},
    sending::YukariControlPending,
};

/// Connection-node call synchronizing the entity's [`PublishTable`](crate::publish_table::PublishTable)
/// with [`PublishedCandidateAddresses`](yukari_address::published::PublishedCandidateAddresses).
#[allow(
    clippy::type_complexity,
    reason = "marker carries connection choices and protocol parts"
)]
pub struct EntityPublisherCallWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<Q, T, P> CallKind<Q, kind::Connection<T, P>> for EntityPublisherCallWithNeeds<T, P>
where
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T: Choices<
            Host: MultipathChoices + YukariOrchestratorChoices,
            Clock: 'static,
            Link: Link<Local: FromSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    type Needs = List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Mut<YukariStateOf<T>>,
        Ref<OrchestratorSourcesOf<T>>,
        At<DatagramAcceptance, Defer<YukariControlPending>>,
    ];
    type Plan = Declared<Self>;
    type Op = RunEntityPublisher<T, P>;

    fn start(_: &mut ConnectionStartOf<T, P>) -> Self::Op {
        RunEntityPublisher::new()
    }
}

/// Asynchronous call body synchronizing entity published candidate addresses.
#[doc(hidden)]
#[call]
pub async fn run_entity_publisher<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<
            Host: MultipathChoices + YukariOrchestratorChoices,
            Clock: 'static,
            Link: Link<Local: FromSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    W: CallFamily<
            C = EntityPublisherCallWithNeeds<T, P>,
            K = kind::Connection<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = List![
                        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                        Mut<YukariStateOf<T>>,
                        Ref<OrchestratorSourcesOf<T>>,
                        At<DatagramAcceptance, Defer<YukariControlPending>>,
                    ],
        >,
{
    if <T::Side as CommonSide>::ROLE == Role::Client {
        return;
    }

    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));

    let enabled = poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![closing, state, _sources, _pending] = view.needs();
            if closing.is_written() {
                return Poll::Ready(false);
            }
            match state.negotiation_state() {
                Some(NegotiationState::Enabled { .. }) => Poll::Ready(true),
                Some(NegotiationState::Disabled) => Poll::Ready(false),
                None => {
                    state.register_observer_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
    })
    .await;

    if !enabled {
        return;
    }

    let published = host.with(|mut view| {
        let list_pat![_closing, _state, sources, _pending] = view.needs();
        sources.args().published_addresses().clone()
    });

    loop {
        let (desired, version) =
            collect_published_candidates::<AddressLinkOf<T>, LocalOf<T>>(&published);
        let seen_observer_epoch = host.with(|mut view| {
            let list_pat![closing, state, _sources, pending] = view.needs();
            if closing.is_written() {
                return None;
            }
            let seen_observer_epoch = state.observer_epoch();
            let Ok(control_pending) = sync_entity_desired(state, &desired) else {
                return None;
            };
            if control_pending {
                pending.defer();
            }
            Some(seen_observer_epoch)
        });
        let Some(seen_observer_epoch) = seen_observer_epoch else {
            return;
        };

        let outcome = wait_entity_triggers::<AddressLinkOf<T>, _>(&published, version, |waker| {
            host.with(|mut view| {
                let list_pat![closing, state, _sources, _pending] = view.needs();
                if closing.is_written() || !state.is_enabled() {
                    return Poll::Ready(WaitOutcome::Stop);
                }
                if state.observer_epoch() != seen_observer_epoch {
                    return Poll::Ready(WaitOutcome::Continue);
                }
                state.register_observer_waker(waker);
                Poll::Pending
            })
        })
        .await;

        if outcome == WaitOutcome::Stop {
            return;
        }
    }
}
