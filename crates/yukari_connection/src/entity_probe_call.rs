//! Entity-side asynchronous active probe driver call.

use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::pin,
    task::Poll,
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    need::{Keyed, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat, sum::Sum};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart, LogicalPathAdmissions},
    role::LinkPathInitialRole,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, amplification::AddressValidation, close::CloseReasonRecord,
        close_request::DatagramAcceptance, common_choices::CommonSide,
        driver_declarations::PacketNumbers, link::LinkClone,
        migration::rules::ConnectionMigrationOf, send::PendingProbePings,
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    paths::{PathAdmissions, State as PathState},
    preparation::PathTableOf,
};
use sakuya_link::Link;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;

use crate::{driver_state::YukariStateOf, local_addr::LocalSocketAddr};

/// Connection-node call driving entity-side active probes requested by
/// incoming `PAIR_PATH` frames.
#[allow(
    clippy::type_complexity,
    reason = "marker carries connection choices and protocol parts"
)]
pub struct EntityActiveProbeCallWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<Q, T, P> CallKind<Q, kind::Connection<T, P>> for EntityActiveProbeCallWithNeeds<T, P>
where
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T: Choices<
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: Sum + 'static>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<YukariStateOf<T>>,
            ],
            Under<
                DatagramAcceptance,
                List![
                    OwnKey<LinkIdOf<T>>,
                    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                ],
            >,
            Under<DatagramAcceptance, Ref<PacketNumbers>>,
            Under<DatagramAcceptance, Ref<ConnectionMigrationOf<T>>>,
            Under<DatagramAcceptance, Ref<PendingProbePings>>,
            Under<
                DatagramAcceptance,
                List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>],
            >,
            List![
                Mut<YukariStateOf<T>>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
        ],
    >;
    type Plan = Declared<Self>;
    type Op = RunEntityActiveProbe<T, P>;

    fn start(_: &mut ConnectionStartOf<T, P>) -> Self::Op {
        RunEntityActiveProbe::new()
    }
}

/// Asynchronous call body executing queued entity-side active probes.
#[doc(hidden)]
#[call]
pub async fn run_entity_active_probe<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: Sum + 'static>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    W: CallFamily<
            C = EntityActiveProbeCallWithNeeds<T, P>,
            K = kind::Connection<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = SequentialNeeds<
                List![
                    List![
                        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                        Mut<YukariStateOf<T>>,
                    ],
                    Under<
                        DatagramAcceptance,
                        List![
                            OwnKey<LinkIdOf<T>>,
                            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                        ],
                    >,
                    Under<DatagramAcceptance, Ref<PacketNumbers>>,
                    Under<DatagramAcceptance, Ref<ConnectionMigrationOf<T>>>,
                    Under<DatagramAcceptance, Ref<PendingProbePings>>,
                    Under<
                        DatagramAcceptance,
                        List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>],
                    >,
                    List![
                        Mut<YukariStateOf<T>>,
                        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                    ],
                ],
            >,
        >,
    <<<W as CallFamily>::KP as Pos>::Inner as Pos>::Tail: Pos<
        Tail: Pos<
            Head: Pos<Shape = Keyed<PathId>>,
            Tail: Pos<
                Head: Pos<Shape = Keyed<PathId>>,
                Tail: Pos<Head: Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>>,
            >,
        >,
    >,
{
    if <T::Side as CommonSide>::ROLE == Role::Client {
        return;
    }

    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));

    loop {
        let next_probe = poll_fn(|cx| {
            host.with(|mut view| {
                view.needs()
                    .reborrow()
                    .next(|list_pat![closing, state]| {
                        if closing.is_written() {
                            state.clear_probe_waker();
                            return Poll::Ready(None);
                        }
                        if let Some(probe) = state.pop_pending_probe() {
                            state.clear_probe_waker();
                            Poll::Ready(Some(probe))
                        } else {
                            state.set_probe_waker(cx.waker());
                            Poll::Pending
                        }
                    })
                    .0
            })
        })
        .await;

        let Some(probe) = next_probe else {
            return;
        };

        enum ConnectInit<F> {
            Closed,
            Cancelled,
            Ready(F),
        }

        let connect_init = host.with(|mut view| {
            let (abort, next) = view.needs().reborrow().next(|list_pat![closing, state]| {
                if closing.is_written() {
                    Some(ConnectInit::Closed)
                } else if !state.is_entity_probe_still_relevant(probe.path_id) {
                    Some(ConnectInit::Cancelled)
                } else {
                    None
                }
            });
            if let Some(early) = abort {
                return early;
            }
            next.next(|entries| {
                let Some(beside) = entries.iter().find_map(|(_, list_pat![id, entry])| {
                    (id.local == probe.local
                        || matches!(
                            (id.local.as_socket_addr(), probe.local.as_socket_addr()),
                            (Some(a), Some(b)) if a == b
                        ))
                    .then_some(entry)
                }) else {
                    return ConnectInit::Cancelled;
                };
                // The client's address becomes a peer of the link's kind, in
                // the member of the sum that the link's peer is in; a link
                // that has no way to get a link beside it, or that cannot
                // take the address, gives none, and the probe is dropped as
                // when the link could not be got.
                let connect = <<T::Link as Link>::Peer as Sum>::try_inject_same_alternative(
                    &beside.id().peer,
                    probe.client,
                )
                .ok()
                .and_then(|peer| beside.connect_beside(peer));
                match connect {
                    Some(connect) => ConnectInit::Ready(connect),
                    None => ConnectInit::Cancelled,
                }
            })
            .0
        });

        let connect_fut = match connect_init {
            ConnectInit::Closed => return,
            ConnectInit::Cancelled => continue,
            ConnectInit::Ready(fut) => fut,
        };

        enum ConnectPoll<T> {
            Closed,
            Cancelled,
            Finished(T),
        }

        let mut connect_fut = pin!(connect_fut);
        let result = poll_fn(|cx| {
            let status = host.with(|mut view| {
                let (early, next) = view.needs().reborrow().next(|list_pat![closing, state]| {
                    if closing.is_written() {
                        state.clear_probe_waker();
                        Some(ConnectPoll::Closed)
                    } else if !state.is_entity_probe_still_relevant(probe.path_id) {
                        state.clear_probe_waker();
                        Some(ConnectPoll::Cancelled)
                    } else {
                        state.set_probe_waker(cx.waker());
                        None
                    }
                });
                if let Some(done) = early {
                    return Some(done);
                }
                let (has_logical, next) = next
                    .skip()
                    .next(|logicals| logicals.get(&probe.path_id).is_some());
                if !has_logical {
                    return Some(ConnectPoll::Cancelled);
                }
                let (side_live, next) = next.next(|sides| {
                    sides
                        .get(&probe.path_id)
                        .is_some_and(|migration| !migration.is_abandoned())
                });
                if !side_live {
                    return Some(ConnectPoll::Cancelled);
                }
                let still_prepared = next
                    .skip()
                    .next(|open_nodes| {
                        open_nodes
                            .iter()
                            .next()
                            .and_then(|(_, list_pat![table, _])| table.paths())
                            .and_then(|paths| paths.state(probe.path_id))
                            == Some(PathState::Prepared)
                    })
                    .0;
                if !still_prepared {
                    return Some(ConnectPoll::Cancelled);
                }
                None
            });
            if let Some(done) = status {
                if matches!(done, ConnectPoll::Cancelled) {
                    host.with(|mut view| {
                        view.needs()
                            .reborrow()
                            .next(|list_pat![_, state]| state.clear_probe_waker());
                    });
                }
                return Poll::Ready(done);
            }
            let polled = connect_fut.as_mut().poll(cx);
            if polled.is_ready() {
                host.with(|mut view| {
                    view.needs()
                        .reborrow()
                        .next(|list_pat![_, state]| state.clear_probe_waker());
                });
            }
            polled.map(ConnectPoll::Finished)
        })
        .await;

        match result {
            ConnectPoll::Closed => return,
            ConnectPoll::Cancelled | ConnectPoll::Finished(Err(_)) => continue,
            ConnectPoll::Finished(Ok(link)) => {
                host.with(|mut view| {
                    let link_id = link.id().clone();
                    let (abort, next) =
                        view.needs().reborrow().next(|list_pat![closing, state]| {
                            closing.is_written()
                                || !state.is_entity_probe_still_relevant(probe.path_id)
                        });
                    if abort {
                        return;
                    }
                    let (has_logical, next) = next
                        .skip()
                        .next(|logicals| logicals.get(&probe.path_id).is_some());
                    if !has_logical {
                        return;
                    }
                    let (side_live, next) = next.next(|sides| {
                        sides
                            .get(&probe.path_id)
                            .is_some_and(|migration| !migration.is_abandoned())
                    });
                    if !side_live {
                        return;
                    }
                    let (occupied, next) = next
                        .next(|links| links.get(&list![probe.path_id, link_id.clone()]).is_some());
                    if occupied {
                        return;
                    }
                    let (claimed, next) = next.next(|mut open_nodes| {
                        let Some((_, list_pat![table, admissions])) = open_nodes.iter_mut().next()
                        else {
                            return false;
                        };
                        table.claim(probe.path_id, &admissions.paths).is_ok()
                    });
                    if !claimed {
                        return;
                    }
                    next.next(|list_pat![state, requests]| {
                        state.record_entity_active_probe_started(probe.path_id);
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionRequest::AddLinkPath {
                                path: probe.path_id,
                                link: link_id,
                                start: LinkPathStart {
                                    link,
                                    role: LinkPathInitialRole::Candidate {
                                        activate_on_validation: true,
                                    },
                                    peer_switched_local_id: false,
                                    amplification_prepayment: probe.prepayment.bytes(),
                                    validation: Some(AddressValidation::NotValidated),
                                    peer_address_may_change: false,
                                },
                            },
                        ));
                    });
                });
            }
        }
    }
}
