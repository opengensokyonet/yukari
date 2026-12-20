//! Connection-node call driving client-side Yukari orchestration.

use core::{future::poll_fn, marker::PhantomData, task::Poll};
use std::collections::{BTreeMap, BTreeSet};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds},
    need::{
        At, Cap, Clock, Defer, Keyed, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds,
        Under,
    },
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat, sum::Sum};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart, LogicalPathAdmissions},
    role::{ActiveLinkPath, LinkPathInitialRole},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf,
        amplification::AddressValidation,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        driver_declarations::PacketNumbers,
        link::LinkClone,
        migration::rules::{ConnectionMigrationOf, LinkPathMigrationOf},
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    paths::{PathAdmissions, PathControlPending, State as PathState, claim::OpenPathError},
    preparation::PathTableOf,
};
use sakuya_link::Link;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::role::Role;
use yukari_address::network_change::LocalNetworkChanges;

use crate::{
    capabilities::BeginPairAndProbeError,
    driver_state::YukariStateOf,
    local_addr::LocalSocketAddr,
    negotiation::NegotiationState,
    orchestrator::{ClientOrchestrator, ClientOrchestratorAction},
    orchestrator_bridge::{
        WaitOutcome, await_with_close_watch, collect_external_addresses,
        commit_client_pair_started_prechecked, deduplicate_socket_addrs, step_client_orchestrator,
        validate_and_precheck_client_pair, wait_client_triggers,
    },
    orchestrator_part::{AddressLinkOf, OrchestratorSourcesOf, YukariOrchestratorChoices},
    sending::YukariControlPending,
};

/// Position bounds required by [`run_client_orchestrator`].
#[doc(hidden)]
pub trait ClientOrchestratorCallPosition<T, P>:
    Pos<
    Inner: Pos<
        Tail: Pos<
            Tail: Pos<
                Tail: Pos<
                    Head: Pos<Shape = Keyed<PathId>>,
                    Tail: Pos<
                        Head: Pos<Shape = Keyed<PathId>>,
                        Tail: Pos<Head: Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>>,
                    >,
                >,
            >,
        >,
    >,
>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
}

impl<I, T, P> ClientOrchestratorCallPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
    I: Pos<
        Inner: Pos<
            Tail: Pos<
                Tail: Pos<
                    Tail: Pos<
                        Head: Pos<Shape = Keyed<PathId>>,
                        Tail: Pos<
                            Head: Pos<Shape = Keyed<PathId>>,
                            Tail: Pos<Head: Pos<Shape = Keyed<List![PathId, LinkIdOf<T>]>>>,
                        >,
                    >,
                >,
            >,
        >,
    >,
{
}

enum PairStartOutcome {
    Started,
    QuotaBlocked,
    Blocked,
    Skipped,
    Failed,
    Closed,
}

/// Connection-node call running the client-side [`ClientOrchestrator`].
#[allow(
    clippy::type_complexity,
    reason = "marker carries connection choices and protocol parts"
)]
pub struct ClientOrchestratorCallWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<Q, T, P> CallKind<Q, kind::Connection<T, P>> for ClientOrchestratorCallWithNeeds<T, P>
where
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T: Choices<
            Host: MultipathChoices + YukariOrchestratorChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr + Sum + 'static>,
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
                Ref<OrchestratorSourcesOf<T>>,
                Clock<<T as ConnectionChoices>::Clock>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
            Under<
                DatagramAcceptance,
                List![
                    OwnKey<LinkIdOf<T>>,
                    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                ],
            >,
            Cap<HandshakeConfirmation>,
            Under<DatagramAcceptance, Ref<PacketNumbers>>,
            Under<
                DatagramAcceptance,
                List![
                    Ref<ActiveLinkPath<LinkIdOf<T>>>,
                    Ref<ConnectionMigrationOf<T>>,
                ],
            >,
            Under<DatagramAcceptance, Ref<LinkPathMigrationOf<T>>>,
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<YukariStateOf<T>>,
                Clock<<T as ConnectionChoices>::Clock>,
                Under<
                    DatagramAcceptance,
                    List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>],
                >,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                At<
                    DatagramAcceptance,
                    List![Defer<PathControlPending>, Defer<YukariControlPending>],
                >,
            ],
        ],
    >;
    type Plan = Declared<Self>;
    type Op = RunClientOrchestrator<T, P>;

    fn start(_: &mut ConnectionStartOf<T, P>) -> Self::Op {
        RunClientOrchestrator::new()
    }
}

/// Asynchronous call body executing client-side orchestration, keepalives, and
/// consent timeouts.
#[doc(hidden)]
#[call]
pub async fn run_client_orchestrator<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<
            Host: MultipathChoices + YukariOrchestratorChoices,
            Clock: 'static,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr + Sum + 'static>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    W: CallFamily<
            C = ClientOrchestratorCallWithNeeds<T, P>,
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
                        Ref<OrchestratorSourcesOf<T>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                    ],
                    Under<
                        DatagramAcceptance,
                        List![
                            OwnKey<LinkIdOf<T>>,
                            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                        ],
                    >,
                    Cap<HandshakeConfirmation>,
                    Under<DatagramAcceptance, Ref<PacketNumbers>>,
                    Under<
                        DatagramAcceptance,
                        List![
                            Ref<ActiveLinkPath<LinkIdOf<T>>>,
                            Ref<ConnectionMigrationOf<T>>,
                        ],
                    >,
                    Under<DatagramAcceptance, Ref<LinkPathMigrationOf<T>>>,
                    List![
                        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                        Mut<YukariStateOf<T>>,
                        Clock<<T as ConnectionChoices>::Clock>,
                        Under<
                            DatagramAcceptance,
                            List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>],
                        >,
                        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                        At<
                            DatagramAcceptance,
                            List![Defer<PathControlPending>, Defer<YukariControlPending>],
                        >,
                    ],
                ],
            >,
        >,
    <W as CallFamily>::KP: ClientOrchestratorCallPosition<T, P>,
{
    if <T::Side as CommonSide>::ROLE == Role::Server {
        return;
    }

    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));

    let enabled = poll_fn(|cx| {
        host.with(|mut view| {
            view.needs()
                .reborrow()
                .next(|list_pat![closing, state, _sources, _clock, _requests]| {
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
                .0
        })
    })
    .await;

    if !enabled {
        return;
    }

    let Some((config, network_changes, external_lookup)) = host.with(|mut view| {
        view.needs()
            .reborrow()
            .next(|list_pat![_closing, _state, sources, _clock, _requests]| {
                let args = sources.args();
                // arguments of an entity have no configuration: nothing to
                // orchestrate
                Some((
                    *args.config()?,
                    args.network_changes().clone(),
                    args.external_lookup().clone(),
                ))
            })
            .0
    }) else {
        return;
    };

    let mut orchestrator = ClientOrchestrator::new(config);
    let mut last_network_epoch = network_changes.network_epoch();

    loop {
        let seen_epoch = network_changes.network_epoch();
        let network_changed = seen_epoch != last_network_epoch;
        last_network_epoch = seen_epoch;

        let Some((local_addrs, seen_observer_epoch)) = host.with(|mut view| {
            let ((closed, seen_observer_epoch), next) =
                view.needs()
                    .reborrow()
                    .next(|list_pat![closing, state, _, _, _]| {
                        (
                            closing.is_written() || !state.is_enabled(),
                            state.observer_epoch(),
                        )
                    });
            if closed {
                return None;
            }
            let local_addrs = next
                .next(|entries| {
                    deduplicate_socket_addrs(
                        entries
                            .iter()
                            .filter_map(|(_, list_pat![id, _])| id.local.as_socket_addr()),
                    )
                })
                .0;
            Some((local_addrs, seen_observer_epoch))
        }) else {
            return;
        };

        let collected =
            collect_external_addresses::<AddressLinkOf<T>>(&external_lookup, &local_addrs);

        let actions = host.with(|mut view| {
            let (closed, next) =
                view.needs()
                    .reborrow()
                    .next(|list_pat![closing, state, _, _, _]| {
                        closing.is_written() || !state.is_enabled()
                    });
            if closed {
                return None;
            }
            let next = next.skip().skip().skip();
            let (active_links, next) = next.next(|paths| {
                paths
                    .iter()
                    .filter_map(|(&path_id, list_pat![active, _])| {
                        active.link().cloned().map(|link_id| (path_id, link_id))
                    })
                    .collect::<Vec<_>>()
            });
            let (ack_times, next) = next.next(|migrations| {
                let mut times = BTreeMap::new();
                for (path_id, link_id) in active_links {
                    if let Some(ack_at) = migrations
                        .get(&list![path_id, link_id])
                        .and_then(|m| m.last_new_ack_at())
                    {
                        times.insert(path_id, ack_at);
                    }
                }
                times
            });
            next.next(
                |list_pat![_closing, state, clock, _open, requests, _pending]| {
                    let now = clock.now();
                    if network_changed {
                        orchestrator
                            .on_local_network_change_with(now, |at, by| clock.checked_add(at, by));
                    }
                    let actions = step_client_orchestrator(
                        state,
                        &mut orchestrator,
                        &collected.locals,
                        ack_times,
                        now,
                        |at, by| clock.checked_add(at, by),
                    );
                    for action in &actions {
                        match *action {
                            ClientOrchestratorAction::PingPath { path_id } => {
                                requests.push(NodeRequest::new(
                                    KeyAddress::here(),
                                    ConnectionRequest::PingPath { path: path_id },
                                ));
                            }
                            ClientOrchestratorAction::AbandonPath { path_id, error } => {
                                requests.push(NodeRequest::new(
                                    KeyAddress::here(),
                                    ConnectionRequest::AbandonPath {
                                        path: path_id,
                                        error,
                                    },
                                ));
                            }
                            ClientOrchestratorAction::StartPair { .. } => {}
                        }
                    }
                    Some(actions)
                },
            )
            .0
        });
        let Some(actions) = actions else {
            return;
        };

        for action in actions {
            let ClientOrchestratorAction::StartPair {
                addresses,
                local,
                reachability,
                generation,
            } = action
            else {
                continue;
            };

            enum ConnectInit<F> {
                Closed,
                Unavailable,
                Ready(F),
            }

            let connect_init = host.with(|mut view| {
                let (closed, next) =
                    view.needs()
                        .reborrow()
                        .next(|list_pat![closing, state, _, _, _]| {
                            closing.is_written() || !state.is_enabled()
                        });
                if closed {
                    return ConnectInit::Closed;
                }
                next.next(|entries| {
                    let Some(entry) = entries.iter().find_map(|(_, list_pat![id, entry])| {
                        (id.local.as_socket_addr() == Some(local)).then_some(entry)
                    }) else {
                        return ConnectInit::Unavailable;
                    };
                    // The entity's address becomes a peer of the link's kind,
                    // in the member of the sum that the link's peer is in; a
                    // link that has no way to get a link beside it, or that
                    // cannot take the address, gives none.
                    let connect = <<T::Link as Link>::Peer as Sum>::try_inject_same_alternative(
                        &entry.id().peer,
                        addresses.entity(),
                    )
                    .ok()
                    .and_then(|peer| entry.connect_beside(peer));
                    match connect {
                        Some(connect) => ConnectInit::Ready(connect),
                        None => ConnectInit::Unavailable,
                    }
                })
                .0
            });

            let link = match connect_init {
                ConnectInit::Closed => return,
                ConnectInit::Unavailable => None,
                ConnectInit::Ready(connect_fut) => {
                    let Some(link_result) = await_with_close_watch(connect_fut, |waker| {
                        host.with(|mut view| {
                            view.needs()
                                .reborrow()
                                .next(|list_pat![closing, state, _, _, _]| {
                                    if closing.is_written() || !state.is_enabled() {
                                        return false;
                                    }
                                    state.register_observer_waker(waker);
                                    true
                                })
                                .0
                        })
                    })
                    .await
                    else {
                        return;
                    };
                    link_result.ok()
                }
            };
            let Some(link) = link else {
                let keep_running = host.with(|mut view| {
                    view.needs()
                        .reborrow()
                        .next(|list_pat![closing, state, _sources, clock, _requests]| {
                            if closing.is_written() || !state.is_enabled() {
                                return false;
                            }
                            orchestrator.on_pair_start_failed_with(
                                addresses.entity(),
                                clock.now(),
                                |at, by| clock.checked_add(at, by),
                            );
                            true
                        })
                        .0
                });
                if !keep_running {
                    return;
                }
                continue;
            };

            let outcome = host.with(|mut view| {
                let link_id = link.id().clone();
                let next = view.needs().reborrow().skip().skip();
                let (confirmed, next) = next.next(|confirmed| confirmed);
                let (logical_paths, next) = next.next(|logicals| {
                    logicals
                        .iter()
                        .filter_map(|(&path_id, _)| (path_id != PathId::ZERO).then_some(path_id))
                        .collect::<BTreeSet<_>>()
                });
                let (live_paths, next) = next.next(|paths| {
                    paths
                        .iter()
                        .filter_map(|(&path_id, list_pat![_, migration])| {
                            (logical_paths.contains(&path_id) && !migration.is_abandoned())
                                .then_some(path_id)
                        })
                        .collect::<BTreeSet<_>>()
                });
                let (occupied_paths, next) = next.next(|links| {
                    live_paths
                        .iter()
                        .copied()
                        .filter(|&path_id| links.get(&list![path_id, link_id.clone()]).is_some())
                        .collect::<BTreeSet<_>>()
                });
                next.next(
                    |list_pat![
                        closing,
                        state,
                        clock,
                        mut open_nodes,
                        requests,
                        list_pat![path_pending, yukari_pending]
                    ]| {
                        if closing.is_written() || !state.is_enabled() {
                            return PairStartOutcome::Closed;
                        }
                        let now = clock.now();
                        let Some((_, list_pat![table, admissions])) = open_nodes.iter_mut().next()
                        else {
                            orchestrator.on_pair_start_failed_with(
                                addresses.entity(),
                                now,
                                |at, by| clock.checked_add(at, by),
                            );
                            return PairStartOutcome::Failed;
                        };
                        let all_prepared_safe = table.paths().is_none_or(|paths| {
                            logical_paths.iter().all(|&p| {
                                paths.state(p) != Some(PathState::Prepared)
                                    || (live_paths.contains(&p) && !occupied_paths.contains(&p))
                            })
                        });
                        if !all_prepared_safe {
                            orchestrator.on_pair_start_failed_with(
                                addresses.entity(),
                                now,
                                |at, by| clock.checked_add(at, by),
                            );
                            return PairStartOutcome::Failed;
                        }
                        let prepaid =
                            match validate_and_precheck_client_pair::<_, _, CloseCauseOf<T, P>>(
                                state,
                                link_id.peer.as_socket_addr(),
                                addresses,
                                reachability,
                                generation,
                                now,
                                |at, by| clock.checked_add(at, by),
                            ) {
                                Ok((prepaid, _)) => prepaid,
                                Err(BeginPairAndProbeError::NotEnabled) => {
                                    return PairStartOutcome::Closed;
                                }
                                Err(BeginPairAndProbeError::QuotaExhausted { source }) => {
                                    orchestrator.on_quota_blocked_with(
                                        now,
                                        source.retry_after(),
                                        |at, by| clock.checked_add(at, by),
                                    );
                                    return PairStartOutcome::QuotaBlocked;
                                }
                                Err(
                                    BeginPairAndProbeError::CandidateNotFound { .. }
                                    | BeginPairAndProbeError::CandidateMismatch { .. }
                                    | BeginPairAndProbeError::CandidateWithdrawnBlocked { .. }
                                    | BeginPairAndProbeError::AddressFiltered { .. }
                                    | BeginPairAndProbeError::LinkPeerMismatch { .. }
                                    | BeginPairAndProbeError::ClaimAndAdd { .. },
                                ) => return PairStartOutcome::Skipped,
                            };
                        let mut hinted = false;
                        let claimed =
                            table.claim_next(confirmed, &admissions.paths, || hinted = true);
                        if hinted {
                            path_pending.defer();
                        }
                        let path_id = match claimed {
                            Ok(path_id) => path_id,
                            Err(OpenPathError::Blocked { .. }) => {
                                return PairStartOutcome::Blocked;
                            }
                            Err(OpenPathError::NotNegotiated) => {
                                return PairStartOutcome::Closed;
                            }
                            Err(OpenPathError::ConnectionIdsExhausted) => {
                                orchestrator.on_pair_start_failed_with(
                                    addresses.entity(),
                                    now,
                                    |at, by| clock.checked_add(at, by),
                                );
                                return PairStartOutcome::Failed;
                            }
                        };
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionRequest::AddLinkPath {
                                path: path_id,
                                link: link_id,
                                start: LinkPathStart {
                                    link,
                                    role: LinkPathInitialRole::Candidate {
                                        activate_on_validation: true,
                                    },
                                    peer_switched_local_id: false,
                                    amplification_prepayment: prepaid,
                                    validation: Some(AddressValidation::NotValidated),
                                    peer_address_may_change: true,
                                },
                            },
                        ));
                        commit_client_pair_started_prechecked(
                            state,
                            path_id,
                            addresses,
                            reachability,
                            generation,
                            now,
                            |at, by| clock.checked_add(at, by),
                        );
                        if state.has_pending_control() {
                            yukari_pending.defer();
                        }
                        orchestrator.on_pair_started(path_id, addresses.entity(), now);
                        PairStartOutcome::Started
                    },
                )
                .0
            });

            match outcome {
                PairStartOutcome::Closed => return,
                PairStartOutcome::Blocked => break,
                PairStartOutcome::Started
                | PairStartOutcome::QuotaBlocked
                | PairStartOutcome::Skipped
                | PairStartOutcome::Failed => {}
            }
        }

        let sleep = host.with(|mut view| {
            view.needs()
                .reborrow()
                .next(|list_pat![closing, state, _sources, clock, _requests]| {
                    if closing.is_written() || !state.is_enabled() {
                        return None;
                    }
                    Some(
                        orchestrator
                            .next_deadline_with(|at, by| clock.checked_add(at, by))
                            .map(|deadline| clock.sleep_until(deadline)),
                    )
                })
                .0
        });
        let Some(sleep) = sleep else {
            return;
        };

        let outcome = wait_client_triggers::<AddressLinkOf<T>, _, _, _>(
            &network_changes,
            seen_epoch,
            &external_lookup,
            &collected.versions,
            sleep,
            |waker| {
                host.with(|mut view| {
                    view.needs()
                        .reborrow()
                        .next(|list_pat![closing, state, _, _, _]| {
                            if closing.is_written() || !state.is_enabled() {
                                return Poll::Ready(WaitOutcome::Stop);
                            }
                            if state.has_events() || state.observer_epoch() != seen_observer_epoch {
                                return Poll::Ready(WaitOutcome::Continue);
                            }
                            state.register_observer_waker(waker);
                            Poll::Pending
                        })
                        .0
                })
            },
        )
        .await;

        if outcome == WaitOutcome::Stop {
            return;
        }
    }
}
