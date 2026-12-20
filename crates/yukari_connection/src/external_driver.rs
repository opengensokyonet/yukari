//! Optional external async drivers for Yukari client orchestration and entity
//! candidate publishing over a standard [`ConnectionHandle`].

use core::{
    future::{Future, poll_fn},
    net::SocketAddr,
    ops::ControlFlow,
    pin::{Pin, pin},
    task::{Poll, Waker},
    time::Duration,
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Clock, Pos, Ref, SequentialNeeds},
    nitori_hetero::{List, list_pat},
};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandle},
            entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
        common_choices::{ClientSideTypes, ServerSideTypes},
    },
};
use sakuya_connection_multipath::{
    MultipathChoices, Part as MultipathPart,
    application::{AbandonPaths, PathAccess},
    paths::{ClaimNextAndAddError, ClaimPathPosition, PathAdmissions, claim::OpenPathError},
};
use sakuya_link::Link;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::{
    external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges,
    published::PublishedCandidateAddresses,
};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use crate::{
    Part,
    capabilities::{
        BeginPairAndProbeError, LocalSocketAddr, YukariClientCap, YukariClientCapNeeds,
        YukariClientGuard, YukariClientPairCap, YukariClientPairCapNeeds, YukariClientPairGuard,
        YukariClientPosition, YukariEntityCap, YukariEntityGuard,
    },
    driver_state::LocalOf,
    negotiation::NegotiationState,
    orchestrator::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo},
    orchestrator_bridge::{
        WaitOutcome, collect_external_addresses, collect_published_candidates,
        wait_client_triggers, wait_entity_triggers,
    },
    policy::OrchestratorConfig,
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type DriverOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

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

/// Needs borrowed per external entity publisher poll.
#[doc(hidden)]
pub type EntityCheckNeeds<T, P> = List![
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Cap<YukariEntityCap<T, P>>,
];

type TimedPairResult<T, P> =
    Result<(PathId, InstantOf<T>), BeginPairAndProbeError<CloseCauseOf<T, P>>>;

type Head<Q> = <Q as Pos>::Head;
type Tail<Q> = <Q as Pos>::Tail;
type Inner<Q> = <Q as Pos>::Inner;

type ClientGuardPos<Q, T, P> =
    Inner<Head<Tail<Inner<<Q as Lend<kind::Connection<T, P>, ClientCheckNeeds<T, P>>>::Position>>>>;
type ClientPairPos<Q, T, P> =
    Inner<<Q as Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>>::Position>;

/// Hides nested [`Pos`] bounds of [`YukariClientCap`] and
/// [`YukariClientPairCap`] behind a blanket impl so callers only require
/// [`YukariClientAccess`].
#[doc(hidden)]
pub trait YukariClientOperations<T, P>:
    Lend<kind::Connection<T, P>, ClientCheckNeeds<T, P>>
    + Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>
    + Lend<kind::Connection<T, P>, Clock<<T as ConnectionChoices>::Clock>>
where
    T: Choices<
            Side: ClientSideTypes,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Peer: LocalSocketAddr>,
        >,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<Part, T, P>
        + FindPartRetained<MultipathPart, T, P>
        + 'static,
{
    fn client_negotiation(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> Option<NegotiationState>;

    fn client_register_waker(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        waker: &Waker,
    );

    fn client_observer_epoch(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> u64;

    fn client_has_events(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> bool;

    fn client_prepare_local(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
        network_changed: bool,
    ) -> Vec<SocketAddr>
    where
        <T::Link as Link>::Local: LocalSocketAddr;

    fn client_step_and_ping(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
        locals: &[LocalSocketInfo],
    ) -> Vec<ClientOrchestratorAction>;

    fn begin_pair_and_probe(
        guard: YukariClientPairGuard<'_, T, P, ClientPairPos<Self, T, P>>,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> TimedPairResult<T, P>;
}

impl<Q, T, P> YukariClientOperations<T, P> for Q
where
    T: Choices<
            Side: ClientSideTypes,
            Host: MultipathChoices,
            Clock: 'static,
            Link: Link<Peer: LocalSocketAddr>,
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
    fn client_negotiation(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> Option<NegotiationState> {
        guard.negotiation()
    }

    fn client_register_waker(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        waker: &Waker,
    ) {
        guard.register_waker(waker);
    }

    fn client_observer_epoch(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> u64 {
        guard.observer_epoch()
    }

    fn client_has_events(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
    ) -> bool {
        guard.has_events()
    }

    fn client_prepare_local(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
        network_changed: bool,
    ) -> Vec<SocketAddr>
    where
        <T::Link as Link>::Local: LocalSocketAddr,
    {
        if network_changed {
            guard.notify_local_network_change(orchestrator);
        }
        guard.local_addresses()
    }

    fn client_step_and_ping(
        guard: &mut YukariClientGuard<'_, T, P, ClientGuardPos<Self, T, P>>,
        orchestrator: &mut ClientOrchestrator<InstantOf<T>>,
        locals: &[LocalSocketInfo],
    ) -> Vec<ClientOrchestratorAction> {
        let actions = guard.step_orchestrator(orchestrator, locals);
        for action in &actions {
            if let ClientOrchestratorAction::PingPath { path_id } = *action {
                guard.ping_path(path_id);
            }
        }
        actions
    }

    fn begin_pair_and_probe(
        guard: YukariClientPairGuard<'_, T, P, ClientPairPos<Self, T, P>>,
        link: T::Link,
        addresses: PairAddresses,
        reachability: Reachability,
        generation: VarInt,
    ) -> TimedPairResult<T, P> {
        guard.begin_pair_and_probe_timed(link, addresses, reachability, generation)
    }
}

/// Composition access bound required by [`drive_client_orchestrator`].
///
/// Automatically implemented for every client composition containing
/// `v1::Part`, `sakuya_connection_multipath::Part`, and
/// [`yukari_connection::Part`](crate::Part).
pub trait YukariClientAccess:
    PathAccess<
        Choices: Choices<
            Side: ClientSideTypes,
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
                Side: ClientSideTypes,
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

/// Composition access bound required by [`drive_entity_publisher`].
///
/// Automatically implemented for every server composition containing
/// `v1::Part`, `sakuya_connection_multipath::Part`, and
/// [`yukari_connection::Part`](crate::Part).
pub trait YukariEntityAccess:
    ConnectionAccess<
        Choices: Choices<Side: ServerSideTypes, Clock: 'static, Link: Link<Local: Sum + 'static>>,
        Protocol: LogicalPathKeys
                      + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + FindPartRetained<Part, Self::Choices, Self::Protocol>
                      + 'static,
        Driver: Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            EntityCheckNeeds<Self::Choices, Self::Protocol>,
        >,
    >
{
}

impl<C> YukariEntityAccess for C where
    C: ConnectionAccess<
            Choices: Choices<
                Side: ServerSideTypes,
                Clock: 'static,
                Link: Link<Local: Sum + 'static>,
            >,
            Protocol: LogicalPathKeys
                          + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + FindPartRetained<Part, Self::Choices, Self::Protocol>
                          + 'static,
            Driver: Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                EntityCheckNeeds<Self::Choices, Self::Protocol>,
            >,
        >
{
}

enum PairOutcome<I> {
    Started(PathId, I),
    QuotaBlocked(Duration),
    Blocked,
    Skipped,
    Failed,
    Closed,
}

// Carry the exact candidate that led to a link request. A subsequent
// snapshot can contain a different generation at the same address.
struct PairLink<L, E> {
    addresses: PairAddresses,
    reachability: Reachability,
    generation: VarInt,
    result: Result<L, E>,
}

// A timer, network change or connection event interrupts this wait, not
// the request for a link. Keep the request pinned in its caller.
async fn wait_for_client_work<F: Future>(
    mut connecting: Option<Pin<&mut F>>,
    changes: impl Future<Output = WaitOutcome>,
) -> ControlFlow<WaitOutcome, F::Output> {
    let mut changes = pin!(changes);
    poll_fn(|cx| {
        if let Poll::Ready(change) = changes.as_mut().poll(cx) {
            return Poll::Ready(ControlFlow::Break(change));
        }
        match &mut connecting {
            Some(attempt) => attempt.as_mut().poll(cx).map(ControlFlow::Continue),
            None => Poll::Pending,
        }
    })
    .await
}

fn with_client_clock<S>(
    handle: &ConnectionHandle<S>,
    f: impl FnOnce(
        &nitori_driver::need::LentClock<ClockOf<S>>,
        <ClockOf<S> as nitori_clock::MonotonicClock>::Instant,
    ),
) -> bool
where
    S: SharedConnection<Composition: YukariClientAccess>,
{
    handle.lend_connection::<Clock<ClockOf<S>>, (), _>(|loan| match loan {
        ConnectionLoan::Live(clock) => {
            let now = clock.now();
            f(clock, now);
            true
        }
        ConnectionLoan::Ended(_) => false,
    })
}

fn lend_client_open<S, R>(
    handle: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(
        &mut YukariClientGuard<
            'a,
            ChoicesOf<S>,
            ProtocolOf<S>,
            ClientGuardPos<DriverOf<S>, ChoicesOf<S>, ProtocolOf<S>>,
        >,
    ) -> R,
) -> Option<R>
where
    S: SharedConnection<Composition: YukariClientAccess>,
{
    handle.lend_connection::<ClientCheckNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Ended(_) => None,
            ConnectionLoan::Live(steps) => {
                let (closed, next) = steps.next(|closing| closing.is_written());
                if closed {
                    return None;
                }
                next.next(|mut guard| Some(op(&mut guard))).0
            }
        },
    )
}

fn lend_entity_open<S, R>(
    handle: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, ChoicesOf<S>, ProtocolOf<S>>) -> R,
) -> Option<R>
where
    S: SharedConnection<Composition: YukariEntityAccess>,
{
    handle.lend_connection::<EntityCheckNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Ended(_) => None,
            ConnectionLoan::Live(list_pat![closing, mut guard]) => {
                if closing.is_written() {
                    return None;
                }
                Some(op(&mut guard))
            }
        },
    )
}

/// Externally drives client-side Yukari orchestration (`ClientOrchestrator`),
/// path pairing, keepalives, and consent timeouts through `handle`.
///
/// Does not subscribe to `network_changes` or `external_lookup` until Yukari
/// negotiation settles as `Enabled`; if Yukari is `Disabled` or the connection
/// closes, returns cleanly without touching either address source.
pub async fn drive_client_orchestrator<S, AL, N, E, Lc, Fut, Err>(
    handle: ConnectionHandle<S>,
    config: OrchestratorConfig,
    network_changes: N,
    external_lookup: E,
    mut connect: Lc,
) where
    S: SharedConnection<Composition: YukariClientAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Lc: FnMut(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = Result<LinkOf<S>, Err>>,
{
    let enabled =
        poll_fn(|cx| {
            let Some(res) = lend_client_open(&handle, |guard| {
                match DriverOf::<S>::client_negotiation(guard) {
                    Some(NegotiationState::Enabled { .. }) => Poll::Ready(true),
                    Some(NegotiationState::Disabled) => Poll::Ready(false),
                    None => {
                        DriverOf::<S>::client_register_waker(guard, cx.waker());
                        Poll::Pending
                    }
                }
            }) else {
                return Poll::Ready(false);
            };
            res
        })
        .await;

    if !enabled {
        return;
    }

    let mut orchestrator = ClientOrchestrator::new(config);
    let mut last_network_epoch = network_changes.network_epoch();
    let mut connecting = pin!(None);

    'refresh: loop {
        let seen_epoch = network_changes.network_epoch();
        let network_changed = seen_epoch != last_network_epoch;
        last_network_epoch = seen_epoch;

        let Some(Some((local_addrs, seen_observer_epoch))) = lend_client_open(&handle, |guard| {
            if !DriverOf::<S>::client_negotiation(guard).is_some_and(|n| n.is_enabled()) {
                return None;
            }
            let seen_observer_epoch = DriverOf::<S>::client_observer_epoch(guard);
            let local_addrs =
                DriverOf::<S>::client_prepare_local(guard, &mut orchestrator, network_changed);
            Some((local_addrs, seen_observer_epoch))
        }) else {
            return;
        };

        let collected = collect_external_addresses::<AL>(&external_lookup, &local_addrs);

        let Some(Some(mut actions)) = lend_client_open(&handle, |guard| {
            if !DriverOf::<S>::client_negotiation(guard).is_some_and(|n| n.is_enabled()) {
                return None;
            }
            Some(DriverOf::<S>::client_step_and_ping(
                guard,
                &mut orchestrator,
                &collected.locals,
            ))
        }) else {
            return;
        };

        for action in &actions {
            if let ClientOrchestratorAction::AbandonPath { path_id, error } = *action {
                handle.abandon_path(path_id, error);
            }
        }

        // Try one pair at a time in selection order. If a timer or a
        // change brought us here, finish the outstanding request first.
        actions.reverse();
        loop {
            let resuming = connecting.is_some();
            if !resuming {
                while let Some(action) = actions.pop() {
                    let ClientOrchestratorAction::StartPair {
                        addresses,
                        local,
                        reachability,
                        generation,
                    } = action
                    else {
                        continue;
                    };
                    let request = connect(local, addresses.entity());
                    connecting.set(Some(async move {
                        PairLink {
                            addresses,
                            reachability,
                            generation,
                            result: request.await,
                        }
                    }));
                    break;
                }
            }
            let Some(sleep) =
                handle.lend_connection::<Clock<ClockOf<S>>, (), _>(|loan| match loan {
                    ConnectionLoan::Live(clock) => Some(
                        orchestrator
                            .next_deadline_with(|at, by| clock.checked_add(at, by))
                            .map(|deadline| clock.sleep_until(deadline)),
                    ),
                    ConnectionLoan::Ended(_) => None,
                })
            else {
                return;
            };

            let changes = wait_client_triggers::<AL, _, _, _>(
                &network_changes,
                seen_epoch,
                &external_lookup,
                &collected.versions,
                sleep,
                |waker| {
                    let Some(poll) = lend_client_open(&handle, |guard| {
                        if !DriverOf::<S>::client_negotiation(guard).is_some_and(|n| n.is_enabled())
                        {
                            return Poll::Ready(WaitOutcome::Stop);
                        }
                        if DriverOf::<S>::client_has_events(guard)
                            || DriverOf::<S>::client_observer_epoch(guard) != seen_observer_epoch
                        {
                            return Poll::Ready(WaitOutcome::Continue);
                        }
                        DriverOf::<S>::client_register_waker(guard, waker);
                        Poll::Pending
                    }) else {
                        return Poll::Ready(WaitOutcome::Stop);
                    };
                    poll
                },
            );
            let PairLink {
                addresses,
                reachability,
                generation,
                result,
            } = match wait_for_client_work(connecting.as_mut().as_pin_mut(), changes).await {
                ControlFlow::Break(WaitOutcome::Stop) => return,
                ControlFlow::Break(WaitOutcome::Continue) => continue 'refresh,
                ControlFlow::Continue(link) => link,
            };
            connecting.set(None);
            if resuming {
                // The refreshed selection may still contain this attempt.
                actions.retain(|action| {
                    !matches!(action,
                        ClientOrchestratorAction::StartPair {
                            addresses: other,
                            generation: other_generation,
                            ..
                        } if other.entity() == addresses.entity() && *other_generation == generation
                    )
                });
            }
            let Ok(link) = result else {
                if !with_client_clock(&handle, |clock, now| {
                    orchestrator.on_pair_start_failed_with(addresses.entity(), now, |at, by| {
                        clock.checked_add(at, by)
                    });
                }) {
                    return;
                }
                continue;
            };

            let outcome = handle
                .lend_connection::<Cap<YukariClientPairCap<ChoicesOf<S>, ProtocolOf<S>>>, (), _>(
                    |loan| match loan {
                        ConnectionLoan::Ended(_) => PairOutcome::Closed,
                        ConnectionLoan::Live(guard) => {
                            match DriverOf::<S>::begin_pair_and_probe(
                                guard,
                                link,
                                addresses,
                                reachability,
                                generation,
                            ) {
                                Ok((path_id, now)) => PairOutcome::Started(path_id, now),
                                Err(BeginPairAndProbeError::NotEnabled) => PairOutcome::Closed,
                                Err(BeginPairAndProbeError::QuotaExhausted { source }) => {
                                    PairOutcome::QuotaBlocked(source.retry_after())
                                }
                                Err(BeginPairAndProbeError::ClaimAndAdd {
                                    source: ClaimNextAndAddError::ConnectionClosed { .. },
                                }) => PairOutcome::Closed,
                                Err(BeginPairAndProbeError::ClaimAndAdd {
                                    source:
                                        ClaimNextAndAddError::Claim {
                                            source: OpenPathError::NotNegotiated,
                                        },
                                }) => PairOutcome::Closed,
                                Err(BeginPairAndProbeError::ClaimAndAdd {
                                    source:
                                        ClaimNextAndAddError::Claim {
                                            source: OpenPathError::Blocked { .. },
                                        },
                                }) => PairOutcome::Blocked,
                                Err(BeginPairAndProbeError::ClaimAndAdd {
                                    source:
                                        ClaimNextAndAddError::Claim {
                                            source: OpenPathError::ConnectionIdsExhausted,
                                        }
                                        | ClaimNextAndAddError::AddLink { .. },
                                }) => PairOutcome::Failed,
                                Err(
                                    BeginPairAndProbeError::CandidateNotFound { .. }
                                    | BeginPairAndProbeError::CandidateMismatch { .. }
                                    | BeginPairAndProbeError::CandidateWithdrawnBlocked { .. }
                                    | BeginPairAndProbeError::AddressFiltered { .. }
                                    | BeginPairAndProbeError::LinkPeerMismatch { .. },
                                ) => PairOutcome::Skipped,
                            }
                        }
                    },
                );

            match outcome {
                PairOutcome::Closed => return,
                PairOutcome::Started(path_id, now) => {
                    orchestrator.on_pair_started(path_id, addresses.entity(), now);
                }
                PairOutcome::QuotaBlocked(wait) => {
                    if !with_client_clock(&handle, |clock, now| {
                        orchestrator
                            .on_quota_blocked_with(now, wait, |at, by| clock.checked_add(at, by));
                    }) {
                        return;
                    }
                }
                PairOutcome::Blocked => actions.clear(),
                PairOutcome::Failed => {
                    if !with_client_clock(&handle, |clock, now| {
                        orchestrator.on_pair_start_failed_with(
                            addresses.entity(),
                            now,
                            |at, by| clock.checked_add(at, by),
                        );
                    }) {
                        return;
                    }
                }
                PairOutcome::Skipped => {}
            }
        }
    }
}

/// Externally synchronizes the entity's [`PublishTable`](crate::publish_table::PublishTable)
/// with `published_addresses` through `handle`.
///
/// Does not subscribe to `published_addresses` until Yukari negotiation settles
/// as `Enabled`; if Yukari is `Disabled` or the connection closes, returns
/// cleanly without touching `published_addresses`.
pub async fn drive_entity_publisher<S, AL, P>(handle: ConnectionHandle<S>, published_addresses: P)
where
    S: SharedConnection<Composition: YukariEntityAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
{
    let enabled = poll_fn(|cx| {
        let Some(res) = lend_entity_open(&handle, |guard| match guard.negotiation() {
            Some(NegotiationState::Enabled { .. }) => Poll::Ready(true),
            Some(NegotiationState::Disabled) => Poll::Ready(false),
            None => {
                guard.register_waker(cx.waker());
                Poll::Pending
            }
        }) else {
            return Poll::Ready(false);
        };
        res
    })
    .await;

    if !enabled {
        return;
    }

    loop {
        let (desired, version) =
            collect_published_candidates::<AL, LocalOf<ChoicesOf<S>>>(&published_addresses);

        let Some(seen_observer_epoch) = lend_entity_open(&handle, |guard| {
            let seen_observer_epoch = guard.observer_epoch();
            guard
                .sync_desired(&desired)
                .ok()
                .map(|()| seen_observer_epoch)
        })
        .flatten() else {
            return;
        };

        let outcome = wait_entity_triggers::<AL, _>(&published_addresses, version, |waker| {
            let Some(poll) = lend_entity_open(&handle, |guard| {
                if !guard.negotiation().is_some_and(|n| n.is_enabled()) {
                    return Poll::Ready(WaitOutcome::Stop);
                }
                if guard.observer_epoch() != seen_observer_epoch {
                    return Poll::Ready(WaitOutcome::Continue);
                }
                guard.register_waker(waker);
                Poll::Pending
            }) else {
                return Poll::Ready(WaitOutcome::Stop);
            };
            poll
        })
        .await;

        if outcome == WaitOutcome::Stop {
            return;
        }
    }
}
