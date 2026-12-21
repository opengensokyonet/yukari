//! Client orchestration and connection access for external Yukari drivers.

use core::{
    future::{Future, poll_fn},
    net::SocketAddr,
    ops::ControlFlow,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Clock, Pos, Ref, SequentialNeeds},
    nitori_hetero::List,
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
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        close::CloseReasonRecord,
        common_choices::ClientSideTypes,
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
use std::collections::BTreeMap;
use yukari_address::{external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use yukari_connection::{
    Part,
    capabilities::{
        BeginPairAndProbeError, LocalSocketAddr, ObserverChanged, PairedPath, YukariClientCap,
        YukariClientCapNeeds, YukariClientGuard, YukariClientPairCap, YukariClientPairCapNeeds,
        YukariClientPairGuard, YukariClientPosition,
    },
    negotiation::NegotiationState,
};

use crate::orchestrator::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo};
use crate::policy::OrchestratorConfig;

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
    Lend<
        kind::Connection<T, P>,
        ClientCheckNeeds<T, P>,
        Position: Pos<Inner: Pos<Tail: Pos<Head: Pos<Inner: YukariClientPosition<T, P>>>>>,
    > + Lend<kind::Connection<T, P>, Cap<YukariClientPairCap<T, P>>>
    + Lend<kind::Connection<T, P>, Clock<<T as ConnectionChoices>::Clock>>
where
    T: Choices<
            Side: ClientSideTypes,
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
            Side: ClientSideTypes,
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

/// Composition access bound required by [`drive_client_orchestrator`].
///
/// Automatically implemented for every client composition containing
/// `v1::Part`, `sakuya_connection_multipath::Part`, and
/// [`yukari_connection::Part`].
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

enum Negotiation {
    Enabled,
    Disabled,
    Waiting(ObserverChanged),
}

enum PairOutcome<I> {
    Started(PairedPath<I>),
    QuotaBlocked(Duration),
    Blocked,
    Skipped,
    Failed,
    Closed,
}

// A link request may span observer changes, timer deadlines and a
// replacement of a candidate by a new generation at the same address.
struct PairLink<F, L> {
    addresses: PairAddresses,
    local: SocketAddr,
    reachability: Reachability,
    generation: VarInt,
    request: LinkRequest<F, L>,
}

enum LinkRequest<F, L> {
    Connecting(Pin<Box<F>>),
    Connected(L),
    Failed,
}

impl<F, L> PairLink<F, L> {
    fn action(&self) -> ClientOrchestratorAction {
        ClientOrchestratorAction::StartPair {
            addresses: self.addresses,
            local: self.local,
            reachability: self.reachability,
            generation: self.generation,
        }
    }
}

// Revisit the selection on a timer, network change or connection event.
// The caller retains the pinned request while the selection still applies.
async fn wait_for_client_work<F: Future>(
    mut connecting: Pin<&mut F>,
    changes: impl Future<Output = ()>,
) -> ControlFlow<(), F::Output> {
    let mut changes = pin!(changes);
    poll_fn(|cx| {
        if changes.as_mut().poll(cx).is_ready() {
            return Poll::Ready(ControlFlow::Break(()));
        }
        connecting.as_mut().poll(cx).map(ControlFlow::Continue)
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

/// Run the default client using the first connection link at each selected
/// local address. A declined link request takes the same retry path as a
/// failed attempt. Only the request itself uses the connection loan.
pub async fn drive_client_beside<S, AL, N, E>(
    handle: ConnectionHandle<S>,
    config: OrchestratorConfig,
    network_changes: N,
    external_lookup: E,
) where
    S: SharedConnection<Composition: YukariClientAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    <LinkOf<S> as Link>::Peer: Sum + 'static,
{
    drive_client_orchestrator::<S, AL, _, _, _, _, _>(
        handle.clone(),
        config,
        network_changes,
        external_lookup,
        move |local, peer| {
            let attempt =
                lend_client_open(&handle, |guard| guard.connect_beside(local, peer)).flatten();
            async move {
                let Some(attempt) = attempt else {
                    return Err(None);
                };
                attempt.await.map_err(Some)
            }
        },
    )
    .await;
}

/// Externally drives client-side Yukari orchestration (`ClientOrchestrator`),
/// path pairing, keepalives, and consent timeouts through `handle`.
///
/// Does not subscribe to `network_changes` or `external_lookup` until Yukari
/// negotiation settles as `Enabled`; if Yukari is `Disabled` or the connection
/// closes, returns cleanly without touching either address source.
///
/// This variant selects from the connection's current local addresses.
/// Use [`drive_client_with_locals`] to include addresses that have no link yet.
/// A request must return a link from the selected local address to the
/// selected peer. A mismatch follows the failed-attempt backoff. The
/// request is cancelled if its pairing is no longer selected.
pub async fn drive_client_orchestrator<S, AL, N, E, Lc, Fut, Err>(
    handle: ConnectionHandle<S>,
    config: OrchestratorConfig,
    network_changes: N,
    external_lookup: E,
    connect: Lc,
) where
    S: SharedConnection<Composition: YukariClientAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Lc: FnMut(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = Result<LinkOf<S>, Err>>,
{
    drive_client_with_locals::<S, AL, _, _, _, _, _>(
        handle.clone(),
        config,
        network_changes,
        external_lookup,
        move || lend_client_open(&handle, |guard| guard.local_addresses()).unwrap_or_default(),
        connect,
    )
    .await;
}

/// Drive pairing with host-selected local addresses, including new bindings.
///
/// `local_addresses` supplies the current addresses in preference order.
/// Signal changes through `network_changes` after updating this list. Only
/// report actual local network changes there, as these can replenish quota.
/// `external_lookup` supplies observations for each local address independently.
///
/// Both callbacks run outside connection loans. The host must arrange for
/// replies on returned links to reach this connection and keep the selected
/// local end consistent with its external observations. A changed selection
/// cancels the outstanding request. A mismatched link follows failure backoff.
pub async fn drive_client_with_locals<S, AL, N, E, Lc, Fut, Err>(
    handle: ConnectionHandle<S>,
    config: OrchestratorConfig,
    network_changes: N,
    external_lookup: E,
    mut local_addresses: impl FnMut() -> Vec<SocketAddr>,
    mut connect: Lc,
) where
    S: SharedConnection<Composition: YukariClientAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Lc: FnMut(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = Result<LinkOf<S>, Err>>,
{
    loop {
        match lend_client_open(&handle, |guard| match guard.negotiation() {
            Some(NegotiationState::Enabled { .. }) => Negotiation::Enabled,
            Some(NegotiationState::Disabled) => Negotiation::Disabled,
            None => Negotiation::Waiting(guard.observer_changed()),
        }) {
            Some(Negotiation::Waiting(wait)) => wait.await,
            Some(Negotiation::Enabled) => break,
            Some(Negotiation::Disabled) | None => return,
        }
    }
    let mut paths = BTreeMap::new();
    let mut orchestrator = ClientOrchestrator::new(config);
    let mut last_network_epoch = network_changes.network_epoch();
    let mut connecting: Option<PairLink<Fut, LinkOf<S>>> = None;

    'refresh: loop {
        let seen_epoch = network_changes.network_epoch();
        let network_changed = seen_epoch != last_network_epoch;
        last_network_epoch = seen_epoch;

        let Some(seen_observer_epoch) = lend_client_open(&handle, |guard| guard.observer_epoch())
        else {
            return;
        };
        let local_addrs = local_addresses();
        if !with_client_clock(&handle, |clock, now| {
            if network_changed {
                orchestrator.on_local_network_change_with(now, |at, by| clock.checked_add(at, by));
            }
            orchestrator.refresh_paths(&mut paths, |at, by| clock.checked_add(at, by));
        }) {
            return;
        }
        let collected = collect_external_addresses::<AL>(&external_lookup, &local_addrs);
        let Some(Some(facts)) = lend_client_open(&handle, |guard| {
            if orchestrator.finish_network_change(guard.clock_now()) {
                guard.refill_quota_on_network_change();
            }
            Some(ClientFacts {
                candidates: guard.candidates()?,
                pairing: guard.pairing()?,
                filter: guard.address_filter()?,
                quota: guard.probe_quota()?,
                acknowledgments: guard.active_ack_times(),
            })
        }) else {
            return;
        };
        let mut actions = Vec::new();
        if !with_client_clock(&handle, |clock, _| {
            for (id, at) in facts.acknowledgments {
                orchestrator.on_new_ack(id, at);
            }
            actions = orchestrator.poll_actions_with(
                &facts.candidates,
                &facts.pairing,
                facts.quota,
                &facts.filter,
                &collected.locals,
                |at, by| clock.checked_add(at, by),
            );
        }) {
            return;
        }

        for action in &actions {
            match *action {
                ClientOrchestratorAction::AbandonPath { path_id, error } => {
                    handle.abandon_path(path_id, error);
                }
                ClientOrchestratorAction::PingPath { path_id } => {
                    if lend_client_open(&handle, |guard| guard.ping_path(path_id)).is_none() {
                        return;
                    }
                }
                ClientOrchestratorAction::StartPair { .. } => {}
            }
        }

        // Keep the outstanding request only for this exact selection.
        // A new observation for the same local end changes PAIR_PATH.
        if let Some(pair) = &connecting {
            if let Some(index) = actions.iter().position(|action| *action == pair.action()) {
                actions.remove(index);
            } else {
                connecting = None;
            }
        }
        actions.reverse();
        loop {
            if connecting.is_none() {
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
                    connecting = Some(PairLink {
                        addresses,
                        local,
                        reachability,
                        generation,
                        request: LinkRequest::Connecting(Box::pin(connect(
                            local,
                            addresses.entity(),
                        ))),
                    });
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

            let observer = lend_client_open(&handle, |guard| {
                (guard.observer_epoch() == seen_observer_epoch).then(|| guard.observer_changed())
            });
            let observer = match observer {
                None => return,
                Some(None) => continue 'refresh,
                Some(Some(wait)) => wait,
            };
            let changes = wait_client_triggers::<AL, _, _, _>(
                &network_changes,
                seen_epoch,
                &external_lookup,
                &collected.versions,
                sleep,
                observer,
            );
            let Some(mut pair) = connecting.take() else {
                changes.await;
                continue 'refresh;
            };
            // The provider may update the host network or an observation
            // while returning a link. Never commit an obsolete selection.
            if network_changes.network_epoch() != seen_epoch
                || collected.versions.iter().any(|(address, version)| {
                    *address == pair.local
                        && external_lookup.observation_version(address) != *version
                })
            {
                connecting = Some(pair);
                continue 'refresh;
            }
            let link = match pair.request {
                LinkRequest::Connecting(mut request) => {
                    pair.request = match wait_for_client_work(request.as_mut(), changes).await {
                        ControlFlow::Break(()) => LinkRequest::Connecting(request),
                        ControlFlow::Continue(Ok(link)) => LinkRequest::Connected(link),
                        ControlFlow::Continue(Err(_)) => LinkRequest::Failed,
                    };
                    // The callback itself can change the observation or
                    // the candidate. Re-select once even on immediate success.
                    connecting = Some(pair);
                    continue 'refresh;
                }
                LinkRequest::Connected(link)
                    if link.id().local.as_socket_addr() == Some(pair.local) =>
                {
                    Some(link)
                }
                LinkRequest::Connected(_) | LinkRequest::Failed => None,
            };
            let PairLink {
                addresses,
                reachability,
                generation,
                ..
            } = pair;
            let Some(link) = link else {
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
                            match DriverOf::<S>::begin_pair_and_track(
                                guard,
                                link,
                                addresses,
                                reachability,
                                generation,
                            ) {
                                Ok(path) => PairOutcome::Started(path),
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
                                    | BeginPairAndProbeError::AddressFiltered { .. },
                                ) => PairOutcome::Skipped,
                                Err(BeginPairAndProbeError::LinkPeerMismatch { .. }) => {
                                    PairOutcome::Failed
                                }
                            }
                        }
                    },
                );

            match outcome {
                PairOutcome::Closed => return,
                PairOutcome::Started(path) => {
                    orchestrator.started(path.path_id(), path.entity());
                    paths.insert(path.path_id(), path);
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

struct ClientFacts<I> {
    candidates: yukari_connection::candidate_table::CandidateTable,
    pairing: yukari_connection::pairing::ClientPairingCore,
    filter: yukari_connection::policy::AddressFilterPolicy,
    quota: yukari_connection::capabilities::ProbeQuotaSnapshot<I>,
    acknowledgments: BTreeMap<PathId, I>,
}
/// Snapshot of per-local external address observations and their versions.
struct CollectedExternalAddresses {
    locals: Vec<LocalSocketInfo>,
    versions: Vec<(SocketAddr, u64)>,
}

/// Collects external observations and snapshot versions for each address in
/// `local_addrs`.
fn collect_external_addresses<AL>(
    lookup: &impl ExternalAddressLookup<AL>,
    local_addrs: &[SocketAddr],
) -> CollectedExternalAddresses
where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
{
    let mut locals = Vec::with_capacity(local_addrs.len());
    let mut versions = Vec::with_capacity(local_addrs.len());
    for &local in local_addrs {
        let mut observations = Vec::new();
        let version = lookup.visit_external_addresses(&local, |peer| {
            observations.push(*peer);
        });
        locals.push(LocalSocketInfo::new(local, observations));
        versions.push((local, version));
    }
    CollectedExternalAddresses { locals, versions }
}

/// Waits for any client orchestrator wakeup source: connection close/event/waker,
/// local network epoch advance, external observation change, or timer deadline.
async fn wait_client_triggers<AL, N, E, Sleep>(
    network_changes: &N,
    seen_epoch: u64,
    external_lookup: &E,
    ext_versions: &[(SocketAddr, u64)],
    sleep: Option<Sleep>,
    mut observer: ObserverChanged,
) where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Sleep: Future<Output = ()>,
{
    let mut net_fut = pin!(Some(network_changes.wait_network_change(seen_epoch)));
    let mut ext_futs: Vec<Option<Pin<Box<E::WaitChange<'_>>>>> = ext_versions
        .iter()
        .map(|(local, ver)| Some(Box::pin(external_lookup.wait_external_change(local, *ver))))
        .collect();
    let mut sleep_fut = pin!(sleep);

    poll_fn(|cx| {
        if Pin::new(&mut observer).poll(cx).is_ready() {
            return Poll::Ready(());
        }

        if let Some(fut) = net_fut.as_mut().as_pin_mut()
            && let Poll::Ready(changed) = fut.poll(cx)
        {
            net_fut.set(None);
            if changed.is_some() {
                return Poll::Ready(());
            }
        }

        for slot in &mut ext_futs {
            if let Some(fut) = slot.as_mut()
                && let Poll::Ready(changed) = fut.as_mut().poll(cx)
            {
                *slot = None;
                if changed.is_some() {
                    return Poll::Ready(());
                }
            }
        }

        if let Some(fut) = sleep_fut.as_mut().as_pin_mut()
            && fut.poll(cx).is_ready()
        {
            sleep_fut.set(None);
            return Poll::Ready(());
        }

        Poll::Pending
    })
    .await
}
