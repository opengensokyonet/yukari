//! Client orchestration and connection access for external Yukari drivers.

use core::{
    future::{Future, poll_fn},
    net::SocketAddr,
    ops::ControlFlow,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use nitori_driver::need::{Cap, Clock};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    shared::SharedConnection,
    v1::application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
};
use sakuya_connection_multipath::application::AbandonPaths;
use sakuya_link::Link;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use std::collections::BTreeMap;
use yukari_address::{external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use yukari_connection::{
    capabilities::{LocalSocketAddr, ObserverChanged, YukariClientGuard, YukariClientPairCap},
    negotiation::NegotiationState,
};

use crate::orchestrator::{
    AddressPair, ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo, PairBudget,
};
use crate::policy::OrchestratorConfig;

enum Negotiation {
    Enabled,
    Disabled,
    Waiting(ObserverChanged),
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
    fn address_pair(&self) -> AddressPair {
        AddressPair {
            entity: self.addresses.entity(),
            local: self.local,
        }
    }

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
    drive_client_with_locals::<S, AL, _, _, _, _, _, _>(
        handle.clone(),
        config,
        network_changes,
        external_lookup,
        move |locals| {
            *locals =
                lend_client_open(&handle, |guard| guard.local_addresses()).unwrap_or_default();
            core::future::pending()
        },
        connect,
    )
    .await;
}

/// Drive pairing with host-selected local addresses, including new bindings.
///
/// `local_addresses` fills an empty list in preference order, each address
/// once, and returns a wait for the next list change. Subscribe with the read
/// so changes before the first poll are retained. For a fixed list return
/// [`core::future::pending`]. Updating this list only triggers reselection.
/// Report real network changes separately through `network_changes` as these
/// can replenish quota.
/// `external_lookup` supplies observations for each local address independently.
///
/// Both callbacks run outside connection loans. The host must arrange for
/// replies on returned links to reach this connection and keep the selected
/// local end consistent with its external observations. A changed selection
/// cancels the outstanding request. A mismatched link follows failure backoff.
///
/// After a failed attempt at a candidate and its backoff, the next attempt is
/// from the next usable local address in the list, and from the first again
/// after the last. A path that is lost after its validation counts as a failed
/// attempt. Otherwise validation starts over from the first, as does a network
/// change.
///
/// The connection can refuse a selected address (RFC 10069 §2.2). The next
/// local address is tried at once when the peer address is a preferred
/// address of the server that only the initial path can use from this one,
/// which is retried after a backoff. The address of the handshake is not
/// requested again once the peer forbids additional paths to it.
pub async fn drive_client_with_locals<S, AL, N, E, Lc, Fut, Err, Changed>(
    handle: ConnectionHandle<S>,
    config: OrchestratorConfig,
    network_changes: N,
    external_lookup: E,
    mut local_addresses: impl FnMut(&mut Vec<SocketAddr>) -> Changed,
    mut connect: Lc,
) where
    S: SharedConnection<Composition: YukariClientAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    N: LocalNetworkChanges,
    E: ExternalAddressLookup<AL>,
    Changed: Future<Output = ()>,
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
        let mut local_addrs = Vec::new();
        let mut local_change = pin!(local_addresses(&mut local_addrs));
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
            let candidates =
                guard.with_candidates(|table| table.map(|t| t.effective_candidates()))?;
            let mut target_retry_after = BTreeMap::new();
            for entry in &candidates {
                if let Some(wait) = guard.target_probe_retry_after(entry.address) {
                    target_retry_after.insert(entry.address, wait);
                }
            }
            Some(ClientFacts {
                candidates,
                pairing: guard.pairing()?,
                filter: guard.address_filter()?,
                quota: guard.probe_quota()?,
                acknowledgments: guard.active_ack_times(),
                target_retry_after,
            })
        }) else {
            return;
        };
        let mut actions = Vec::new();
        orchestrator.set_connecting(connecting.as_ref().map(PairLink::address_pair));
        if !with_client_clock(&handle, |clock, _| {
            for (id, at) in facts.acknowledgments {
                orchestrator.on_new_ack(id, at);
            }
            actions = orchestrator.poll_actions_with(
                || facts.candidates,
                &facts.pairing,
                PairBudget::Sequential(facts.quota),
                &facts.filter,
                &collected.locals,
                &facts.target_retry_after,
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
            // A completed link also has to pass the latest host selection.
            // A provider may have changed the list during observation lookup.
            if connecting
                .as_ref()
                .is_some_and(|p| matches!(p.request, LinkRequest::Connected(_)))
                && poll_fn(|cx| Poll::Ready(local_change.as_mut().poll(cx).is_ready())).await
            {
                continue 'refresh;
            }
            let changes = wait_client_triggers::<AL, _, _, _>(
                &network_changes,
                seen_epoch,
                &external_lookup,
                &collected.versions,
                local_change.as_mut(),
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
                    external_lookup.observation_version(address) != *version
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
                local,
                reachability,
                generation,
                ..
            } = pair;
            let Some(link) = link else {
                if !with_client_clock(&handle, |clock, now| {
                    orchestrator.on_pair_start_failed_with(
                        local,
                        addresses.entity(),
                        now,
                        |at, by| clock.checked_add(at, by),
                    );
                }) {
                    return;
                }
                yield_after_failure().await;
                continue 'refresh;
            };

            let outcome = handle
                .lend_connection::<Cap<YukariClientPairCap<ChoicesOf<S>, ProtocolOf<S>>>, (), _>(
                    |loan| match loan {
                        ConnectionLoan::Ended(_) => PairOutcome::Closed,
                        ConnectionLoan::Live(guard) => DriverOf::<S>::begin_pair_and_track(
                            guard,
                            link,
                            addresses,
                            reachability,
                            generation,
                        )
                        .into(),
                    },
                );

            match outcome {
                PairOutcome::Closed => return,
                PairOutcome::Started(path) => {
                    orchestrator.started(path.path_id(), local, path.entity());
                    paths.insert(path.path_id(), path);
                    continue 'refresh;
                }
                PairOutcome::QuotaBlocked(wait) => {
                    // The limit on a target holds from every local end.
                    let Some(Some(quota)) = lend_client_open(&handle, |guard| guard.probe_quota())
                    else {
                        return;
                    };
                    if !with_client_clock(&handle, |clock, _| {
                        orchestrator.on_quota_refused_with(
                            addresses.entity(),
                            reachability,
                            wait,
                            &quota,
                            |at, by| clock.checked_add(at, by),
                        );
                    }) {
                        return;
                    }
                    yield_after_failure().await;
                    continue 'refresh;
                }
                PairOutcome::Blocked => actions.clear(),
                PairOutcome::HandshakeAddressForbidden => {
                    orchestrator.on_handshake_address_forbidden(addresses.entity());
                    continue 'refresh;
                }
                PairOutcome::MigrationRequired => {
                    if !with_client_clock(&handle, |clock, now| {
                        orchestrator.on_migration_required_with(
                            local,
                            addresses.entity(),
                            now,
                            |at, by| clock.checked_add(at, by),
                        );
                    }) {
                        return;
                    }
                    yield_after_failure().await;
                    continue 'refresh;
                }
                PairOutcome::Failed => {
                    if !with_client_clock(&handle, |clock, now| {
                        orchestrator.on_pair_start_failed_with(
                            local,
                            addresses.entity(),
                            now,
                            |at, by| clock.checked_add(at, by),
                        );
                    }) {
                        return;
                    }
                    yield_after_failure().await;
                    continue 'refresh;
                }
                PairOutcome::Skipped => {}
            }
        }
    }
}

// A very short backoff can already be due before the next timer poll.
// Give other tasks a turn even when every connector fails immediately.
async fn yield_after_failure() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

struct ClientFacts<I> {
    candidates: Vec<yukari_connection::candidate_table::CandidateEntry>,
    pairing: yukari_connection::pairing::ClientPairingCore,
    filter: yukari_connection::policy::AddressFilterPolicy,
    quota: yukari_connection::capabilities::ProbeQuotaSnapshot<I>,
    acknowledgments: BTreeMap<PathId, I>,
    target_retry_after: BTreeMap<SocketAddr, Duration>,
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

mod access;
mod changes;
mod outcome;
use access::{
    ChoicesOf, ClientCheckNeeds, ClientGuardPos, DriverOf, ProtocolOf, YukariClientOperations,
};
pub use access::{ClockOf, LinkOf, YukariClientAccess};
use changes::wait_client_triggers;
use outcome::PairOutcome;
