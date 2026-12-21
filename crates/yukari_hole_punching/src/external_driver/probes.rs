//! Host-side link attempts for independent PAIR_PATH requests.

use core::{
    future::poll_fn,
    net::SocketAddr,
    pin::{Pin, pin},
    task::Poll,
};
use nitori_driver::{
    driver::Lend,
    need::{Cap, Pos},
};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    clock::InstantOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    v1::{
        Choices,
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
    },
};
use sakuya_connection_multipath::{
    MultipathChoices,
    paths::{ClaimPathPosition, PathAdmissions},
};
use sakuya_link::Link;
use sakuya_wire_multipath::path_id::PathId;
use yukari_address::published::{CandidateKind, PublishedCandidateAddresses};
use yukari_connection::{
    capabilities::{EntityProbe, LocalSocketAddr, YukariEntityProbeCap},
    negotiation::NegotiationState,
};

use super::{ChoicesOf, LinkOf, ProtocolOf, YukariEntityAccess, with_open_entity};

/// A server composition whose Yukari probe guard can claim a prepared path.
pub trait YukariEntityProbeAccess:
    YukariEntityAccess<
        Choices: Choices<
            Host: MultipathChoices,
            Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
        >,
        Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>,
        Driver: Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            Cap<YukariEntityProbeCap<Self::Choices, Self::Protocol>>,
            Position: Pos<
                Inner: Pos<
                    Inner: Pos<
                        Tail: Pos<
                            Tail: Pos<
                                Tail: Pos<
                                    Head: Pos<
                                        Inner: ClaimPathPosition<Self::Choices, Self::Protocol>,
                                    >,
                                >,
                            >,
                        >,
                    >,
                >,
            >,
        >,
    >
{
}

impl<C> YukariEntityProbeAccess for C where
    C: YukariEntityAccess<
            Choices: Choices<
                Host: MultipathChoices,
                Link: Link<Local: LocalSocketAddr, Peer: LocalSocketAddr>,
            >,
            Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>,
            Driver: Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                Cap<YukariEntityProbeCap<Self::Choices, Self::Protocol>>,
                Position: Pos<
                    Inner: Pos<
                        Inner: Pos<
                            Tail: Pos<
                                Tail: Pos<
                                    Tail: Pos<
                                        Head: Pos<
                                            Inner: ClaimPathPosition<Self::Choices, Self::Protocol>,
                                        >,
                                    >,
                                >,
                            >,
                        >,
                    >,
                >,
            >,
        >
{
}

type Request<S> = EntityProbe<InstantOf<ChoicesOf<S>>>;
type ProbeCap<S> = Cap<YukariEntityProbeCap<ChoicesOf<S>, ProtocolOf<S>>>;

/// Drive entity probes by connecting beside a live link at the local end
/// associated with the published entity address. Use the same address
/// source as for [publication](super::drive_entity_publisher).
///
/// Failure only rules out that source link for this driver while the
/// selection is unchanged. Other drivers can still submit the request.
pub async fn drive_entity_probes<S, AL, P>(handle: ConnectionHandle<S>, published_addresses: P)
where
    S: SharedConnection<Composition: YukariEntityProbeAccess>,
    <LinkOf<S> as Link>::Peer: Sum + 'static,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
{
    drive::<S, AL, _, _, _>(
        &handle,
        published_addresses,
        |request, local| {
            handle.lend_connection::<ProbeCap<S>, (), _>(|loan| match loan {
                ConnectionLoan::Live(mut guard) => guard.links(request, local).into_iter().next(),
                ConnectionLoan::Ended(_) => None,
            })
        },
        |request, _, source| {
            handle.lend_connection::<ProbeCap<S>, (), _>(|loan| match loan {
                ConnectionLoan::Live(mut guard) => guard.connect_beside(request, source),
                ConnectionLoan::Ended(_) => None,
            })
        },
    )
    .await;
}

/// Drive independent entity probes with a host connector. `connect` receives
/// the current local socket address and the paired client address. It may
/// use a new binding. The returned link must match both addresses.
///
/// Each request waits independently. Changing the local end cancels an
/// outstanding attempt. A failure or mismatch stops this driver from retrying
/// the same selection. Dropping the driver cancels only its own attempts.
pub async fn drive_entity_probes_with<S, AL, P, C, F, E>(
    handle: ConnectionHandle<S>,
    published_addresses: P,
    mut connect: C,
) where
    S: SharedConnection<Composition: YukariEntityProbeAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
    C: FnMut(SocketAddr, SocketAddr) -> F,
    F: Future<Output = Result<LinkOf<S>, E>>,
{
    drive::<S, AL, _, _, _>(
        &handle,
        published_addresses,
        |_, _| Some(()),
        |request, local, _| Some(connect(local, request.addresses().client())),
    )
    .await;
}

struct Attempt<S: SharedConnection, K, F> {
    request: Request<S>,
    local: SocketAddr,
    source: K,
    state: State<F, LinkOf<S>>,
}

enum State<F, L> {
    Connecting(Pin<Box<F>>),
    Ready(L),
    Failed,
}

async fn drive<S, AL, K, F, E>(
    handle: &ConnectionHandle<S>,
    published: impl PublishedCandidateAddresses<AL>,
    mut select_source: impl FnMut(&Request<S>, SocketAddr) -> Option<K>,
    mut connect: impl FnMut(&Request<S>, SocketAddr, &K) -> Option<F>,
) where
    S: SharedConnection<Composition: YukariEntityProbeAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    K: Eq,
    F: Future<Output = Result<LinkOf<S>, E>>,
{
    let mut attempts: Vec<Attempt<S, K, F>> = Vec::new();
    let mut source_open = true;
    'refresh: loop {
        let Some(Some((requests, mut changed))) = with_open_entity(handle, |guard| {
            if matches!(guard.negotiation(), Some(NegotiationState::Disabled)) {
                return None;
            }
            Some((guard.pending_probes(), guard.observer_changed()))
        }) else {
            return;
        };
        if requests.is_empty() {
            attempts.clear();
            changed.await;
            continue;
        }

        // A completed connector passes through the same selection checks
        // as a suspended one, even if the mapping changed inside its poll.
        let mut candidates = vec![None; requests.len()];
        let version = published.visit_published_candidates(|candidate| {
            // Match PublishTable::sync_desired, including first entry on ties.
            for (request, best) in requests.iter().zip(&mut candidates) {
                if request.addresses().entity() == *candidate.address()
                    && best.is_none_or(|(kind, _)| candidate.kind() < kind)
                {
                    *best = Some((candidate.kind(), candidate.local().copied()));
                }
            }
        });
        let local_end = |candidate| match candidate {
            Some((CandidateKind::Punch, local)) => local,
            _ => None,
        };
        attempts.retain(|a| {
            requests
                .iter()
                .zip(&candidates)
                .any(|(r, local)| r.same_request(&a.request) && local_end(*local) == Some(a.local))
        });
        for (request, local) in requests
            .into_iter()
            .zip(candidates.into_iter().map(local_end))
        {
            let Some(local) = local else { continue };
            let selected = select_source(&request, local);
            attempts.retain(|a| {
                !request.same_request(&a.request) || Some(&a.source) == selected.as_ref()
            });
            let Some(source) = selected else { continue };
            // An earlier connector or cancelled future can change the
            // mapping for a later request in this same snapshot.
            if published.published_version() != version {
                continue 'refresh;
            }
            if let Some(active) = attempts
                .iter_mut()
                .find(|a| request.same_request(&a.request))
            {
                if matches!(active.state, State::Ready(_))
                    && let State::Ready(link) = core::mem::replace(&mut active.state, State::Failed)
                    && link.id().local.as_socket_addr() == Some(local)
                    && link.id().peer.as_socket_addr() == Some(request.addresses().client())
                {
                    handle.lend_connection::<ProbeCap<S>, (), _>(|loan| {
                        if let ConnectionLoan::Live(guard) = loan {
                            let _ = guard.submit(&request, link);
                        }
                    });
                }
                continue;
            }
            let state = match connect(&request, local, &source) {
                Some(future) => State::Connecting(Box::pin(future)),
                None => State::Failed,
            };
            attempts.push(Attempt {
                request,
                local,
                source,
                state,
            });
        }

        let mut update = pin!(source_open.then(|| published.wait_published_change(version)));
        poll_fn(|cx| {
            if Pin::new(&mut changed).poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if let Some(wait) = update.as_mut().as_pin_mut()
                && let Poll::Ready(next) = wait.poll(cx)
            {
                source_open = next.is_some();
                return Poll::Ready(());
            }
            let mut progressed = false;
            for attempt in &mut attempts {
                if let State::Connecting(future) = &mut attempt.state
                    && let Poll::Ready(result) = future.as_mut().poll(cx)
                {
                    attempt.state = match result {
                        Ok(link) => State::Ready(link),
                        Err(_) => State::Failed,
                    };
                    progressed = true;
                }
            }
            if progressed {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}
