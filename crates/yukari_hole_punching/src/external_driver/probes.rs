//! Host-side link attempts for independent, prepaid PAIR_PATH requests.

use core::{future::poll_fn, pin::Pin, task::Poll};
use nitori_driver::{
    driver::Lend,
    need::{Cap, Pos},
};
use nitori_hetero::sum::Sum;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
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
use yukari_connection::{
    capabilities::{EntityProbe, LocalSocketAddr, ProbeFailure, YukariEntityProbeCap},
    negotiation::NegotiationState,
};

use super::{ChoicesOf, LocalOf, ProtocolOf, YukariEntityAccess, with_open_entity};

/// A server composition whose Yukari probe guard can claim a prepared path.
pub trait YukariEntityProbeAccess:
    YukariEntityAccess<
        Choices: Choices<
            Host: MultipathChoices,
            Link: Link<Local: LocalSocketAddr, Peer: Sum + 'static>,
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
                Link: Link<Local: LocalSocketAddr, Peer: Sum + 'static>,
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

type Request<S> = EntityProbe<InstantOf<ChoicesOf<S>>, LocalOf<S>>;
type ProbeCap<S> = Cap<YukariEntityProbeCap<ChoicesOf<S>, ProtocolOf<S>>>;
type LinkOf<S> = <ChoicesOf<S> as ConnectionChoices>::Link;

struct Attempt<S: SharedConnection> {
    request: Request<S>,
    source: LinkIdOf<ChoicesOf<S>>,
    connect: Pin<Box<<LinkOf<S> as Link>::ConnectBeside>>,
}

fn skip<S>(handle: &ConnectionHandle<S>, request: &Request<S>, reason: ProbeFailure)
where
    S: SharedConnection<Composition: YukariEntityProbeAccess>,
{
    handle.lend_connection::<ProbeCap<S>, (), _>(|loan| {
        if let ConnectionLoan::Live(guard) = loan {
            guard.skip(request, reason);
        }
    });
}

/// Drive entity-side probes alongside the connection. Each pending pairing
/// has its own attempt, so a slow link cannot delay another pairing.
///
/// Dropping this future drops its waits and attempts. A replacement driver
/// can pick up any request that has not been submitted or explicitly skipped.
pub async fn drive_entity_probes<S>(handle: ConnectionHandle<S>)
where
    S: SharedConnection<Composition: YukariEntityProbeAccess>,
{
    let mut attempts: Vec<Attempt<S>> = Vec::new();
    loop {
        let Some(Some((requests, mut changed))) = with_open_entity(&handle, |guard| {
            if matches!(guard.negotiation(), Some(NegotiationState::Disabled)) {
                return None;
            }
            Some((guard.pending_probes(), guard.observer_changed()))
        }) else {
            return;
        };

        // The snapshot never takes a request out of the connection. Only
        // cancel this driver's futures, outside the loan, on invalidation.
        attempts.retain(|attempt| requests.iter().any(|r| r.same_request(&attempt.request)));
        for request in requests {
            let existing = attempts
                .iter()
                .position(|a| a.request.same_request(&request));
            let links = handle.lend_connection::<ProbeCap<S>, (), _>(|loan| match loan {
                ConnectionLoan::Live(mut guard) => Some(guard.links(&request)),
                ConnectionLoan::Ended(_) => None,
            });
            let Some(links) = links else { return };
            if let Some(i) = existing {
                if links.contains(&attempts[i].source) {
                    continue;
                }
                attempts.remove(i);
            }
            let Some(source) = links.into_iter().next() else {
                skip(&handle, &request, ProbeFailure::Unavailable);
                continue;
            };
            let connect = handle.lend_connection::<ProbeCap<S>, (), _>(|loan| match loan {
                ConnectionLoan::Live(mut guard) => guard.connect_beside(&request, &source),
                ConnectionLoan::Ended(_) => None,
            });
            if let Some(connect) = connect {
                attempts.push(Attempt {
                    request,
                    source,
                    connect: Box::pin(connect),
                });
            } else {
                skip(&handle, &request, ProbeFailure::Unavailable);
            }
        }

        let ready = poll_fn(|cx| {
            if Pin::new(&mut changed).poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            for (index, attempt) in attempts.iter_mut().enumerate() {
                if let Poll::Ready(result) = attempt.connect.as_mut().poll(cx) {
                    return Poll::Ready(Some((index, result)));
                }
            }
            Poll::Pending
        })
        .await;
        let Some((index, result)) = ready else {
            continue;
        };
        let Attempt { request, .. } = attempts.remove(index);
        let Ok(link) = result else {
            skip(&handle, &request, ProbeFailure::ConnectFailed);
            continue;
        };
        let submitted = handle.lend_connection::<ProbeCap<S>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => Some(guard.submit(&request, link)),
            ConnectionLoan::Ended(_) => None,
        });
        match submitted {
            None => return,
            Some(Ok(_)) => {}
            Some(Err(_)) => skip(&handle, &request, ProbeFailure::SubmissionFailed),
        }
    }
}
