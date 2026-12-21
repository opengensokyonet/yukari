//! Drivers that the host runs alongside a shared Yukari connection.

use core::{
    future::poll_fn,
    net::SocketAddr,
    pin::{Pin, pin},
    task::Poll,
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Ref},
};
use nitori_hetero::{List, list_pat, sum::Sum};
use sakuya_connection::{
    clock::ConnectionChoices,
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
        common_choices::ServerSideTypes,
    },
};
use sakuya_link::Link;
use yukari_address::published::PublishedCandidateAddresses;
use yukari_connection::{
    Part,
    capabilities::{ObserverChanged, YukariEntityCap, YukariEntityGuard},
    negotiation::NegotiationState,
    publish_table::{PublishedCandidate, reachability_from_candidate_kind},
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type LocalOf<S> = <<ChoicesOf<S> as ConnectionChoices>::Link as Link>::Local;

type PublisherNeeds<T, P> = List![
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Cap<YukariEntityCap<T, P>>,
];

/// Composition access for entity candidate publishing through a [`ConnectionHandle`].
///
/// Used by `yukari_hole_punching::external_driver::drive_entity_publisher`.
///
/// Automatically implemented for every server composition containing
/// `v1::Part`, `sakuya_connection_multipath::Part`, and
/// [`yukari_connection::Part`].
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
            PublisherNeeds<Self::Choices, Self::Protocol>,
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
                PublisherNeeds<Self::Choices, Self::Protocol>,
            >,
        >
{
}

fn with_open_entity<S, R>(
    handle: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(&mut YukariEntityGuard<'a, ChoicesOf<S>, ProtocolOf<S>>) -> R,
) -> Option<R>
where
    S: SharedConnection<Composition: YukariEntityAccess>,
{
    handle.lend_connection::<PublisherNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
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

struct PublishedSnapshot<Local> {
    desired: Vec<PublishedCandidate<Local>>,
    version: u64,
}

impl<Local: Sum + 'static> PublishedSnapshot<Local> {
    fn collect<AL>(published: &impl PublishedCandidateAddresses<AL>) -> Self
    where
        AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    {
        let mut desired = Vec::new();
        let version = published.visit_published_candidates(|candidate| {
            desired.push(PublishedCandidate {
                address: *candidate.address(),
                // Keep the candidate even when the connection has no
                // local link alternative for this socket address.
                local: candidate
                    .local()
                    .copied()
                    .and_then(|local| Local::try_inject(local).ok()),
                reachability: reachability_from_candidate_kind(candidate.kind()),
            });
        });
        Self { desired, version }
    }
}

enum PublisherStep {
    Stop,
    Wait(ObserverChanged),
    Publish(u64),
}

async fn wait_for_change<AL>(
    mut observer: ObserverChanged,
    published: &impl PublishedCandidateAddresses<AL>,
    seen_version: u64,
    source_open: &mut bool,
) where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
{
    let mut change = pin!((*source_open).then(|| published.wait_published_change(seen_version)));
    poll_fn(|cx| {
        if Pin::new(&mut observer).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if let Some(wait) = change.as_mut().as_pin_mut()
            && let Poll::Ready(version) = wait.poll(cx)
        {
            change.set(None);
            if version.is_some() {
                return Poll::Ready(());
            }
            // No later refresh can produce another address update.
            *source_open = false;
        }
        Poll::Pending
    })
    .await
}

/// Synchronizes the entity's [publish table](yukari_connection::publish_table::PublishTable)
/// with `published_addresses` through `handle`.
///
/// Waits for Yukari to be enabled before reading or subscribing to the
/// addresses. Stops when negotiation disables Yukari, the connection closes,
/// or the entity can no longer update its table.
pub async fn drive_entity_publisher<S, AL, P>(handle: ConnectionHandle<S>, published_addresses: P)
where
    S: SharedConnection<Composition: YukariEntityAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
{
    let mut source_open = true;
    loop {
        let step = with_open_entity(&handle, |guard| match guard.negotiation() {
            Some(NegotiationState::Enabled { .. }) => {
                PublisherStep::Publish(guard.observer_epoch())
            }
            Some(NegotiationState::Disabled) => PublisherStep::Stop,
            None => PublisherStep::Wait(guard.observer_changed()),
        });
        let epoch = match step {
            None | Some(PublisherStep::Stop) => return,
            Some(PublisherStep::Wait(wait)) => {
                wait.await;
                continue;
            }
            Some(PublisherStep::Publish(epoch)) => epoch,
        };
        let PublishedSnapshot { desired, version } =
            PublishedSnapshot::<LocalOf<S>>::collect::<AL>(&published_addresses);
        // Reading the external source can itself let the connection advance.
        // Subscribe in the same loan as the final generation check.
        let Some(Ok(wait)) = with_open_entity(&handle, |guard| {
            if guard.observer_epoch() != epoch {
                return Ok(None);
            }
            guard
                .sync_desired(&desired)
                .map(|()| (guard.observer_epoch() == epoch).then(|| guard.observer_changed()))
        }) else {
            return;
        };
        drop(desired);
        if let Some(observer) = wait {
            wait_for_change::<AL>(observer, &published_addresses, version, &mut source_open).await;
        }
    }
}

mod client;
pub use client::{
    ClockOf, LinkOf, YukariClientAccess, drive_client_beside, drive_client_orchestrator,
};

#[cfg(test)]
mod tests;

mod probes;
pub use probes::{YukariEntityProbeAccess, drive_entity_probes};
