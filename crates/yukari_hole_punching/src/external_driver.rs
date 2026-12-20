//! Drivers that the host runs alongside a shared Yukari connection.

use core::{future::poll_fn, net::SocketAddr, pin::pin, task::Poll};

use nitori_driver::need::{Cap, Ref};
use nitori_hetero::{List, list_pat, sum::Sum};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    shared::SharedConnection,
    v1::{
        CloseCauseOf,
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        close::CloseReasonRecord,
    },
};
use sakuya_link::Link;
use yukari_address::published::PublishedCandidateAddresses;
use yukari_connection::{
    capabilities::{YukariEntityCap, YukariEntityGuard},
    external_driver::YukariEntityAccess,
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

enum PublisherWake {
    Refresh,
    Stop,
}

async fn wait_for_change<S, AL>(
    handle: &ConnectionHandle<S>,
    published: &impl PublishedCandidateAddresses<AL>,
    seen_version: u64,
    seen_observer_epoch: u64,
) -> PublisherWake
where
    S: SharedConnection<Composition: YukariEntityAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
{
    let mut change = pin!(Some(published.wait_published_change(seen_version)));
    poll_fn(|cx| {
        let connection = with_open_entity(handle, |guard| {
            if !guard.negotiation().is_some_and(|n| n.is_enabled()) {
                return Poll::Ready(PublisherWake::Stop);
            }
            if guard.observer_epoch() != seen_observer_epoch {
                return Poll::Ready(PublisherWake::Refresh);
            }
            guard.register_waker(cx.waker());
            Poll::Pending
        });
        match connection {
            None => return Poll::Ready(PublisherWake::Stop),
            Some(Poll::Ready(wake)) => return Poll::Ready(wake),
            Some(Poll::Pending) => {}
        }
        if let Some(wait) = change.as_mut().as_pin_mut()
            && let Poll::Ready(version) = wait.poll(cx)
        {
            // A source with no further updates leaves only the connection
            // to wake us. Never poll the completed wait again.
            change.set(None);
            if version.is_some() {
                return Poll::Ready(PublisherWake::Refresh);
            }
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
    let enabled = poll_fn(|cx| {
        with_open_entity(&handle, |guard| match guard.negotiation() {
            Some(NegotiationState::Enabled { .. }) => Poll::Ready(true),
            Some(NegotiationState::Disabled) => Poll::Ready(false),
            None => {
                guard.register_waker(cx.waker());
                Poll::Pending
            }
        })
        .unwrap_or(Poll::Ready(false))
    })
    .await;
    if !enabled {
        return;
    }

    loop {
        let PublishedSnapshot { desired, version } =
            PublishedSnapshot::<LocalOf<S>>::collect::<AL>(&published_addresses);
        let Some(Ok(epoch)) = with_open_entity(&handle, |guard| {
            let epoch = guard.observer_epoch();
            guard.sync_desired(&desired).map(|()| epoch)
        }) else {
            return;
        };
        drop(desired);
        match wait_for_change::<S, AL>(&handle, &published_addresses, version, epoch).await {
            PublisherWake::Refresh => {}
            PublisherWake::Stop => return,
        }
    }
}
