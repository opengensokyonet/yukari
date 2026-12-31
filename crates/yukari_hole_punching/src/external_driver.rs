//! Drivers that the host runs alongside a shared Yukari connection.

use core::{
    future::poll_fn,
    net::SocketAddr,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};
use yukari_connection::capabilities::YukariConnectionExt as _;

use nitori_driver::{
    driver::Lend,
    need::{Cap, Clock, LentClock, Ref},
};
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::{ConnectionState, SharedState},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, ServerSide,
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandle},
            entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
    },
};
use sakuya_link::Link;
use yukari_address::{network_change::LocalNetworkChanges, published::PublishedCandidateAddresses};
use yukari_connection::{
    Part,
    capabilities::{
        EntityMutationError, ObserverChanged, ProbeQuotaSnapshot, YukariEntityCap,
        YukariEntityGuard,
    },
    negotiation::NegotiationState,
    publish_table::{PublishedCandidate, reachability_from_candidate_kind},
};
use yukari_wire::reachability::Reachability;

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;

type PublisherNeeds<T, P> = List![
    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    Cap<YukariEntityCap<T, P>>,
    Clock<<T as ConnectionChoices>::Clock>,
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
        Choices: Choices<Side: ServerSide, Clock: 'static>,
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
            Choices: Choices<Side: ServerSide, Clock: 'static>,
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
    op: impl for<'a> FnOnce(
        &mut YukariEntityGuard<'a, ChoicesOf<S>, ProtocolOf<S>>,
        &LentClock<ClockOf<S>>,
    ) -> R,
) -> Option<R>
where
    S: SharedState + ConnectionState<Composition: YukariEntityAccess>,
{
    handle.lend_yukari::<PublisherNeeds<ChoicesOf<S>, ProtocolOf<S>>, _>(|loan| match loan {
        ConnectionLoan::Ended(_) => None,
        ConnectionLoan::Live(list_pat![closing, mut guard, clock]) => {
            if closing.is_written() {
                return None;
            }
            Some(op(&mut guard, clock))
        }
    })
}

struct PublishedSnapshot {
    desired: Vec<PublishedCandidate>,
    version: u64,
}

impl PublishedSnapshot {
    fn collect<AL>(published: &impl PublishedCandidateAddresses<AL>) -> Self
    where
        AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    {
        let mut desired = Vec::new();
        let version = published.visit_published_candidates(|candidate| {
            desired.push(PublishedCandidate {
                address: *candidate.address(),
                reachability: reachability_from_candidate_kind(candidate.kind()),
            });
        });
        Self { desired, version }
    }
}

enum NegotiationStep {
    Stop,
    Wait(ObserverChanged),
    Publish(u64),
}

enum PublicationStep<Sleep> {
    Failed(EntityMutationError),
    Stop,
    Reread,
    Wait {
        observer: ObserverChanged,
        sleep: Option<Sleep>,
    },
}

// Another task can report a network change and spend the new balance
// before this publisher runs. A charge implies that the previous shortage
// ended, even when the observed balance is still zero.
struct Shortfall<I> {
    epoch: u64,
    withdraw_at: Option<I>,
}

fn publication_deadline<I: Copy + Ord>(
    shortfall: &mut Option<Shortfall<I>>,
    quota: ProbeQuotaSnapshot<I>,
    epoch: u64,
    delay: Duration,
    desired: &mut Vec<PublishedCandidate>,
    checked_add: impl FnOnce(I, Duration) -> Option<I>,
) -> Option<I> {
    if quota.available_bytes >= quota.config.prepaid_per_probe() {
        *shortfall = None;
        return None;
    }
    if shortfall.as_ref().is_some_and(|s| s.epoch != epoch) {
        *shortfall = None;
    }
    let shortage = shortfall.get_or_insert_with(|| Shortfall {
        epoch,
        withdraw_at: checked_add(quota.observed_at, delay),
    });
    if shortage
        .withdraw_at
        .is_some_and(|at| at <= quota.observed_at)
    {
        desired.retain(|candidate| candidate.reachability != Reachability::Punch);
        return quota.next_refill_at;
    }
    shortage
        .withdraw_at
        .into_iter()
        .chain(quota.next_refill_at)
        .min()
}

async fn wait_for_change(
    mut observer: ObserverChanged,
    published: impl Future<Output = Option<u64>>,
    network: impl Future<Output = Option<u64>>,
    sleep: Option<impl Future<Output = ()>>,
) {
    let mut published = pin!(Some(published));
    let mut network = pin!(Some(network));
    let mut sleep = pin!(sleep);
    poll_fn(|cx| {
        if Pin::new(&mut observer).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if let Some(wait) = published.as_mut().as_pin_mut()
            && let Poll::Ready(version) = wait.poll(cx)
        {
            published.set(None);
            if version.is_some() {
                return Poll::Ready(());
            }
        }
        if let Some(wait) = network.as_mut().as_pin_mut()
            && let Poll::Ready(epoch) = wait.poll(cx)
        {
            network.set(None);
            if epoch.is_some() {
                return Poll::Ready(());
            }
        }
        if let Some(timer) = sleep.as_mut().as_pin_mut()
            && timer.poll(cx).is_ready()
        {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await
}

/// Synchronizes the entity's [publish table](yukari_connection::publish_table::PublishTable)
/// with `published_addresses` through `handle`.
///
/// When the available quota stays below one probe for `withdrawal_delay`
/// (zero for immediate withdrawal), withhold only punch candidates. Restore
/// them from the latest source when a probe is affordable again. Report only
/// actual local network changes via `network_changes`: these refill the bucket.
///
/// Run one publisher per connection and merge address sources before passing
/// them in. Each publisher replaces the whole publish table, so two of them
/// with different candidates keep undoing each other's changes.
///
/// Waits for Yukari to be enabled before reading either source. Stops when
/// negotiation disables Yukari or the connection closes, returning `Ok(())`.
///
/// # Errors
///
/// Returns the error from [`YukariEntityGuard::sync_desired`] if publication
/// fails, including when a candidate generation is exhausted.
pub async fn drive_entity_publisher<S, AL, P>(
    handle: ConnectionHandle<S>,
    published_addresses: P,
    network_changes: impl LocalNetworkChanges,
    withdrawal_delay: Duration,
) -> Result<(), EntityMutationError>
where
    S: SharedState + ConnectionState<Composition: YukariEntityAccess>,
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
{
    let mut shortfall = None;
    let mut previous_network = None;
    loop {
        let step = with_open_entity(&handle, |guard, _| match guard.negotiation() {
            Some(NegotiationState::Enabled { .. }) => {
                NegotiationStep::Publish(guard.observer_epoch())
            }
            Some(NegotiationState::Disabled) => NegotiationStep::Stop,
            None => NegotiationStep::Wait(guard.observer_changed()),
        });
        let epoch = match step {
            None | Some(NegotiationStep::Stop) => return Ok(()),
            Some(NegotiationStep::Wait(wait)) => {
                wait.await;
                continue;
            }
            Some(NegotiationStep::Publish(epoch)) => epoch,
        };
        let network = network_changes.network_epoch();
        let PublishedSnapshot {
            mut desired,
            version,
        } = PublishedSnapshot::collect::<AL>(&published_addresses);
        // Reading an external source may allow the connection to advance.
        // Recheck, synchronize and subscribe in the same loan.
        let step = with_open_entity(&handle, |guard, clock| {
            if guard.observer_epoch() != epoch {
                return PublicationStep::Reread;
            }
            if previous_network
                .replace(network)
                .is_some_and(|old| old != network)
            {
                guard.refill_quota_on_network_change();
                shortfall = None;
            }
            let Some(quota) = guard.probe_quota() else {
                return PublicationStep::Stop;
            };
            let Some(quota_epoch) = guard.probe_quota_epoch() else {
                return PublicationStep::Stop;
            };
            let deadline = publication_deadline(
                &mut shortfall,
                quota,
                quota_epoch,
                withdrawal_delay,
                &mut desired,
                |at, by| clock.checked_add(at, by),
            );
            if let Err(error) = guard.sync_desired(&desired) {
                return PublicationStep::Failed(error);
            }
            PublicationStep::Wait {
                observer: guard.observer_changed(),
                sleep: deadline.map(|at| clock.sleep_until(at)),
            }
        });
        drop(desired);
        match step {
            None | Some(PublicationStep::Stop) => return Ok(()),
            Some(PublicationStep::Failed(error)) => return Err(error),
            Some(PublicationStep::Reread) => continue,
            Some(PublicationStep::Wait { observer, sleep }) => {
                wait_for_change(
                    observer,
                    published_addresses.wait_published_change(version),
                    network_changes.wait_network_change(network),
                    sleep,
                )
                .await;
            }
        }
    }
}

mod client;
pub use client::{
    ClockOf, LinkOf, YukariClientAccess, drive_client_beside, drive_client_orchestrator,
    drive_client_with_locals,
};

#[cfg(test)]
mod tests;

mod probes;
pub use probes::{YukariEntityProbeAccess, drive_entity_probes, drive_entity_probes_with};
