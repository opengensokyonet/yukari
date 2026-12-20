//! Shared orchestration and wait helpers reused by both the built-in
//! `OrchestratorPart` and the external async drivers.

use core::{
    future::{Future, poll_fn},
    net::SocketAddr,
    ops::Sub,
    pin::{Pin, pin},
    task::{Poll, Waker},
    time::Duration,
};

use nitori_hetero::sum::Sum;
use sakuya_connection::v1::{
    amplification::AddressValidation, application_handles::atomic_caps::CandidateLinkOptions,
};
use sakuya_link::Link;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::ResultExt as _;
use yukari_address::{
    external_lookup::ExternalAddressLookup, network_change::LocalNetworkChanges,
    published::PublishedCandidateAddresses,
};
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use crate::{
    capabilities::{
        BeginPairAndProbeError, EntityMutationError, begin_pair_and_probe_error,
        entity_mutation_error,
    },
    driver_state::{YukariMechanismEvent, YukariState},
    orchestrator::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo},
    publish_table::{PublishedCandidate, reachability_from_candidate_kind},
};

/// Outcome of polling wait triggers in an orchestrator or publisher loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitOutcome {
    Continue,
    Stop,
}

/// Snapshot of per-local external address observations and their versions.
pub(crate) struct CollectedExternalAddresses {
    pub(crate) locals: Vec<LocalSocketInfo>,
    pub(crate) versions: Vec<(SocketAddr, u64)>,
}

/// Ask for a link to a pairing address using the current link's kind of
/// peer. A socket address in a different member of the sum would select
/// a different kind of link, so in that case do not start an attempt.
pub(crate) fn connect_beside<Peer: Sum + 'static, Attempt: Future>(
    current_peer: &Peer,
    address: SocketAddr,
    connect: impl FnOnce(Peer) -> Option<Attempt>,
) -> Option<Attempt> {
    let peer = current_peer.try_inject_same_alternative(address).ok()?;
    connect(peer)
}

/// Collects desired [`PublishedCandidate`] entries from `published` along with
/// the snapshot version.
pub(crate) fn collect_published_candidates<AL, Local>(
    published: &impl PublishedCandidateAddresses<AL>,
) -> (Vec<PublishedCandidate<Local>>, u64)
where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    Local: Sum + 'static,
{
    let mut desired = Vec::new();
    let version = published.visit_published_candidates(|candidate| {
        desired.push(PublishedCandidate {
            address: *candidate.address(),
            // a local that the link's local end has no place for is no local
            local: candidate
                .local()
                .copied()
                .and_then(|local| Local::try_inject(local).ok()),
            reachability: reachability_from_candidate_kind(candidate.kind()),
        });
    });
    (desired, version)
}

/// Collects external observations and snapshot versions for each address in
/// `local_addrs`.
pub(crate) fn collect_external_addresses<AL>(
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

/// Deduplicates socket addresses while preserving first-seen order.
pub(crate) fn deduplicate_socket_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in addrs {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Atomically drains pending events from `state`, feeds active-path ACK times,
/// and polls `orchestrator` for new actions.
pub(crate) fn step_client_orchestrator<I, Local>(
    state: &mut YukariState<I, Local>,
    orchestrator: &mut ClientOrchestrator<I>,
    locals: &[LocalSocketInfo],
    active_ack_times: impl IntoIterator<Item = (PathId, I)>,
    now: I,
    mut checked_add: impl FnMut(I, Duration) -> Option<I>,
) -> Vec<ClientOrchestratorAction>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    let events = state.drain_events();
    let Some(client) = state.client_mut() else {
        return Vec::new();
    };
    for event in events {
        match event {
            YukariMechanismEvent::PathValidated { path_id } => {
                orchestrator.on_path_validated(path_id, now);
            }
            YukariMechanismEvent::PathAbandoned { path_id, error } => {
                orchestrator.on_path_failed_or_abandoned_with(
                    path_id,
                    error,
                    now,
                    &mut checked_add,
                );
            }
            YukariMechanismEvent::PathRetired { path_id } => {
                orchestrator.on_path_retired(path_id);
            }
            YukariMechanismEvent::Enabled { .. }
            | YukariMechanismEvent::Disabled
            | YukariMechanismEvent::CandidatesChanged
            | YukariMechanismEvent::PairingRequested { .. } => {}
        }
    }
    for (path_id, ack_at) in active_ack_times {
        if client.tracked_paths.contains(&path_id) {
            orchestrator.on_new_ack(path_id, ack_at);
        }
    }
    orchestrator.poll_actions_with(
        now,
        &client.candidates,
        &client.pairing,
        &mut client.quota,
        &client.address_filter,
        locals,
        checked_add,
    )
}

/// Validates candidate, address-filter, withdrawn-block, and link-peer
/// invariants and pre-checks client probe quota without debiting the bucket.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_and_precheck_client_pair<I, Local, C>(
    state: &mut YukariState<I, Local>,
    link_peer_addr: Option<SocketAddr>,
    addresses: PairAddresses,
    reachability: Reachability,
    generation: VarInt,
    now: I,
    checked_add: impl FnMut(I, Duration) -> Option<I>,
) -> Result<(u64, I), BeginPairAndProbeError<C>>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    let Some(client) = state.client_mut() else {
        return Err(BeginPairAndProbeError::NotEnabled);
    };
    if link_peer_addr != Some(addresses.entity()) {
        return Err(BeginPairAndProbeError::LinkPeerMismatch {
            expected: addresses.entity(),
        });
    }
    if !client.address_filter.is_allowed(addresses.entity()) {
        return Err(BeginPairAndProbeError::AddressFiltered {
            address: addresses.entity(),
        });
    }
    if !client.address_filter.is_allowed(addresses.client()) {
        return Err(BeginPairAndProbeError::AddressFiltered {
            address: addresses.client(),
        });
    }
    let Some(entry) = client
        .candidates
        .effective_candidates()
        .into_iter()
        .find(|entry| entry.address == addresses.entity())
    else {
        return Err(BeginPairAndProbeError::CandidateNotFound {
            address: addresses.entity(),
        });
    };
    if entry.reachability != reachability || entry.generation != generation {
        return Err(BeginPairAndProbeError::CandidateMismatch {
            address: addresses.entity(),
        });
    }
    if client
        .pairing
        .is_withdrawn_blocked(addresses.entity(), generation)
    {
        return Err(BeginPairAndProbeError::CandidateWithdrawnBlocked {
            address: addresses.entity(),
            generation,
        });
    }
    let prepaid = client
        .quota
        .check_charge_client_with(now, reachability, checked_add)
        .context(begin_pair_and_probe_error::QuotaExhaustedSnafu)?;
    Ok((prepaid, now))
}

/// Link-path start options used for client candidate pairing probes.
pub(crate) const fn candidate_link_options(amplification_prepayment: u64) -> CandidateLinkOptions {
    CandidateLinkOptions {
        amplification_prepayment,
        validation: Some(AddressValidation::NotValidated),
        peer_address_may_change: true,
        peer_switched_local_id: false,
        activate_on_validation: true,
    }
}

/// Commits prechecked client pairing state, quota debit, and path tracking
/// after a candidate link path was claimed and added.
pub(crate) fn commit_client_pair_started_prechecked<I, Local>(
    state: &mut YukariState<I, Local>,
    path_id: PathId,
    addresses: PairAddresses,
    reachability: Reachability,
    generation: VarInt,
    now: I,
    checked_add: impl FnMut(I, Duration) -> Option<I>,
) where
    I: Ord + Copy + Sub<Output = Duration>,
{
    let Some(client) = state.client_mut() else {
        debug_assert!(false, "prechecked client pair state must remain enabled");
        return;
    };
    let result = client.pairing.begin_pair_with(
        path_id,
        addresses,
        reachability,
        generation,
        &mut client.quota,
        now,
        checked_add,
    );
    debug_assert!(
        result.is_ok(),
        "prechecked client pair invariants must hold"
    );
    if result.is_ok() {
        state.record_client_pair_started(path_id, addresses.entity());
    }
}

/// Synchronizes the entity publish table toward `desired` and returns whether
/// outbound Yukari control frames are now pending.
pub(crate) fn sync_entity_desired<I, Local>(
    state: &mut YukariState<I, Local>,
    desired: &[PublishedCandidate<Local>],
) -> Result<bool, EntityMutationError>
where
    Local: Clone + PartialEq,
{
    let entity = state.entity_mut().ok_or(EntityMutationError::NotEnabled)?;
    entity
        .publish_table
        .sync_desired(desired)
        .context(entity_mutation_error::PublishSnafu)?;
    Ok(state.has_pending_control())
}

/// Awaits `fut` until completion or until `poll_not_closed` reports that the
/// connection is closing/closed.
pub(crate) async fn await_with_close_watch<F>(
    fut: F,
    mut poll_not_closed: impl FnMut(&Waker) -> bool,
) -> Option<F::Output>
where
    F: Future,
{
    let mut fut = pin!(fut);
    poll_fn(|cx| {
        if !poll_not_closed(cx.waker()) {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Waits for any client orchestrator wakeup source: connection close/event/waker,
/// local network epoch advance, external observation change, or timer deadline.
pub(crate) async fn wait_client_triggers<AL, N, E, Sleep>(
    network_changes: &N,
    seen_epoch: u64,
    external_lookup: &E,
    ext_versions: &[(SocketAddr, u64)],
    sleep: Option<Sleep>,
    mut poll_connection: impl FnMut(&Waker) -> Poll<WaitOutcome>,
) -> WaitOutcome
where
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
        if let Poll::Ready(outcome) = poll_connection(cx.waker()) {
            return Poll::Ready(outcome);
        }

        if let Some(fut) = net_fut.as_mut().as_pin_mut()
            && let Poll::Ready(changed) = fut.poll(cx)
        {
            net_fut.set(None);
            if changed.is_some() {
                return Poll::Ready(WaitOutcome::Continue);
            }
        }

        for slot in &mut ext_futs {
            if let Some(fut) = slot.as_mut()
                && let Poll::Ready(changed) = fut.as_mut().poll(cx)
            {
                *slot = None;
                if changed.is_some() {
                    return Poll::Ready(WaitOutcome::Continue);
                }
            }
        }

        if let Some(fut) = sleep_fut.as_mut().as_pin_mut()
            && fut.poll(cx).is_ready()
        {
            sleep_fut.set(None);
            return Poll::Ready(WaitOutcome::Continue);
        }

        Poll::Pending
    })
    .await
}

/// Waits for either connection close or a published candidate set change.
pub(crate) async fn wait_entity_triggers<AL, P>(
    published: &P,
    seen_version: u64,
    mut poll_connection: impl FnMut(&Waker) -> Poll<WaitOutcome>,
) -> WaitOutcome
where
    AL: Link<Local = SocketAddr, Peer = SocketAddr>,
    P: PublishedCandidateAddresses<AL>,
{
    let mut pub_fut = pin!(Some(published.wait_published_change(seen_version)));
    poll_fn(|cx| {
        if let Poll::Ready(outcome) = poll_connection(cx.waker()) {
            return Poll::Ready(outcome);
        }
        if let Some(fut) = pub_fut.as_mut().as_pin_mut()
            && let Poll::Ready(changed) = fut.poll(cx)
        {
            pub_fut.set(None);
            if changed.is_some() {
                return Poll::Ready(WaitOutcome::Continue);
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests;
