//! Shared checks and mutations behind Yukari capabilities.

use core::{future::Future, net::SocketAddr, ops::Sub, time::Duration};
use nitori_hetero::sum::Sum;
use sakuya_connection::v1::{
    amplification::AddressValidation, application_handles::atomic_caps::CandidateLinkOptions,
};
use sakuya_link::LinkId;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::ResultExt as _;
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use crate::{
    capabilities::{
        BeginPairAndProbeError, EntityMutationError, begin_pair_and_probe_error,
        entity_mutation_error,
    },
    driver_state::YukariState,
    local_addr::LocalSocketAddr,
    publish_table::PublishedCandidate,
};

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

/// Check that a submitted link is beside the source that carried this
/// connection. Compare the ends and binding explicitly: the two link
/// identities themselves can differ.
pub(super) fn matches_beside<Local: Eq, Peer: Sum + Eq + 'static>(
    source: &LinkId<Local, Peer>,
    candidate: &LinkId<Local, Peer>,
    address: SocketAddr,
) -> bool {
    source.binding == candidate.binding
        && source.local == candidate.local
        && source
            .peer
            .try_inject_same_alternative(address)
            .is_ok_and(|peer| peer == candidate.peer)
}

/// PAIR_PATH may carry a NAT mapping. Check the actual local end
/// against the connection's links without comparing it to the mapping.
pub(super) fn validate_client_source<'a, Local, Peer, C>(
    mut sources: impl Iterator<Item = &'a LinkId<Local, Peer>>,
    candidate: &LinkId<Local, Peer>,
    address: SocketAddr,
) -> Result<(), BeginPairAndProbeError<C>>
where
    Local: LocalSocketAddr + Eq + 'a,
    Peer: Sum + Eq + 'static,
{
    if candidate
        .local
        .as_socket_addr()
        .is_some_and(|local| local.is_ipv4() == address.is_ipv4())
        && sources.any(|source| matches_beside(source, candidate, address))
    {
        Ok(())
    } else {
        Err(BeginPairAndProbeError::LinkSourceMismatch)
    }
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

#[cfg(test)]
mod tests;
