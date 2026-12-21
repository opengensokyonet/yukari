//! Shared checks and mutations behind Yukari capabilities.

use core::{future::Future, net::SocketAddr, ops::Sub, time::Duration};
use nitori_hetero::sum::Sum;
use sakuya_connection::v1::{
    amplification::AddressValidation, application_handles::atomic_caps::CandidateLinkOptions,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;
use snafu::ResultExt as _;
use yukari_wire::{frame::pair_path::PairAddresses, reachability::Reachability};

use crate::{
    capabilities::{BeginPairAndProbeError, ProbeQuotaSnapshot, begin_pair_and_probe_error},
    driver_state::YukariState,
    policy::AddressFilterPolicy,
    publish_table::wire_address,
    quota::ProbeTokenBucket,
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

pub(super) fn quota_snapshot<C: nitori_clock::MonotonicClock>(
    quota: &ProbeTokenBucket<C::Instant>,
    clock: &nitori_driver::need::LentClock<C>,
) -> ProbeQuotaSnapshot<C::Instant> {
    let mut quota = quota.clone();
    let observed_at = clock.now();
    ProbeQuotaSnapshot {
        observed_at,
        available_bytes: quota
            .available_bytes_with(observed_at, |at, by| clock.checked_add(at, by)),
        config: *quota.config(),
        next_refill_at: quota.next_refill_at_with(|at, by| clock.checked_add(at, by)),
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

fn wire_pair(addresses: PairAddresses) -> PairAddresses {
    match addresses {
        PairAddresses::V4 { .. } => addresses,
        PairAddresses::V6 { entity, client } => PairAddresses::V6 {
            entity: core::net::SocketAddrV6::new(*entity.ip(), entity.port(), 0, 0),
            client: core::net::SocketAddrV6::new(*client.ip(), client.port(), 0, 0),
        },
    }
}

/// Validates candidate, address-filter, withdrawn-block, and link-peer
/// invariants and pre-checks client probe quota without debiting the bucket.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_and_precheck_client_pair<I, C>(
    state: &mut YukariState<I>,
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
    let addresses = wire_pair(addresses);
    if link_peer_addr.map(wire_address) != Some(addresses.entity()) {
        return Err(BeginPairAndProbeError::LinkPeerMismatch {
            expected: addresses.entity(),
        });
    }
    if !client.address_filter.is_allowed(addresses.entity()) {
        return Err(BeginPairAndProbeError::AddressFiltered {
            address: addresses.entity(),
        });
    }
    // The caller chooses what to disclose. Only fixed exclusions apply here.
    if !AddressFilterPolicy::new(true).is_allowed(addresses.client()) {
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
pub(crate) fn commit_client_pair_started_prechecked<I>(
    state: &mut YukariState<I>,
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
    let addresses = wire_pair(addresses);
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

#[cfg(test)]
mod tests;
