//! Selection of the candidates to pair with the quota at hand.

use core::net::SocketAddr;
use core::ops::Sub;
use core::time::Duration;
use std::collections::BTreeMap;

use yukari_connection::candidate_table::CandidateEntry;
use yukari_connection::pairing::ClientPairingCore;
use yukari_connection::policy::AddressFilterPolicy;
use yukari_connection::quota::ProbeQuotaConfig;
use yukari_wire::reachability::Reachability;

use crate::policy::select_pair_addresses;

use super::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo, min_opt};

pub(super) struct PairSelection<'a> {
    pub(super) reserve_batch: bool,
    pub(super) pairing: &'a ClientPairingCore,
    pub(super) filter: AddressFilterPolicy,
    pub(super) locals: &'a [LocalSocketInfo],
    pub(super) available_bytes: u64,
    pub(super) quota_config: ProbeQuotaConfig,
    pub(super) target_retry_after: &'a BTreeMap<SocketAddr, Duration>,
}

pub(super) struct QuotaDeferral {
    pub(super) remaining_bytes: Option<u64>,
    pub(super) earliest_target_retry: Option<Duration>,
}

impl<I> ClientOrchestrator<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    // Return quota deferral signals only when connection quota or per-target
    // prepayment limits deferred an eligible pair. The mechanism checks and
    // charges each attempt when it actually starts.
    pub(super) fn select_pairs(
        &self,
        now: I,
        sorted: &[CandidateEntry],
        selection: PairSelection<'_>,
        actions: &mut Vec<ClientOrchestratorAction>,
    ) -> QuotaDeferral {
        let PairSelection {
            reserve_batch,
            pairing,
            filter,
            locals,
            available_bytes,
            quota_config,
            target_retry_after,
        } = selection;
        let mut virtual_tokens = available_bytes;
        let mut deferred_by_quota = false;
        let mut earliest_target_retry: Option<Duration> = None;

        for entry in sorted {
            if !filter.is_allowed(entry.address) {
                continue;
            }
            if self.probing_paths.values().any(|&a| a == entry.address) {
                continue;
            }
            if self
                .active_paths
                .values()
                .any(|p| p.entity_addr == Some(entry.address))
            {
                continue;
            }
            if self.refusals.is_forbidden(entry.address) {
                continue;
            }
            if pairing.is_withdrawn_blocked(entry.address, entry.generation) {
                continue;
            }
            if self
                .backoffs
                .get(&entry.address)
                .is_some_and(|backoff| backoff.is_waiting(now))
            {
                continue;
            }

            let chosen = self
                .refusals
                .choose_local(entry.address, now, locals, |info| {
                    select_pair_addresses(
                        entry.address,
                        info.local,
                        &info.external_observations,
                        &filter,
                    )
                    .map(|addresses| (addresses, info.local))
                });
            let Some((addresses, local)) = chosen else {
                continue;
            };

            // The target's allowance can also be spent by another driver or by
            // the host. The request under way goes on: the allowance may be
            // back when its link is, and the connection checks it then.
            let under_way = self.refusals.is_connecting(local, entry.address);
            let predicted = target_retry_after.get(&entry.address).copied();
            if !under_way && (predicted.is_some() || self.target_waits.contains(&entry.address)) {
                let refused = self.target_waits.remaining(&entry.address, now);
                if let Some(wait) = predicted.max(refused) {
                    earliest_target_retry = min_opt(earliest_target_retry, wait);
                }
                continue;
            }

            let Some(after_virtual) =
                bytes_after_probe(virtual_tokens, &quota_config, entry.reachability)
            else {
                deferred_by_quota = true;
                continue;
            };

            // Only a batch needs to fit as a whole. A sequential driver
            // keeps one eligible request alive and refreshes after admission.
            if reserve_batch {
                virtual_tokens = after_virtual;
            }
            actions.push(ClientOrchestratorAction::StartPair {
                addresses,
                local,
                reachability: entry.reachability,
                generation: entry.generation,
            });
        }

        QuotaDeferral {
            remaining_bytes: deferred_by_quota.then_some(virtual_tokens),
            earliest_target_retry,
        }
    }
}

/// Bytes left in the connection bucket after one probe, or `None` if the probe
/// would cut into the reserve for `reachability`.
pub(super) fn bytes_after_probe(
    available_bytes: u64,
    config: &ProbeQuotaConfig,
    reachability: Reachability,
) -> Option<u64> {
    available_bytes
        .checked_sub(config.prepaid_per_probe())
        .filter(|&left| left >= config.reserve().for_reachability(reachability))
}

pub(super) const fn orchestrator_priority(reachability: Reachability) -> u8 {
    match reachability {
        Reachability::Open => 0,
        Reachability::Punch => 1,
        Reachability::Relay => 2,
    }
}
