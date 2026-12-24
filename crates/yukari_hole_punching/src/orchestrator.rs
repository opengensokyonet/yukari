//! Pure synchronous client orchestrator driving candidate selection, retry
//! backoff, local network change debouncing, keepalives, and consent timeouts.

use core::net::SocketAddr;
use core::ops::Sub;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use nitori_clock::MonotonicClock;
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::pair_path::PairAddresses;
use yukari_wire::reachability::Reachability;

use crate::policy::{OrchestratorConfig, select_pair_addresses};
use yukari_connection::candidate_table::{CandidateEntry, CandidateTable};
use yukari_connection::capabilities::{PairedPath, PathAbandonment, ProbeQuotaSnapshot};
use yukari_connection::pairing::ClientPairingCore;
use yukari_connection::policy::AddressFilterPolicy;
use yukari_connection::quota::{ProbeQuotaConfig, ProbeTokenBucket};

mod backoff;
mod refusals;
mod target_waits;

use backoff::BackoffState;
pub(crate) use refusals::AddressPair;
use refusals::Refusals;
use target_waits::TargetWaits;

/// Maximum number of unexpired retry backoff entries retained for addresses
/// that are no longer present in the current candidate table.
///
/// Entries for addresses still in the candidate table are already bounded by
/// the client's `max_candidate_addresses` limit and are always retained so
/// backing off cannot be defeated into a tight retry loop. Matches
/// [`yukari_connection::pairing::DEFAULT_MAX_WITHDRAWN_BLOCKS`] (1024), capping
/// memory for stale rotated addresses (~64–96 KiB for the
/// `BTreeMap<SocketAddr, BackoffState<I>>`, ~64–96 B per entry including map
/// node overhead) if a hostile server cycles addresses within the backoff
/// window while local path starts fail quickly without consuming probe quota.
const MAX_RETAINED_REMOVED_BACKOFFS: usize = 1024;

/// Local socket address paired with the external addresses observed for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSocketInfo {
    /// Local socket address used as the source of probes.
    pub local: SocketAddr,
    /// Externally observed addresses for `local`.
    pub external_observations: Vec<SocketAddr>,
}

impl LocalSocketInfo {
    /// Creates a [`LocalSocketInfo`].
    pub fn new(local: SocketAddr, external_observations: Vec<SocketAddr>) -> Self {
        Self {
            local,
            external_observations,
        }
    }
}

/// Action emitted by [`ClientOrchestrator::poll_actions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientOrchestratorAction {
    /// Start pairing toward `addresses` from `local` for candidate
    /// `(reachability, generation)`.
    ///
    /// The caller is responsible for allocating a `PathId`, calling
    /// [`ClientPairingCore::begin_pair`], and feeding back
    /// [`ClientOrchestrator::on_pair_started`].
    StartPair {
        /// Selected entity and client socket addresses.
        addresses: PairAddresses,
        /// Local socket address to probe from.
        local: SocketAddr,
        /// Advertised reachability of the candidate.
        reachability: Reachability,
        /// Observed candidate generation.
        generation: VarInt,
    },
    /// Send a keepalive probe/PING on validated direct `path_id`.
    PingPath {
        /// Validated direct path identifier.
        path_id: PathId,
    },
    /// Abandon `path_id` due to consent expiration.
    AbandonPath {
        /// Path identifier whose consent expired.
        path_id: PathId,
        /// Transport error code (`PATH_UNSTABLE_OR_POOR`).
        error: TransportErrorCode,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveDirectPath<I> {
    entity_addr: Option<SocketAddr>,
    last_new_ack_at: I,
    last_ping_sent_at: Option<I>,
}

pub(crate) enum PairBudget<I> {
    Batch(ProbeQuotaSnapshot<I>),
    Sequential(ProbeQuotaSnapshot<I>),
}

struct PairSelection<'a> {
    reserve_batch: bool,
    pairing: &'a ClientPairingCore,
    filter: AddressFilterPolicy,
    locals: &'a [LocalSocketInfo],
    available_bytes: u64,
    quota_config: ProbeQuotaConfig,
    target_retry_after: &'a BTreeMap<SocketAddr, Duration>,
}

struct QuotaDeferral {
    remaining_bytes: Option<u64>,
    earliest_target_retry: Option<Duration>,
}

/// Client-side orchestrator for pairing attempts, exponential retry backoff,
/// local network change debouncing, keepalives, and 30-second consent timeouts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientOrchestrator<I> {
    config: OrchestratorConfig,
    debounce_until: Option<I>,
    quota_wait_until: Option<I>,
    backoffs: BTreeMap<SocketAddr, BackoffState<I>>,
    refusals: Refusals<I>,
    target_waits: TargetWaits<I>,
    probing_paths: BTreeMap<PathId, SocketAddr>,
    active_paths: BTreeMap<PathId, ActiveDirectPath<I>>,
}

impl<I> ClientOrchestrator<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    /// Creates a new orchestrator governed by `config`.
    pub fn new(config: OrchestratorConfig) -> Self {
        Self {
            config,
            debounce_until: None,
            quota_wait_until: None,
            backoffs: BTreeMap::new(),
            refusals: Refusals::new(),
            target_waits: TargetWaits::new(),
            probing_paths: BTreeMap::new(),
            active_paths: BTreeMap::new(),
        }
    }

    /// Returns the orchestrator configuration.
    pub const fn config(&self) -> &OrchestratorConfig {
        &self.config
    }

    /// Records a local network change event, arming or pushing out the
    /// trailing-edge debounce deadline.
    ///
    /// If `clock.checked_add` overflows, the debounce deadline is gracefully
    /// omitted.
    pub fn on_local_network_change<C>(&mut self, clock: &C, now: I)
    where
        C: MonotonicClock<Instant = I>,
    {
        self.on_local_network_change_with(now, |at, by| clock.checked_add(at, by));
    }

    pub(crate) fn on_local_network_change_with(
        &mut self,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        self.debounce_until = checked_add(now, self.config.network_change_debounce());
    }

    /// Records that pairing on `path_id` toward `entity_addr` was started.
    pub fn on_pair_started(&mut self, path_id: PathId, entity_addr: SocketAddr, _now: I) {
        self.started(path_id, entity_addr);
    }

    pub(crate) fn started(&mut self, path_id: PathId, entity_addr: SocketAddr) {
        self.probing_paths.insert(path_id, entity_addr);
        if let Some(backoff) = self.backoffs.get_mut(&entity_addr) {
            backoff.deadline_armed = false;
        }
    }

    /// Records that pairing on `path_id` was started from `local`, from where
    /// the connection no longer refuses it.
    pub(crate) fn started_from(
        &mut self,
        path_id: PathId,
        local: SocketAddr,
        entity_addr: SocketAddr,
    ) {
        self.refusals.pair_started(local, entity_addr);
        self.started(path_id, entity_addr);
    }

    /// Names the pair of the link request under way, if any, for the next
    /// polls to keep to it.
    pub(crate) fn set_connecting(&mut self, connecting: Option<AddressPair>) {
        self.refusals.set_connecting(connecting);
    }

    /// Records that the peer forbids additional paths to its handshake
    /// address. The connection never lifts this, so neither a network change
    /// nor a new generation makes the address a choice again.
    pub(crate) fn on_handshake_address_forbidden(&mut self, entity_addr: SocketAddr) {
        self.refusals.forbid_handshake_address(entity_addr);
        self.backoffs.remove(&entity_addr);
    }

    /// Records that `entity_addr` is a preferred address, which the initial
    /// path has to migrate to before another path uses it from `local`.
    ///
    /// Other local ends remain a choice at once. This one is retried after
    /// the exponential backoff, as the initial path can leave it meanwhile.
    pub(crate) fn on_migration_required_with(
        &mut self,
        local: SocketAddr,
        entity_addr: SocketAddr,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        self.refusals
            .refuse_pair(local, entity_addr, &self.config, now, checked_add);
    }

    /// Records that `path_id` completed validation, moving it into active
    /// keepalive/consent monitoring and clearing any failure backoff for its
    /// candidate address.
    pub fn on_path_validated(&mut self, path_id: PathId, now: I) {
        // Validation can lift the limit on other addresses of the same target.
        self.target_waits.clear();
        let entity_addr = self.probing_paths.remove(&path_id).or_else(|| {
            self.active_paths
                .get(&path_id)
                .and_then(|active| active.entity_addr)
        });
        if let Some(addr) = entity_addr {
            self.backoffs.remove(&addr);
        }
        self.active_paths.insert(
            path_id,
            ActiveDirectPath {
                entity_addr,
                last_new_ack_at: now,
                last_ping_sent_at: None,
            },
        );
    }

    /// Records arrival of a newly acknowledging packet on `path_id`, resetting
    /// both keepalive and consent timers when `now > last_new_ack_at`.
    pub fn on_new_ack(&mut self, path_id: PathId, now: I) {
        if let Some(active) = self.active_paths.get_mut(&path_id)
            && now > active.last_new_ack_at
        {
            active.last_new_ack_at = now;
            active.last_ping_sent_at = None;
        }
    }

    /// Records that `path_id` has retired, clearing any remaining probing or
    /// active tracking without adding retry backoff.
    pub fn on_path_retired(&mut self, path_id: PathId) {
        self.probing_paths.remove(&path_id);
        self.active_paths.remove(&path_id);
    }

    /// Records that starting a pair attempt toward `entity_addr` failed before
    /// a path could be created, escalating exponential retry backoff so failed
    /// starts do not tight-loop.
    pub fn on_pair_start_failed<C>(&mut self, clock: &C, entity_addr: SocketAddr, now: I)
    where
        C: MonotonicClock<Instant = I>,
    {
        self.on_pair_start_failed_with(entity_addr, now, |at, by| clock.checked_add(at, by));
    }

    pub(crate) fn on_pair_start_failed_with(
        &mut self,
        entity_addr: SocketAddr,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        self.record_backoff_with(entity_addr, now, checked_add);
    }

    /// Records that executing a pair attempt was blocked by probe quota,
    /// arming or tightening the quota refill wake deadline by `wait` from `now`.
    ///
    /// If `clock.checked_add` overflows, the deadline update is gracefully
    /// omitted.
    pub fn on_quota_blocked<C>(&mut self, clock: &C, now: I, wait: Duration)
    where
        C: MonotonicClock<Instant = I>,
    {
        self.on_quota_blocked_with(now, wait, |at, by| clock.checked_add(at, by));
    }

    pub(crate) fn on_quota_blocked_with(
        &mut self,
        now: I,
        wait: Duration,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        if let Some(deadline) = checked_add(now, wait) {
            self.quota_wait_until = Some(match self.quota_wait_until {
                Some(cur) => cur.min(deadline),
                None => deadline,
            });
        }
    }

    /// Records that the mechanism refused a pairing toward `entity_addr` for
    /// lack of probe quota and asks to retry after `wait`. `quota` is read
    /// after the refusal.
    ///
    /// If the connection bucket can pay for the pairing, the limit on that one
    /// target refused it. Only this candidate then waits, and selection stays
    /// open for the others.
    pub(crate) fn on_quota_refused_with(
        &mut self,
        entity_addr: SocketAddr,
        reachability: Reachability,
        wait: Duration,
        quota: &ProbeQuotaSnapshot<I>,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        let now = quota.observed_at;
        if bytes_after_probe(quota.available_bytes, &quota.config, reachability).is_some() {
            self.target_waits
                .insert(entity_addr, checked_add(now, wait));
        } else {
            self.on_quota_blocked_with(now, wait, checked_add);
        }
    }

    fn record_backoff_with(
        &mut self,
        entity_addr: SocketAddr,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        let backoff = BackoffState::after_failure(
            self.backoffs.get(&entity_addr),
            &self.config,
            now,
            checked_add,
        );
        self.backoffs.insert(entity_addr, backoff);
    }

    /// Records failure or abandonment of `path_id`.
    ///
    /// When `error` is not `CANDIDATE_ADDRESS_WITHDRAWN`, escalates exponential
    /// retry backoff for the candidate address (`initial * 2^(n-1)`, capped at
    /// `max`) so persistently unreachable paths do not tight-loop on retries.
    pub fn on_path_failed_or_abandoned<C>(
        &mut self,
        clock: &C,
        path_id: PathId,
        error: Option<TransportErrorCode>,
        now: I,
    ) where
        C: MonotonicClock<Instant = I>,
    {
        self.on_path_failed_or_abandoned_with(path_id, error, now, |at, by| {
            clock.checked_add(at, by)
        });
    }

    pub(crate) fn on_path_failed_or_abandoned_with(
        &mut self,
        path_id: PathId,
        error: Option<TransportErrorCode>,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        let probing_addr = self.probing_paths.remove(&path_id);
        let active_addr = self
            .active_paths
            .remove(&path_id)
            .and_then(|active| active.entity_addr);

        if let Some(entity_addr) = probing_addr.or(active_addr)
            && error != Some(CANDIDATE_ADDRESS_WITHDRAWN)
        {
            self.record_backoff_with(entity_addr, now, checked_add);
        }
    }

    /// Advances orchestrator state up to `now` and returns actions for the
    /// caller to execute.
    ///
    /// Does not directly deduct `quota` for `StartPair` actions; the caller
    /// deducts when executing [`ClientPairingCore::begin_pair`] and notifies
    /// [`Self::on_pair_started`].
    ///
    /// `quota` covers the connection's bucket only. This method does not know
    /// the limit on each unvalidated target, so it can return a `StartPair`
    /// that the mechanism refuses. A host that drives the orchestrator itself
    /// should skip an entity address while
    /// [`YukariClientGuard::target_probe_retry_after`](yukari_connection::capabilities::YukariClientGuard::target_probe_retry_after)
    /// returns a wait for it.
    ///
    /// `address_filter` is the mechanism's own policy
    /// ([`YukariArgs::address_filter`](yukari_connection::YukariArgs::address_filter)),
    /// which selects the candidate and client addresses allowed to start a
    /// pair; the orchestrator keeps no copy of it.
    #[allow(
        clippy::too_many_arguments,
        reason = "the mechanism's state is passed in pieces, as it is held"
    )]
    pub fn poll_actions<C>(
        &mut self,
        clock: &C,
        now: I,
        candidates: &CandidateTable,
        pairing: &ClientPairingCore,
        quota: &mut ProbeTokenBucket<I>,
        address_filter: &AddressFilterPolicy,
        locals: &[LocalSocketInfo],
    ) -> Vec<ClientOrchestratorAction>
    where
        C: MonotonicClock<Instant = I>,
    {
        if self.finish_network_change(now) {
            quota.refill_on_local_network_change(now);
        }
        let budget = ProbeQuotaSnapshot {
            observed_at: now,
            available_bytes: quota.available_bytes(clock, now),
            config: *quota.config(),
            next_refill_at: quota.next_refill_at(clock),
        };
        let no_target_cooldowns = BTreeMap::new();
        self.poll_actions_with(
            candidates,
            pairing,
            PairBudget::Batch(budget),
            address_filter,
            locals,
            &no_target_cooldowns,
            |at, by| clock.checked_add(at, by),
        )
    }

    /// A completed debounce also tells the caller to refresh the live quota.
    pub(crate) fn finish_network_change(&mut self, now: I) -> bool {
        if self.debounce_until.is_some_and(|deadline| now >= deadline) {
            self.debounce_until = None;
            self.backoffs.clear();
            self.refusals.on_network_change();
            self.target_waits.clear();
            return true;
        }
        false
    }

    // Read only the paths this instance submitted. Notifications can coalesce
    // and a slow observer can see validation and abandonment together.
    pub(crate) fn refresh_paths(
        &mut self,
        paths: &mut BTreeMap<PathId, PairedPath<I>>,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) {
        paths.retain(|&id, path| {
            let facts = path.snapshot();
            self.refresh_path(id, facts, &mut checked_add)
        });
    }

    fn refresh_path(
        &mut self,
        id: PathId,
        facts: yukari_connection::capabilities::PairedPathSnapshot<I>,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> bool {
        if let Some(at) = facts.validated_at
            && self.probing_paths.contains_key(&id)
        {
            self.on_path_validated(id, at);
        }
        if let Some(reason) = facts.abandoned {
            let (at, error) = match reason {
                PathAbandonment::Peer { at, error } => (at, Some(error)),
                PathAbandonment::Local { at, .. }
                | PathAbandonment::ValidationFailed { at, .. }
                | PathAbandonment::CandidatesExhausted { at } => (at, None),
            };
            self.on_path_failed_or_abandoned_with(id, error, at, &mut checked_add);
            return false;
        }
        if facts.end.is_some() {
            self.on_path_retired(id);
            return false;
        }
        true
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the mechanism's state and per-target cooldowns are passed in pieces"
    )]
    pub(crate) fn poll_actions_with(
        &mut self,
        candidates: &CandidateTable,
        pairing: &ClientPairingCore,
        budget: PairBudget<I>,
        address_filter: &AddressFilterPolicy,
        locals: &[LocalSocketInfo],
        target_retry_after: &BTreeMap<SocketAddr, Duration>,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Vec<ClientOrchestratorAction> {
        let reserve_batch = matches!(budget, PairBudget::Batch(_));
        let quota = match budget {
            PairBudget::Batch(quota) | PairBudget::Sequential(quota) => quota,
        };
        let now = quota.observed_at;
        let mut actions = Vec::new();

        // 2. Check active direct paths for consent expiration and keepalives.
        let mut abandoned = Vec::new();
        for (&path_id, active) in &mut self.active_paths {
            let since_ack = elapsed_since(now, active.last_new_ack_at);
            if since_ack >= self.config.consent_timeout() {
                actions.push(ClientOrchestratorAction::AbandonPath {
                    path_id,
                    error: PATH_UNSTABLE_OR_POOR,
                });
                abandoned.push(path_id);
            } else if since_ack >= self.config.keepalive_interval() {
                let should_ping = match active.last_ping_sent_at {
                    None => true,
                    Some(last_ping) => {
                        elapsed_since(now, last_ping) >= self.config.keepalive_interval()
                    }
                };
                if should_ping {
                    active.last_ping_sent_at = Some(now);
                    actions.push(ClientOrchestratorAction::PingPath { path_id });
                }
            }
        }
        for path_id in abandoned {
            if let Some(active) = self.active_paths.remove(&path_id)
                && let Some(entity_addr) = active.entity_addr
            {
                self.record_backoff_with(entity_addr, now, &mut checked_add);
            }
        }

        // 3. Disarm any backoff deadlines that have arrived.
        for backoff in self.backoffs.values_mut() {
            backoff.disarm_if_due(now);
        }
        self.refusals.disarm_due(now);

        // 4. Select new candidates if not waiting in network change debounce.
        self.quota_wait_until = None;
        if self.debounce_until.is_some() {
            return actions;
        }

        let mut sorted = candidates.effective_candidates();
        let candidate_addrs: BTreeSet<SocketAddr> = sorted.iter().map(|e| e.address).collect();
        self.target_waits.retain_waiting(now, &candidate_addrs);
        self.backoffs.retain(|addr, backoff| {
            let expired = backoff
                .retry_after
                .is_none_or(|retry_after| now >= retry_after);
            !expired || candidate_addrs.contains(addr)
        });
        let removed_count = self
            .backoffs
            .keys()
            .filter(|addr| !candidate_addrs.contains(addr))
            .count();
        if removed_count > MAX_RETAINED_REMOVED_BACKOFFS {
            let excess = removed_count - MAX_RETAINED_REMOVED_BACKOFFS;
            // All remaining removed entries have `Some(retry_after) > Some(now)`
            // after `retain` above; evict the earliest-expiring ones first.
            let mut removed: Vec<(Option<I>, SocketAddr)> = self
                .backoffs
                .iter()
                .filter(|(addr, _)| !candidate_addrs.contains(addr))
                .map(|(&addr, backoff)| (backoff.retry_after, addr))
                .collect();
            removed.select_nth_unstable(excess);
            for &(_, addr) in &removed[..excess] {
                self.backoffs.remove(&addr);
            }
        }

        self.refusals.retain_current(&candidate_addrs, locals);

        sorted.sort_by_key(|entry| {
            // In a sequential search, two slow failures could otherwise
            // alternate forever ahead of a third address. Try fresh choices
            // first, then the retries that have waited longest.
            let retry = if reserve_batch {
                None
            } else {
                self.backoffs
                    .get(&entry.address)
                    .and_then(|b| b.retry_after)
            };
            (
                retry,
                orchestrator_priority(entry.reachability),
                entry.address,
            )
        });

        let selection = PairSelection {
            reserve_batch,
            pairing,
            filter: *address_filter,
            locals,
            available_bytes: quota.available_bytes,
            quota_config: quota.config,
            target_retry_after,
        };
        let deferral = self.select_pairs(now, &sorted, selection, &mut actions);
        let bucket_wait = deferral.remaining_bytes.and_then(|remaining| {
            quota.next_refill_at.or_else(|| {
                (remaining < quota.config.capacity())
                    .then(|| checked_add(now, quota.config.refill_interval()))
                    .flatten()
            })
        });
        let target_wait = deferral
            .earliest_target_retry
            .and_then(|wait| checked_add(now, wait));
        self.quota_wait_until = match (bucket_wait, target_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };

        actions
    }

    // Return quota deferral signals only when connection quota or per-target
    // prepayment limits deferred an eligible pair. The mechanism checks and
    // charges each attempt when it actually starts.
    fn select_pairs(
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

            let predicted = target_retry_after.get(&entry.address).copied();
            if predicted.is_some() || self.target_waits.contains(&entry.address) {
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

    /// Returns the earliest upcoming timer deadline across debounce, pending
    /// retry backoffs, quota refill waits, keepalive pings, and consent timeouts.
    ///
    /// Deadlines whose addition overflows `clock.checked_add` are gracefully
    /// omitted.
    pub fn next_deadline<C>(&self, clock: &C) -> Option<I>
    where
        C: MonotonicClock<Instant = I>,
    {
        self.next_deadline_with(|at, by| clock.checked_add(at, by))
    }

    pub(crate) fn next_deadline_with(
        &self,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Option<I> {
        let mut earliest = self.debounce_until;
        if let Some(refill_at) = self.quota_wait_until {
            earliest = min_opt(earliest, refill_at);
        }

        let backoffs = self
            .backoffs
            .iter()
            .filter_map(|(&addr, backoff)| Some((addr, backoff.armed_deadline()?)));
        for (addr, retry_after) in backoffs.chain(self.refusals.armed_deadlines()) {
            if self.probing_paths.values().any(|&a| a == addr)
                || self
                    .active_paths
                    .values()
                    .any(|p| p.entity_addr == Some(addr))
            {
                continue;
            }
            earliest = min_opt(earliest, retry_after);
        }

        for active in self.active_paths.values() {
            let consent_at = checked_add(active.last_new_ack_at, self.config.consent_timeout());
            let ack_keepalive =
                checked_add(active.last_new_ack_at, self.config.keepalive_interval());
            let ping_at = match active.last_ping_sent_at {
                None => ack_keepalive,
                Some(last_ping) => match (
                    ack_keepalive,
                    checked_add(last_ping, self.config.keepalive_interval()),
                ) {
                    (Some(ack_next), Some(ping_next)) => Some(ack_next.max(ping_next)),
                    _ => None,
                },
            };
            let path_deadline = match (ping_at, consent_at) {
                (Some(p), Some(c)) => Some(p.min(c)),
                (Some(p), None) => Some(p),
                (None, Some(c)) => Some(c),
                (None, None) => None,
            };
            if let Some(deadline) = path_deadline {
                earliest = min_opt(earliest, deadline);
            }
        }

        earliest
    }
}

/// Bytes left in the connection bucket after one probe, or `None` if the probe
/// would cut into the reserve for `reachability`.
fn bytes_after_probe(
    available_bytes: u64,
    config: &ProbeQuotaConfig,
    reachability: Reachability,
) -> Option<u64> {
    available_bytes
        .checked_sub(config.prepaid_per_probe())
        .filter(|&left| left >= config.reserve().for_reachability(reachability))
}

const fn orchestrator_priority(reachability: Reachability) -> u8 {
    match reachability {
        Reachability::Open => 0,
        Reachability::Punch => 1,
        Reachability::Relay => 2,
    }
}

fn elapsed_since<I>(now: I, since: I) -> Duration
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    if now > since {
        now - since
    } else {
        Duration::ZERO
    }
}

fn min_opt<I: Ord + Copy>(current: Option<I>, candidate: I) -> Option<I> {
    Some(match current {
        None => candidate,
        Some(existing) => existing.min(candidate),
    })
}

#[cfg(test)]
mod tests;
