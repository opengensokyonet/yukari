//! Pure synchronous client orchestrator driving candidate selection, retry
//! backoff, local network change debouncing, keepalives, and consent timeouts.

use core::net::SocketAddr;
use core::ops::{Add, Sub};
use core::time::Duration;
use std::collections::BTreeMap;

use sakuya_var_int::VarInt;
use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
use yukari_wire::frame::pair_path::PairAddresses;
use yukari_wire::reachability::Reachability;

use crate::candidate_table::CandidateTable;
use crate::pairing::ClientPairingCore;
use crate::policy::{OrchestratorConfig, select_pair_addresses};
use crate::quota::ProbeTokenBucket;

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
struct BackoffState<I> {
    failures: u32,
    retry_after: I,
    deadline_armed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveDirectPath<I> {
    entity_addr: Option<SocketAddr>,
    last_new_ack_at: I,
    last_ping_sent_at: Option<I>,
}

/// Client-side orchestrator for pairing attempts, exponential retry backoff,
/// local network change debouncing, keepalives, and 30-second consent timeouts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientOrchestrator<I> {
    config: OrchestratorConfig,
    debounce_until: Option<I>,
    quota_wait_until: Option<I>,
    backoffs: BTreeMap<SocketAddr, BackoffState<I>>,
    probing_paths: BTreeMap<PathId, SocketAddr>,
    active_paths: BTreeMap<PathId, ActiveDirectPath<I>>,
}

impl<I> ClientOrchestrator<I>
where
    I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
{
    /// Creates a new orchestrator governed by `config`.
    pub fn new(config: OrchestratorConfig) -> Self {
        Self {
            config,
            debounce_until: None,
            quota_wait_until: None,
            backoffs: BTreeMap::new(),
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
    pub fn on_local_network_change(&mut self, now: I) {
        self.debounce_until = Some(now + self.config.network_change_debounce());
    }

    /// Records that pairing on `path_id` toward `entity_addr` was started.
    pub fn on_pair_started(&mut self, path_id: PathId, entity_addr: SocketAddr, _now: I) {
        self.probing_paths.insert(path_id, entity_addr);
        if let Some(backoff) = self.backoffs.get_mut(&entity_addr) {
            backoff.deadline_armed = false;
        }
    }

    /// Records that `path_id` completed validation, moving it into active
    /// keepalive/consent monitoring and clearing any failure backoff for its
    /// candidate address.
    pub fn on_path_validated(&mut self, path_id: PathId, now: I) {
        let entity_addr = self.probing_paths.remove(&path_id);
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
    /// both keepalive and consent timers.
    pub fn on_new_ack(&mut self, path_id: PathId, now: I) {
        if let Some(active) = self.active_paths.get_mut(&path_id) {
            if now > active.last_new_ack_at {
                active.last_new_ack_at = now;
            }
            active.last_ping_sent_at = None;
        }
    }

    fn record_backoff(&mut self, entity_addr: SocketAddr, now: I) {
        let failures = self
            .backoffs
            .get(&entity_addr)
            .map_or(1, |b| b.failures.saturating_add(1));
        let delay = compute_backoff(
            self.config.retry_backoff_initial(),
            self.config.retry_backoff_max(),
            failures,
        );
        self.backoffs.insert(
            entity_addr,
            BackoffState {
                failures,
                retry_after: now + delay,
                deadline_armed: true,
            },
        );
    }

    /// Records failure or abandonment of `path_id`.
    ///
    /// When `error` is not `CANDIDATE_ADDRESS_WITHDRAWN`, escalates exponential
    /// retry backoff for the candidate address (`initial * 2^(n-1)`, capped at
    /// `max`) so persistently unreachable paths do not tight-loop on retries.
    pub fn on_path_failed_or_abandoned(
        &mut self,
        path_id: PathId,
        error: Option<TransportErrorCode>,
        now: I,
    ) {
        let probing_addr = self.probing_paths.remove(&path_id);
        let active_addr = self
            .active_paths
            .remove(&path_id)
            .and_then(|active| active.entity_addr);

        if let Some(entity_addr) = probing_addr.or(active_addr)
            && error != Some(CANDIDATE_ADDRESS_WITHDRAWN)
        {
            self.record_backoff(entity_addr, now);
        }
    }

    /// Advances orchestrator state up to `now` and returns actions for the
    /// caller to execute.
    ///
    /// Does not directly deduct `quota` for `StartPair` actions; the caller
    /// deducts when executing [`ClientPairingCore::begin_pair`] and notifies
    /// [`Self::on_pair_started`].
    pub fn poll_actions(
        &mut self,
        now: I,
        candidates: &CandidateTable,
        pairing: &ClientPairingCore,
        quota: &mut ProbeTokenBucket<I>,
        locals: &[LocalSocketInfo],
    ) -> Vec<ClientOrchestratorAction> {
        let mut actions = Vec::new();

        // 1. Complete local network change debounce if elapsed.
        if let Some(deadline) = self.debounce_until
            && now >= deadline
        {
            self.debounce_until = None;
            quota.refill_on_local_network_change(now);
            self.backoffs.clear();
        }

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
                self.record_backoff(entity_addr, now);
            }
        }

        // 3. Disarm any backoff deadlines that have arrived.
        for backoff in self.backoffs.values_mut() {
            if now >= backoff.retry_after {
                backoff.deadline_armed = false;
            }
        }

        // 4. Select new candidates if not waiting in network change debounce.
        self.quota_wait_until = None;
        if self.debounce_until.is_some() {
            return actions;
        }

        let mut sorted = candidates.effective_candidates();
        sorted.sort_by_key(|entry| (orchestrator_priority(entry.reachability), entry.address));

        let prepaid = quota.config().prepaid_per_probe();
        let mut virtual_tokens = quota.available_bytes(now);
        let filter = self.config.address_filter();
        let mut deferred_by_quota = false;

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
            if pairing.is_withdrawn_blocked(entry.address, entry.generation) {
                continue;
            }
            if self
                .backoffs
                .get(&entry.address)
                .is_some_and(|b| now < b.retry_after)
            {
                continue;
            }

            let Some((addresses, local)) = locals.iter().find_map(|info| {
                select_pair_addresses(
                    entry.address,
                    info.local,
                    &info.external_observations,
                    &filter,
                )
                .map(|addresses| (addresses, info.local))
            }) else {
                continue;
            };

            let reserve = quota
                .config()
                .reserve()
                .for_reachability(entry.reachability);
            let Some(after_virtual) = virtual_tokens.checked_sub(prepaid) else {
                deferred_by_quota = true;
                continue;
            };
            if after_virtual < reserve {
                deferred_by_quota = true;
                continue;
            }

            virtual_tokens = after_virtual;
            actions.push(ClientOrchestratorAction::StartPair {
                addresses,
                local,
                reachability: entry.reachability,
                generation: entry.generation,
            });
        }

        if deferred_by_quota {
            self.quota_wait_until = quota.next_refill_at();
        }

        actions
    }

    /// Returns the earliest upcoming timer deadline across debounce, pending
    /// retry backoffs, quota refill waits, keepalive pings, and consent timeouts.
    pub fn next_deadline(&self) -> Option<I> {
        let mut earliest = self.debounce_until;
        if let Some(refill_at) = self.quota_wait_until {
            earliest = min_opt(earliest, refill_at);
        }

        for (&addr, backoff) in &self.backoffs {
            if !backoff.deadline_armed {
                continue;
            }
            if self.probing_paths.values().any(|&a| a == addr)
                || self
                    .active_paths
                    .values()
                    .any(|p| p.entity_addr == Some(addr))
            {
                continue;
            }
            earliest = min_opt(earliest, backoff.retry_after);
        }

        for active in self.active_paths.values() {
            let consent_at = active.last_new_ack_at + self.config.consent_timeout();
            let ack_keepalive = active.last_new_ack_at + self.config.keepalive_interval();
            let ping_at = match active.last_ping_sent_at {
                None => ack_keepalive,
                Some(last_ping) => ack_keepalive.max(last_ping + self.config.keepalive_interval()),
            };
            let path_deadline = ping_at.min(consent_at);
            earliest = min_opt(earliest, path_deadline);
        }

        earliest
    }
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

fn compute_backoff(initial: Duration, max: Duration, failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(31);
    let factor = 1u32 << shift;
    initial.checked_mul(factor).unwrap_or(max).min(max)
}

fn min_opt<I: Ord + Copy>(current: Option<I>, candidate: I) -> Option<I> {
    Some(match current {
        None => candidate,
        Some(existing) => existing.min(candidate),
    })
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    use super::{ClientOrchestrator, ClientOrchestratorAction, LocalSocketInfo};
    use crate::candidate_table::CandidateTable;
    use crate::pairing::ClientPairingCore;
    use crate::policy::OrchestratorConfig;
    use crate::quota::ProbeTokenBucket;
    use crate::test_support::TestInstant;
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_multipath::error::PATH_UNSTABLE_OR_POOR;
    use sakuya_wire_multipath::path_id::PathId;
    use yukari_wire::error::CANDIDATE_ADDRESS_WITHDRAWN;
    use yukari_wire::frame::candidate_address::CandidateAddressFrame;
    use yukari_wire::reachability::Reachability;

    fn cand_frame(
        reachability: Reachability,
        idx: u64,
        generation: u64,
        addr: &str,
    ) -> CandidateAddressFrame {
        CandidateAddressFrame::new(
            reachability,
            VarIntField::shortest(VarInt::new(idx).unwrap()),
            VarIntField::shortest(VarInt::new(generation).unwrap()),
            addr.parse().unwrap(),
        )
    }

    fn locals() -> Vec<LocalSocketInfo> {
        vec![LocalSocketInfo::new(
            "10.0.0.2:4000".parse().unwrap(),
            vec!["8.8.4.4:4000".parse().unwrap()],
        )]
    }

    #[test]
    fn priority_ordering_open_then_punch_then_relay_without_mutating_quota() {
        let cfg = OrchestratorConfig::standard();
        let mut candidates = CandidateTable::new(cfg.max_candidate_addresses());
        candidates
            .apply_candidate(&cand_frame(Reachability::Relay, 0, 1, "1.1.1.1:443"))
            .unwrap();
        candidates
            .apply_candidate(&cand_frame(Reachability::Punch, 1, 2, "9.9.9.9:5000"))
            .unwrap();
        candidates
            .apply_candidate(&cand_frame(Reachability::Open, 2, 3, "8.8.8.8:443"))
            .unwrap();

        let mut orch = ClientOrchestrator::new(cfg);
        let mut quota = ProbeTokenBucket::new(cfg.quota(), TestInstant::ZERO);
        let pairing = ClientPairingCore::new();

        let actions = orch.poll_actions(
            TestInstant::ZERO,
            &candidates,
            &pairing,
            &mut quota,
            &locals(),
        );
        assert_eq!(actions.len(), 3);
        let order: Vec<(Reachability, SocketAddr)> = actions
            .iter()
            .map(|a| match a {
                ClientOrchestratorAction::StartPair {
                    addresses,
                    reachability,
                    ..
                } => (*reachability, addresses.entity()),
                other => panic!("unexpected action {other:?}"),
            })
            .collect();
        assert_eq!(
            order,
            vec![
                (Reachability::Open, "8.8.8.8:443".parse().unwrap()),
                (Reachability::Punch, "9.9.9.9:5000".parse().unwrap()),
                (Reachability::Relay, "1.1.1.1:443".parse().unwrap()),
            ]
        );
        // poll_actions must NOT deduct quota directly.
        assert_eq!(quota.available_bytes(TestInstant::ZERO), 8192);
    }

    #[test]
    fn network_change_debounce_coalesces_refills_and_clears_backoffs() {
        let cfg = OrchestratorConfig::standard();
        let mut candidates = CandidateTable::new(cfg.max_candidate_addresses());
        candidates
            .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
            .unwrap();

        let mut orch = ClientOrchestrator::new(cfg);
        let mut quota = ProbeTokenBucket::new(cfg.quota(), TestInstant::ZERO);
        let mut pairing = ClientPairingCore::new();
        let loc = locals();

        // Drain quota and trigger a failure backoff (2s).
        while quota.try_charge_entity(TestInstant::ZERO).is_ok() {}
        orch.on_pair_started(
            PathId::new(1),
            "8.8.8.8:443".parse().unwrap(),
            TestInstant::ZERO,
        );
        orch.on_path_failed_or_abandoned(PathId::new(1), None, TestInstant::ZERO);
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(2)));

        // Network change at t=100ms -> debounce deadline at 300ms (< 2000ms backoff).
        orch.on_local_network_change(TestInstant::from_millis(100));
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_millis(300)));

        // Second network change at t=250ms pushes debounce to 450ms.
        orch.on_local_network_change(TestInstant::from_millis(250));
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_millis(450)));

        // During debounce at t=400ms: no StartPair emitted, quota still 0.
        assert!(
            orch.poll_actions(
                TestInstant::from_millis(400),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );
        assert_eq!(quota.available_bytes(TestInstant::from_millis(400)), 0);

        // At t=450ms debounce fires: refills quota to 8192, clears backoff, emits StartPair!
        let actions = orch.poll_actions(
            TestInstant::from_millis(450),
            &candidates,
            &pairing,
            &mut quota,
            &loc,
        );
        assert_eq!(quota.available_bytes(TestInstant::from_millis(450)), 8192);
        assert_eq!(actions.len(), 1);
        match actions[0] {
            ClientOrchestratorAction::StartPair { addresses, .. } => {
                assert_eq!(
                    addresses.entity(),
                    "8.8.8.8:443".parse::<SocketAddr>().unwrap()
                );
                pairing
                    .begin_pair(
                        PathId::new(2),
                        addresses,
                        Reachability::Open,
                        &mut quota,
                        TestInstant::from_millis(450),
                    )
                    .unwrap();
                orch.on_pair_started(
                    PathId::new(2),
                    addresses.entity(),
                    TestInstant::from_millis(450),
                );
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(orch.next_deadline(), None);
    }

    #[test]
    fn exponential_backoff_2_4_8_capped_at_60_and_withdrawn_skips_retries() {
        let cfg = OrchestratorConfig::standard();
        let mut candidates = CandidateTable::new(cfg.max_candidate_addresses());
        let entity: SocketAddr = "8.8.8.8:443".parse().unwrap();
        candidates
            .apply_candidate(&cand_frame(Reachability::Open, 0, 1, "8.8.8.8:443"))
            .unwrap();

        let mut orch = ClientOrchestrator::new(cfg);
        let mut quota = ProbeTokenBucket::new(cfg.quota(), TestInstant::ZERO);
        let mut pairing = ClientPairingCore::new();
        let loc = locals();

        let expected_delays_secs = [2u64, 4, 8, 16, 32, 60, 60];
        let mut now_secs = 0u64;
        for (idx, &delay) in expected_delays_secs.iter().enumerate() {
            let pid = PathId::new(u32::try_from(idx + 1).unwrap());
            let now = TestInstant::from_secs(now_secs);
            let actions = orch.poll_actions(now, &candidates, &pairing, &mut quota, &loc);
            assert_eq!(actions.len(), 1);
            orch.on_pair_started(pid, entity, now);
            orch.on_path_failed_or_abandoned(pid, None, now);

            // Next retry deadline must be now + delay.
            assert_eq!(
                orch.next_deadline(),
                Some(TestInstant::from_secs(now_secs + delay))
            );
            // Before deadline, no StartPair is emitted.
            assert!(
                orch.poll_actions(
                    TestInstant::from_secs(now_secs + delay - 1),
                    &candidates,
                    &pairing,
                    &mut quota,
                    &loc
                )
                .is_empty()
            );
            now_secs += delay;
        }

        // Now simulate CANDIDATE_ADDRESS_WITHDRAWN: pairing blocks retries at gen 1,
        // unblocks at gen 2.
        let pid = PathId::new(10);
        let now = TestInstant::from_secs(now_secs);
        let actions = orch.poll_actions(now, &candidates, &pairing, &mut quota, &loc);
        assert_eq!(actions.len(), 1);
        let ClientOrchestratorAction::StartPair {
            addresses,
            reachability,
            generation,
            ..
        } = actions[0]
        else {
            panic!("expected StartPair");
        };
        pairing
            .begin_pair(pid, addresses, reachability, &mut quota, now)
            .unwrap();
        orch.on_pair_started(pid, entity, now);
        pairing.on_path_abandoned(pid, CANDIDATE_ADDRESS_WITHDRAWN, Some(generation));
        orch.on_path_failed_or_abandoned(pid, Some(CANDIDATE_ADDRESS_WITHDRAWN), now);

        // No backoff deadline was armed for CANDIDATE_ADDRESS_WITHDRAWN, and retry is blocked.
        assert_eq!(orch.next_deadline(), None);
        assert!(
            orch.poll_actions(
                TestInstant::from_secs(now_secs + 100),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );

        // New generation 2 unblocks retry.
        candidates
            .apply_candidate(&cand_frame(Reachability::Open, 0, 2, "8.8.8.8:443"))
            .unwrap();
        assert_eq!(
            orch.poll_actions(
                TestInstant::from_secs(now_secs + 100),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .len(),
            1
        );
    }

    #[test]
    fn keepalive_10s_consent_30s_and_new_ack_reset() {
        let cfg = OrchestratorConfig::standard();
        let candidates = CandidateTable::new(cfg.max_candidate_addresses());
        let mut orch = ClientOrchestrator::new(cfg);
        let mut quota = ProbeTokenBucket::new(cfg.quota(), TestInstant::ZERO);
        let pairing = ClientPairingCore::new();
        let loc = locals();
        let pid = PathId::new(1);

        orch.on_pair_started(pid, "8.8.8.8:443".parse().unwrap(), TestInstant::ZERO);
        orch.on_path_validated(pid, TestInstant::ZERO);
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(10)));

        // t=9s: neither ping nor abandon.
        assert!(
            orch.poll_actions(
                TestInstant::from_secs(9),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );

        // t=10s: first PingPath, next deadline 20s.
        assert_eq!(
            orch.poll_actions(
                TestInstant::from_secs(10),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            ),
            vec![ClientOrchestratorAction::PingPath { path_id: pid }]
        );
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(20)));

        // t=15s: throttled until 20s.
        assert!(
            orch.poll_actions(
                TestInstant::from_secs(15),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );

        // New ACK at t=15s resets keepalive to 25s and consent to 45s!
        orch.on_new_ack(pid, TestInstant::from_secs(15));
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(25)));

        // t=25s -> PingPath, t=35s -> PingPath, t=44s -> silent, t=45s -> AbandonPath!
        assert_eq!(
            orch.poll_actions(
                TestInstant::from_secs(25),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            ),
            vec![ClientOrchestratorAction::PingPath { path_id: pid }]
        );
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(35)));
        assert_eq!(
            orch.poll_actions(
                TestInstant::from_secs(35),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            ),
            vec![ClientOrchestratorAction::PingPath { path_id: pid }]
        );
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(45)));
        assert!(
            orch.poll_actions(
                TestInstant::from_secs(44),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );
        assert_eq!(
            orch.poll_actions(
                TestInstant::from_secs(45),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            ),
            vec![ClientOrchestratorAction::AbandonPath {
                path_id: pid,
                error: PATH_UNSTABLE_OR_POOR,
            }]
        );
        // Consent expiration arms initial retry backoff (45s + 2s = 47s) to
        // prevent immediate tight-loop retries against an unreachable candidate.
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(47)));
        assert!(
            orch.poll_actions(
                TestInstant::from_secs(60),
                &candidates,
                &pairing,
                &mut quota,
                &loc
            )
            .is_empty()
        );
    }

    #[test]
    fn quota_refill_deadline_arms_when_candidate_is_deferred_by_quota() {
        let cfg = OrchestratorConfig::standard();
        let mut candidates = CandidateTable::new(cfg.max_candidate_addresses());
        candidates
            .apply_candidate(&cand_frame(Reachability::Punch, 0, 1, "203.0.113.10:5000"))
            .unwrap();

        let mut orch = ClientOrchestrator::new(cfg);
        let mut quota = ProbeTokenBucket::new(cfg.quota(), TestInstant::ZERO);
        let pairing = ClientPairingCore::new();
        let loc = locals();

        // Drain Punch budget down to the reserve floor (2048B) at t = 0.
        while quota
            .try_charge_client(TestInstant::ZERO, Reachability::Punch)
            .is_ok()
        {}
        assert_eq!(quota.available_bytes(TestInstant::ZERO), 2048);

        // Candidate is deferred due to quota, so next_deadline must arm at the
        // next discrete refill (t = 5s).
        let actions = orch.poll_actions(TestInstant::ZERO, &candidates, &pairing, &mut quota, &loc);
        assert!(actions.is_empty());
        assert_eq!(orch.next_deadline(), Some(TestInstant::from_secs(5)));

        // At t = 5s, 512B refills (2560B >= 2048B + 512B), unblocking StartPair.
        let actions = orch.poll_actions(
            TestInstant::from_secs(5),
            &candidates,
            &pairing,
            &mut quota,
            &loc,
        );
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            actions[0],
            ClientOrchestratorAction::StartPair {
                reachability: Reachability::Punch,
                ..
            }
        ));
    }
}
