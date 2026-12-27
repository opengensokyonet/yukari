//! Prepayment guards for unvalidated active probes on both roles.
//!
//! Two layers cooperate to bound reflection toward unvalidated third-party
//! targets:
//! 1. **Active unvalidated probe deduplication**: concurrent unvalidated probes
//!    sharing either the same normalized `(entity, client)` 4-tuple or the same
//!    underlying `LinkId` pass `amplification_prepayment = 0` to `sakuya` so a
//!    single unvalidated `LinkEntry` never accumulates prepayment above one
//!    `prepaid_per_probe` charge (`< 1200 B`).
//! 2. **Per-unvalidated-target windowed budget**: tracks up to
//!    [`MAX_TRACKED_UNVALIDATED_TARGETS`] (64) unvalidated destinations keyed
//!    by IPv4 address—normalizing IPv4-mapped (`::ffff:0:0/96`), RFC 6052
//!    well-known NAT64 (`64:ff9b::/96`), RFC 3056 6to4 (`2002::/16`), and
//!    RFC 4380 Teredo (`2001:0000::/32`, using the bitwise-inverted client
//!    IPv4) via [`AddressFilterPolicy::embedded_ipv4_target`]—or IPv6 `/64`
//!    prefix. Each target starts with a burst cap of
//!    `TARGET_PREPAYMENT_BURST_PROBES * prepaid_per_probe` (`2 * prepaid_per_probe`,
//!    1024 B under standard config) and refills `prepaid_per_probe` every
//!    [`TARGET_PREPAYMENT_REFILL_INTERVAL`] (15 s). When the table is full and
//!    no tracked target has refilled to capacity, new targets are refused with
//!    [`QuotaExhaustedError`] rather than evicting existing targets. Entries
//!    clear on confirmed validation of a link from that peer IP (including a
//!    different port behind symmetric NAT) or on a verified local network
//!    change.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Sub,
    time::Duration,
};
use std::collections::BTreeMap;

use sakuya_link::LinkId;
use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::frame::pair_path::PairAddresses;

use crate::{policy::AddressFilterPolicy, publish_table::wire_address, quota::QuotaExhaustedError};

/// Per-unvalidated-target burst cap expressed as a multiple of
/// `prepaid_per_probe` (`2 * prepaid_per_probe`, 1024 B under default 512 B
/// probes and up to 2398 B at the maximum valid `prepaid_per_probe` of 1199 B).
///
/// Allows two concurrent probes to distinct ports on the same unvalidated peer
/// IP or IPv6 `/64` prefix while capping total unvalidated bytes per target per
/// connection to `2 * prepaid_per_probe` initially plus one `prepaid_per_probe`
/// every 15 s (about 34 B/s at default 512 B). Note that this bounds total
/// volume and sustained rate per target rather than keeping byte amplification
/// below 3x (two `PAIR_PATH` frames in a ~71 B packet can trigger 1024 B,
/// ~14.4x).
pub(crate) const TARGET_PREPAYMENT_BURST_PROBES: u64 = 2;

/// Discrete refill interval for a tracked unvalidated target (refilling one
/// `prepaid_per_probe` per interval).
pub(crate) const TARGET_PREPAYMENT_REFILL_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum number of tracked unvalidated targets retained per connection.
///
/// When full and no entry has refilled back to full capacity, new unvalidated
/// targets are refused (`QuotaExhaustedError`) instead of evicting tracked
/// entries, so rotating unrelated targets cannot reset a victim's cap under any
/// `ProbeQuotaConfig`, while memory remains bounded to a few kilobytes and
/// slots recover automatically within at most two refill intervals (30 s).
pub(crate) const MAX_TRACKED_UNVALIDATED_TARGETS: usize = 64;

type NormalizedTuple = (SocketAddr, SocketAddr);

fn normalize_tuple(addresses: PairAddresses) -> NormalizedTuple {
    (
        wire_address(addresses.entity()),
        wire_address(addresses.client()),
    )
}

/// Destination aggregation key for unvalidated probe prepayments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnvalidatedTargetKey {
    /// IPv4 address (including IPv4-mapped `::ffff:0:0/96`, RFC 6052
    /// well-known NAT64 `64:ff9b::/96`, RFC 3056 6to4 `2002::/16`, and
    /// RFC 4380 Teredo `2001:0000::/32` normalized to their embedded IPv4).
    V4(Ipv4Addr),
    /// IPv6 `/64` prefix (first 8 octets).
    V6Prefix([u8; 8]),
}

impl UnvalidatedTargetKey {
    pub(crate) const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = AddressFilterPolicy::embedded_ipv4_target(v6) {
                    return Self::V4(v4);
                }
                let o = v6.octets();
                Self::V6Prefix([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveUnvalidatedProbe {
    tuple: NormalizedTuple,
    link: LinkId<(), ()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TargetBucket<I> {
    tokens: u64,
    last_refill: I,
}

/// Which endpoint of a [`PairAddresses`] pair is the unvalidated target being
/// probed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeTargetSide {
    /// Entity-side probes target the client address.
    Client,
    /// Client-side probes target the entity address.
    Entity,
}

impl ProbeTargetSide {
    const fn target_ip(self, addresses: PairAddresses) -> IpAddr {
        match self {
            Self::Client => addresses.client().ip(),
            Self::Entity => addresses.entity().ip(),
        }
    }

    const fn tuple_target_ip(self, tuple: NormalizedTuple) -> IpAddr {
        match self {
            Self::Client => tuple.1.ip(),
            Self::Entity => tuple.0.ip(),
        }
    }
}

/// Tracks active unvalidated probes and per-target prepayment budgets.
#[derive(Debug)]
pub(crate) struct UnvalidatedPrepaymentTracker<I> {
    target_side: ProbeTargetSide,
    active_unvalidated_paths: BTreeMap<PathId, ActiveUnvalidatedProbe>,
    unvalidated_targets: BTreeMap<UnvalidatedTargetKey, TargetBucket<I>>,
}

impl<I> UnvalidatedPrepaymentTracker<I> {
    /// Creates a tracker for entity-side probes (keyed by client target IP).
    pub(crate) fn for_entity() -> Self {
        Self {
            target_side: ProbeTargetSide::Client,
            active_unvalidated_paths: BTreeMap::new(),
            unvalidated_targets: BTreeMap::new(),
        }
    }

    /// Creates a tracker for client-side probes (keyed by entity target IP).
    pub(crate) fn for_client() -> Self {
        Self {
            target_side: ProbeTargetSide::Entity,
            active_unvalidated_paths: BTreeMap::new(),
            unvalidated_targets: BTreeMap::new(),
        }
    }

    /// Returns the prepayment to pass to `sakuya` for a probe toward
    /// `addresses` (and, at submission time, over `link`): `0` if another live
    /// unvalidated probe already targets the same normalized `(entity, client)`
    /// 4-tuple or uses the same underlying `LinkId`, otherwise `quota_bytes`.
    pub(crate) fn link_prepayment(
        &self,
        addresses: PairAddresses,
        link: Option<&LinkId<(), ()>>,
        quota_bytes: u64,
    ) -> u64 {
        let tuple = normalize_tuple(addresses);
        if self.active_unvalidated_paths.values().any(|active| {
            active.tuple == tuple || link.is_some_and(|candidate| &active.link == candidate)
        }) {
            0
        } else {
            quota_bytes
        }
    }

    /// Clears active unvalidated entries for `validated_link` and lifts the
    /// per-target cap for `validated_peer_ip` (the peer address of the link
    /// that genuinely completed path validation).
    ///
    /// Returns `true` if at least one tracked per-target cap entry was removed.
    ///
    /// Using the validated link's actual peer IP lifts the cap even when
    /// symmetric NAT translates the peer's port, while preventing a hostile
    /// peer from lifting a third-party victim's cap by validating the same
    /// `PathId` from the attacker's own IP.
    pub(crate) fn on_link_validated(
        &mut self,
        validated_link: &LinkId<(), ()>,
        validated_peer_ip: Option<IpAddr>,
    ) -> bool {
        let mut matched_tuples = Vec::new();
        self.active_unvalidated_paths.retain(|_, active| {
            if &active.link == validated_link {
                matched_tuples.push(active.tuple);
                false
            } else {
                true
            }
        });
        let mut lifted = false;
        for tuple in matched_tuples {
            self.active_unvalidated_paths
                .retain(|_, active| active.tuple != tuple);
            lifted |= self
                .unvalidated_targets
                .remove(&UnvalidatedTargetKey::from_ip(
                    self.target_side.tuple_target_ip(tuple),
                ))
                .is_some();
        }
        if let Some(peer_ip) = validated_peer_ip {
            lifted |= self
                .unvalidated_targets
                .remove(&UnvalidatedTargetKey::from_ip(peer_ip))
                .is_some();
        }
        lifted
    }

    /// Removes `path_id` when its tracked candidate link path ends.
    pub(crate) fn on_link_path_ended(&mut self, path_id: PathId, link: &LinkId<(), ()>) {
        if self
            .active_unvalidated_paths
            .get(&path_id)
            .is_some_and(|active| &active.link == link)
        {
            self.active_unvalidated_paths.remove(&path_id);
        }
    }

    /// Removes all active unvalidated entries referencing `link` once its
    /// underlying `LinkEntry` ends in `sakuya`.
    pub(crate) fn on_link_entry_ended(&mut self, link: &LinkId<(), ()>) {
        self.active_unvalidated_paths
            .retain(|_, active| &active.link != link);
    }

    /// Removes `path_id` once its logical path or path entry ends.
    pub(crate) fn on_path_ended(&mut self, path_id: PathId) {
        self.active_unvalidated_paths.remove(&path_id);
    }

    /// Retains only active probe entries whose `PathId` satisfies `keep`.
    pub(crate) fn retain_paths(&mut self, mut keep: impl FnMut(&PathId) -> bool) {
        self.active_unvalidated_paths
            .retain(|path_id, _| keep(path_id));
    }

    /// Clears per-target prepayment history on a verified local network change
    /// while preserving still-live unvalidated 4-tuple / link deduplication.
    pub(crate) fn on_local_network_change(&mut self) {
        self.unvalidated_targets.clear();
    }

    /// Clears all tracked prepayment state when the connection closes.
    pub(crate) fn clear_all(&mut self) {
        self.active_unvalidated_paths.clear();
        self.unvalidated_targets.clear();
    }
}

impl<I> UnvalidatedPrepaymentTracker<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    const fn target_capacity(prepaid_per_probe: u64) -> u64 {
        prepaid_per_probe.saturating_mul(TARGET_PREPAYMENT_BURST_PROBES)
    }

    fn refill_bucket(
        bucket: &mut TargetBucket<I>,
        capacity: u64,
        refill_bytes: u64,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        if now <= bucket.last_refill {
            return;
        }
        if bucket.tokens >= capacity {
            bucket.tokens = capacity;
            bucket.last_refill = now;
            return;
        }
        let elapsed = now - bucket.last_refill;
        let interval_nanos = TARGET_PREPAYMENT_REFILL_INTERVAL.as_nanos();
        let steps_u128 = elapsed.as_nanos() / interval_nanos;
        if steps_u128 == 0 {
            return;
        }
        let added = u64::try_from(steps_u128)
            .ok()
            .and_then(|steps| steps.checked_mul(refill_bytes))
            .unwrap_or(u64::MAX);
        let new_tokens = bucket.tokens.saturating_add(added);
        if new_tokens >= capacity {
            bucket.tokens = capacity;
            bucket.last_refill = now;
            return;
        }
        bucket.tokens = new_tokens;
        let consumed_nanos = steps_u128.saturating_mul(interval_nanos);
        let secs = u64::try_from(consumed_nanos / 1_000_000_000).unwrap_or(u64::MAX);
        let subsec_nanos = (consumed_nanos % 1_000_000_000) as u32;
        let consumed = Duration::new(secs, subsec_nanos);
        bucket.last_refill = checked_add(bucket.last_refill, consumed).unwrap_or(now);
    }

    fn next_refill_delay(bucket: &TargetBucket<I>, capacity: u64, now: I) -> Duration {
        if bucket.tokens >= capacity {
            TARGET_PREPAYMENT_REFILL_INTERVAL
        } else if now >= bucket.last_refill {
            TARGET_PREPAYMENT_REFILL_INTERVAL.saturating_sub(now - bucket.last_refill)
        } else {
            (bucket.last_refill - now).saturating_add(TARGET_PREPAYMENT_REFILL_INTERVAL)
        }
    }

    fn slot_release_delay(
        bucket: &TargetBucket<I>,
        capacity: u64,
        refill_bytes: u64,
        now: I,
    ) -> Duration {
        let first = Self::next_refill_delay(bucket, capacity, now);
        let missing = capacity.saturating_sub(bucket.tokens);
        let steps_needed = if refill_bytes == 0 {
            1
        } else {
            missing.div_ceil(refill_bytes).max(1)
        };
        let extra_intervals = u32::try_from(steps_needed - 1).unwrap_or(u32::MAX);
        first.saturating_add(TARGET_PREPAYMENT_REFILL_INTERVAL.saturating_mul(extra_intervals))
    }

    fn earliest_slot_release_delay(
        targets: &BTreeMap<UnvalidatedTargetKey, TargetBucket<I>>,
        capacity: u64,
        refill_bytes: u64,
        now: I,
    ) -> Duration {
        targets
            .values()
            .map(|bucket| Self::slot_release_delay(bucket, capacity, refill_bytes, now))
            .min()
            .unwrap_or(TARGET_PREPAYMENT_REFILL_INTERVAL)
    }

    /// Read-only prediction of how long an unvalidated probe charging
    /// `required_bytes` toward `target_ip` must wait before the per-target
    /// budget or tracked-target table admits it at `now`.
    ///
    /// Applies elapsed refill intervals to temporary copies so observation
    /// never mutates live tracker state.
    pub(crate) fn target_retry_after(
        &self,
        target_ip: IpAddr,
        required_bytes: u64,
        prepaid_per_probe: u64,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Option<Duration> {
        if required_bytes == 0 {
            return None;
        }
        let key = UnvalidatedTargetKey::from_ip(target_ip);
        let capacity = Self::target_capacity(prepaid_per_probe);
        if let Some(&bucket) = self.unvalidated_targets.get(&key) {
            let mut copy = bucket;
            Self::refill_bucket(
                &mut copy,
                capacity,
                prepaid_per_probe,
                now,
                &mut checked_add,
            );
            return (copy.tokens < required_bytes)
                .then(|| Self::next_refill_delay(&copy, capacity, now));
        }
        if self.unvalidated_targets.len() >= MAX_TRACKED_UNVALIDATED_TARGETS {
            let mut earliest: Option<Duration> = None;
            for &bucket in self.unvalidated_targets.values() {
                let mut copy = bucket;
                Self::refill_bucket(
                    &mut copy,
                    capacity,
                    prepaid_per_probe,
                    now,
                    &mut checked_add,
                );
                if copy.tokens >= capacity {
                    return None;
                }
                let delay = Self::slot_release_delay(&copy, capacity, prepaid_per_probe, now);
                earliest = Some(match earliest {
                    Some(cur) => cur.min(delay),
                    None => delay,
                });
            }
            return Some(earliest.unwrap_or(TARGET_PREPAYMENT_REFILL_INTERVAL));
        }
        None
    }

    fn prune_full_targets(
        &mut self,
        capacity: u64,
        refill_bytes: u64,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) {
        self.unvalidated_targets.retain(|_, bucket| {
            Self::refill_bucket(bucket, capacity, refill_bytes, now, &mut checked_add);
            bucket.tokens < capacity
        });
    }

    /// Pre-checks whether `link_prepayment` bytes can be charged against the
    /// unvalidated target budget for `addresses` at `now`.
    pub(crate) fn check_target_charge(
        &mut self,
        addresses: PairAddresses,
        link_prepayment: u64,
        prepaid_per_probe: u64,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Result<(), QuotaExhaustedError> {
        if link_prepayment == 0 {
            return Ok(());
        }
        let key = UnvalidatedTargetKey::from_ip(self.target_side.target_ip(addresses));
        let capacity = Self::target_capacity(prepaid_per_probe);
        if let Some(bucket) = self.unvalidated_targets.get_mut(&key) {
            Self::refill_bucket(bucket, capacity, prepaid_per_probe, now, &mut checked_add);
            if bucket.tokens >= capacity {
                self.unvalidated_targets.remove(&key);
                return Ok(());
            }
            if bucket.tokens < link_prepayment {
                return Err(QuotaExhaustedError::unvalidated_target(
                    bucket.tokens,
                    link_prepayment,
                    Self::next_refill_delay(bucket, capacity, now),
                ));
            }
            return Ok(());
        }
        if self.unvalidated_targets.len() >= MAX_TRACKED_UNVALIDATED_TARGETS {
            self.prune_full_targets(capacity, prepaid_per_probe, now, &mut checked_add);
            if self.unvalidated_targets.len() >= MAX_TRACKED_UNVALIDATED_TARGETS {
                return Err(QuotaExhaustedError::target_table_full(
                    link_prepayment,
                    Self::earliest_slot_release_delay(
                        &self.unvalidated_targets,
                        capacity,
                        prepaid_per_probe,
                        now,
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Returns whether an incoming `PAIR_PATH` for `addresses` is eligible to
    /// queue an active probe at `now`.
    pub(crate) fn can_queue_probe(
        &mut self,
        addresses: PairAddresses,
        prepaid_per_probe: u64,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> bool {
        let link_prepayment = self.link_prepayment(addresses, None, prepaid_per_probe);
        self.check_target_charge(
            addresses,
            link_prepayment,
            prepaid_per_probe,
            now,
            checked_add,
        )
        .is_ok()
    }

    /// Commits a pre-checked active probe submission after `claim_and_add`
    /// succeeded within the same connection loan.
    pub(crate) fn commit_probe_prechecked(
        &mut self,
        path_id: PathId,
        addresses: PairAddresses,
        link: LinkId<(), ()>,
        link_prepayment: u64,
        prepaid_per_probe: u64,
        now: I,
    ) {
        self.active_unvalidated_paths.insert(
            path_id,
            ActiveUnvalidatedProbe {
                tuple: normalize_tuple(addresses),
                link,
            },
        );
        if link_prepayment == 0 {
            return;
        }
        let key = UnvalidatedTargetKey::from_ip(self.target_side.target_ip(addresses));
        let capacity = Self::target_capacity(prepaid_per_probe);
        if let Some(bucket) = self.unvalidated_targets.get_mut(&key) {
            debug_assert!(bucket.tokens >= link_prepayment);
            bucket.tokens = bucket.tokens.saturating_sub(link_prepayment);
            return;
        }
        debug_assert!(
            self.unvalidated_targets.len() < MAX_TRACKED_UNVALIDATED_TARGETS,
            "check_target_charge must reject new targets when the table is full"
        );
        if self.unvalidated_targets.len() < MAX_TRACKED_UNVALIDATED_TARGETS {
            self.unvalidated_targets.insert(
                key,
                TargetBucket {
                    tokens: capacity.saturating_sub(link_prepayment),
                    last_refill: now,
                },
            );
        }
    }
}

/// Probe admission fixtures for testing drivers against the real target limits.
#[cfg(feature = "test-util")]
pub mod test_util {
    use super::*;
    use crate::quota::ProbeQuotaConfig;
    use core::net::SocketAddrV4;

    /// Check another probe after a target spent its full burst at time zero.
    ///
    /// # Errors
    ///
    /// Returns the target refusal if the allowance has not yet refilled.
    pub fn check_depleted_target(elapsed: Duration) -> Result<(), QuotaExhaustedError> {
        let mut tracker = UnvalidatedPrepaymentTracker::for_client();
        let target = Ipv4Addr::new(192, 0, 2, 1);
        tracker.unvalidated_targets.insert(
            UnvalidatedTargetKey::V4(target),
            TargetBucket {
                tokens: 0,
                last_refill: Duration::ZERO,
            },
        );
        check(tracker, target, elapsed)
    }

    /// Check a new target after every slot prepaid one probe at time zero.
    ///
    /// # Errors
    ///
    /// Returns the table refusal if no slot has been released.
    pub fn check_full_target_table(elapsed: Duration) -> Result<(), QuotaExhaustedError> {
        let mut tracker = UnvalidatedPrepaymentTracker::for_client();
        for octet in (1..=u8::MAX).take(MAX_TRACKED_UNVALIDATED_TARGETS) {
            tracker.unvalidated_targets.insert(
                UnvalidatedTargetKey::V4(Ipv4Addr::new(192, 0, 2, octet)),
                TargetBucket {
                    tokens: ProbeQuotaConfig::standard().prepaid_per_probe(),
                    last_refill: Duration::ZERO,
                },
            );
        }
        check(tracker, Ipv4Addr::new(198, 51, 100, 1), elapsed)
    }

    fn check(
        mut tracker: UnvalidatedPrepaymentTracker<Duration>,
        target: Ipv4Addr,
        elapsed: Duration,
    ) -> Result<(), QuotaExhaustedError> {
        let pair = PairAddresses::V4 {
            entity: SocketAddrV4::new(target, 443),
            client: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 5000),
        };
        let bytes = ProbeQuotaConfig::standard().prepaid_per_probe();
        tracker.check_target_charge(pair, bytes, bytes, elapsed, Duration::checked_add)
    }
}

#[cfg(test)]
mod tests;
