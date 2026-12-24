//! Entity-side prepayment guards for unvalidated active probes.
//!
//! Two layers cooperate to prevent reflection amplification:
//! 1. **Active unvalidated 4-tuple deduplication**: concurrent unvalidated
//!    probes sharing the same normalized `(entity, client)` 4-tuple pass
//!    `amplification_prepayment = 0` to `sakuya` so the shared `LinkEntry`
//!    never accumulates prepayment above one probe charge (`< 1200 B`).
//! 2. **Per-unvalidated-target windowed budget**: tracks up to
//!    [`MAX_TRACKED_UNVALIDATED_TARGETS`] (64) unvalidated destinations keyed
//!    by IPv4 address (normalizing IPv4-mapped `::ffff:0:0/96` and RFC 6052
//!    `64:ff9b::/96` to their embedded IPv4) or IPv6 `/64` prefix. Each target
//!    starts with [`TARGET_PREPAYMENT_CAPACITY`] (1024 B, or `prepaid_per_probe`
//!    if larger) and refills [`TARGET_PREPAYMENT_REFILL_BYTES`] (512 B) every
//!    [`TARGET_PREPAYMENT_REFILL_INTERVAL`] (15s). Entries clear on confirmed
//!    validation of a matching link or on a verified local network change.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Sub,
    time::Duration,
};
use std::collections::BTreeMap;

use sakuya_link::LinkId;
use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::frame::pair_path::PairAddresses;

use crate::{pairing::EntityPairAction, publish_table::wire_address, quota::QuotaExhaustedError};

/// Per-unvalidated-target prepayment burst cap in bytes (`2 * 512 B`).
///
/// Allows two concurrent 512 B probes to distinct ports on the same peer IP or
/// IPv6 `/64` prefix while keeping unvalidated bursts below QUIC's 1200 B
/// minimum datagram size and keeping multi-port reflection under 3x.
pub(crate) const TARGET_PREPAYMENT_CAPACITY: u64 = 1024;

/// Bytes refilled per discrete interval for a tracked unvalidated target.
pub(crate) const TARGET_PREPAYMENT_REFILL_BYTES: u64 = 512;

/// Discrete refill interval for a tracked unvalidated target.
pub(crate) const TARGET_PREPAYMENT_REFILL_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum number of tracked unvalidated targets retained per connection.
///
/// Strictly exceeds `8192 / 512 = 16`, preventing an attacker from evicting a
/// victim target by rotating distinct destinations before draining the
/// connection-level bucket, while bounding memory to a few kilobytes.
pub(crate) const MAX_TRACKED_UNVALIDATED_TARGETS: usize = 64;

type NormalizedTuple = (SocketAddr, SocketAddr);

fn normalize_tuple(addresses: PairAddresses) -> NormalizedTuple {
    (
        wire_address(addresses.entity()),
        wire_address(addresses.client()),
    )
}

/// Destination aggregation key for unvalidated entity probe prepayments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnvalidatedTargetKey {
    /// IPv4 address (including IPv4-mapped `::ffff:0:0/96` and RFC 6052
    /// well-known NAT64 `64:ff9b::/96`, normalized to their embedded IPv4).
    V4(Ipv4Addr),
    /// IPv6 `/64` prefix (first 8 octets).
    V6Prefix([u8; 8]),
}

impl UnvalidatedTargetKey {
    pub(crate) const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                let is_v4_mapped =
                    s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff;
                let is_nat64_wkp = s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0;
                if is_v4_mapped || is_nat64_wkp {
                    let o = v6.octets();
                    return Self::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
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
    last_used: I,
}

/// Tracks active unvalidated entity probes and per-target prepayment budgets.
#[derive(Debug)]
pub(crate) struct EntityPrepaymentTracker<I> {
    active_unvalidated_paths: BTreeMap<PathId, ActiveUnvalidatedProbe>,
    unvalidated_targets: BTreeMap<UnvalidatedTargetKey, TargetBucket<I>>,
}

impl<I> Default for EntityPrepaymentTracker<I> {
    fn default() -> Self {
        Self {
            active_unvalidated_paths: BTreeMap::new(),
            unvalidated_targets: BTreeMap::new(),
        }
    }
}

impl<I> EntityPrepaymentTracker<I> {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Returns the prepayment to pass to `sakuya` for a probe toward
    /// `addresses`: `0` if another live unvalidated probe already targets the
    /// same normalized `(entity, client)` 4-tuple, otherwise `quota_bytes`.
    pub(crate) fn link_prepayment(&self, addresses: PairAddresses, quota_bytes: u64) -> u64 {
        let tuple = normalize_tuple(addresses);
        if self
            .active_unvalidated_paths
            .values()
            .any(|active| active.tuple == tuple)
        {
            0
        } else {
            quota_bytes
        }
    }

    /// Clears active unvalidated entries and the per-target limit for a link
    /// that genuinely completed path validation.
    ///
    /// Matching by the validated `LinkId` prevents a hostile client from
    /// clearing a victim IP's limit by sending a forged `PAIR_PATH` for the
    /// victim and validating the same `PathId` from the attacker's own IP.
    pub(crate) fn on_link_validated(&mut self, validated_link: &LinkId<(), ()>) {
        let mut matched_tuples = Vec::new();
        self.active_unvalidated_paths.retain(|_, active| {
            if &active.link == validated_link {
                matched_tuples.push(active.tuple);
                false
            } else {
                true
            }
        });
        for tuple in matched_tuples {
            self.active_unvalidated_paths
                .retain(|_, active| active.tuple != tuple);
            self.unvalidated_targets
                .remove(&UnvalidatedTargetKey::from_ip(tuple.1.ip()));
        }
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
    /// while preserving still-live unvalidated 4-tuple deduplication.
    pub(crate) fn on_local_network_change(&mut self) {
        self.unvalidated_targets.clear();
    }

    /// Clears all tracked prepayment state when the connection closes.
    pub(crate) fn clear_all(&mut self) {
        self.active_unvalidated_paths.clear();
        self.unvalidated_targets.clear();
    }
}

impl<I> EntityPrepaymentTracker<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    const fn target_capacity(required: u64) -> u64 {
        if TARGET_PREPAYMENT_CAPACITY >= required {
            TARGET_PREPAYMENT_CAPACITY
        } else {
            required
        }
    }

    fn refill_bucket(
        bucket: &mut TargetBucket<I>,
        capacity: u64,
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
            .and_then(|steps| steps.checked_mul(TARGET_PREPAYMENT_REFILL_BYTES))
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

    fn prune_full_targets(
        &mut self,
        capacity: u64,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) {
        self.unvalidated_targets.retain(|_, bucket| {
            Self::refill_bucket(bucket, capacity, now, &mut checked_add);
            bucket.tokens < capacity
        });
    }

    /// Pre-checks whether `link_prepayment` bytes can be charged against the
    /// unvalidated target budget for `addresses.client()` at `now`.
    pub(crate) fn check_target_charge(
        &mut self,
        addresses: PairAddresses,
        link_prepayment: u64,
        required: u64,
        now: I,
        mut checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> Result<(), QuotaExhaustedError> {
        if link_prepayment == 0 {
            return Ok(());
        }
        let key = UnvalidatedTargetKey::from_ip(addresses.client().ip());
        let capacity = Self::target_capacity(required);
        if let Some(bucket) = self.unvalidated_targets.get_mut(&key) {
            Self::refill_bucket(bucket, capacity, now, &mut checked_add);
            if bucket.tokens >= capacity {
                self.unvalidated_targets.remove(&key);
                return Ok(());
            }
            if bucket.tokens < link_prepayment {
                return Err(QuotaExhaustedError::new(
                    bucket.tokens,
                    link_prepayment,
                    Self::next_refill_delay(bucket, capacity, now),
                ));
            }
            return Ok(());
        }
        if self.unvalidated_targets.len() >= MAX_TRACKED_UNVALIDATED_TARGETS {
            self.prune_full_targets(capacity, now, &mut checked_add);
        }
        Ok(())
    }

    /// Returns whether an incoming `PAIR_PATH` for `addresses` is eligible to
    /// queue an active probe at `now`.
    pub(crate) fn can_queue_probe(
        &mut self,
        addresses: PairAddresses,
        required: u64,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> bool {
        let link_prepayment = self.link_prepayment(addresses, required);
        self.check_target_charge(addresses, link_prepayment, required, now, checked_add)
            .is_ok()
    }

    /// Downgrades `EntityPairAction::ActiveProbe` to passive acceptance when
    /// the unvalidated target budget is exhausted.
    pub(crate) fn gate_action(
        &mut self,
        action: EntityPairAction,
        required: u64,
        now: I,
        checked_add: impl FnMut(I, Duration) -> Option<I>,
    ) -> EntityPairAction {
        match action {
            EntityPairAction::ActiveProbe { path_id, addresses }
                if !self.can_queue_probe(addresses, required, now, checked_add) =>
            {
                EntityPairAction::AcceptWithoutActiveProbe { path_id }
            }
            other => other,
        }
    }

    /// Commits a pre-checked active probe submission after `claim_and_add`
    /// succeeded within the same connection loan.
    pub(crate) fn commit_probe_prechecked(
        &mut self,
        path_id: PathId,
        addresses: PairAddresses,
        link: LinkId<(), ()>,
        link_prepayment: u64,
        required: u64,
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
        let key = UnvalidatedTargetKey::from_ip(addresses.client().ip());
        let capacity = Self::target_capacity(required);
        if let Some(bucket) = self.unvalidated_targets.get_mut(&key) {
            debug_assert!(bucket.tokens >= link_prepayment);
            bucket.tokens = bucket.tokens.saturating_sub(link_prepayment);
            bucket.last_used = now;
            return;
        }
        while self.unvalidated_targets.len() >= MAX_TRACKED_UNVALIDATED_TARGETS {
            let Some((&oldest_key, _)) = self
                .unvalidated_targets
                .iter()
                .min_by_key(|&(&k, b)| (b.last_used, k))
            else {
                break;
            };
            self.unvalidated_targets.remove(&oldest_key);
        }
        self.unvalidated_targets.insert(
            key,
            TargetBucket {
                tokens: capacity.saturating_sub(link_prepayment),
                last_refill: now,
                last_used: now,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use core::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
        time::Duration,
    };

    use nitori_clock::MonotonicClock;
    use sakuya_link::{BindingId, LinkId};
    use sakuya_wire_multipath::path_id::PathId;
    use yukari_wire::frame::pair_path::PairAddresses;

    use super::{EntityPrepaymentTracker, MAX_TRACKED_UNVALIDATED_TARGETS, UnvalidatedTargetKey};
    use crate::test_support::{TestClock, TestInstant};

    struct DummyLink;

    fn dummy_link() -> LinkId<(), ()> {
        LinkId::new::<DummyLink>((), (), &BindingId::new())
    }

    fn v4_pair(entity: &str, client: &str) -> PairAddresses {
        PairAddresses::V4 {
            entity: entity.parse::<SocketAddrV4>().unwrap(),
            client: client.parse::<SocketAddrV4>().unwrap(),
        }
    }

    fn v6_pair(entity: &str, client: &str) -> PairAddresses {
        PairAddresses::V6 {
            entity: entity.parse::<SocketAddrV6>().unwrap(),
            client: client.parse::<SocketAddrV6>().unwrap(),
        }
    }

    #[test]
    fn active_four_tuple_dedup_tracks_overlapping_paths_and_requires_matching_link_validation() {
        let mut tracker = EntityPrepaymentTracker::<TestInstant>::new();
        let pair_a = v4_pair("198.51.100.1:443", "192.0.2.99:55555");
        let pair_b = v4_pair("198.51.100.1:443", "192.0.2.99:55556");
        let link_a = dummy_link();
        let wrong_link = dummy_link();

        assert_eq!(tracker.link_prepayment(pair_a, 512), 512);
        tracker.commit_probe_prechecked(
            PathId::new(1),
            pair_a,
            link_a.clone(),
            512,
            512,
            TestInstant::ZERO,
        );

        assert_eq!(tracker.link_prepayment(pair_a, 512), 0);
        assert_eq!(tracker.link_prepayment(pair_b, 512), 512);
        tracker.commit_probe_prechecked(
            PathId::new(2),
            pair_a,
            link_a.clone(),
            0,
            512,
            TestInstant::ZERO,
        );

        // Ending path 1 alone leaves path 2 holding the unvalidated 4-tuple.
        tracker.on_path_ended(PathId::new(1));
        assert_eq!(tracker.link_prepayment(pair_a, 512), 0);

        // Unrelated link validation must NOT clear pair_a or its target budget.
        tracker.on_link_validated(&wrong_link);
        assert_eq!(tracker.link_prepayment(pair_a, 512), 0);
        assert_eq!(tracker.unvalidated_targets.len(), 1);

        // Matching link validation clears both the 4-tuple and the target bucket.
        tracker.on_link_validated(&link_a);
        assert_eq!(tracker.link_prepayment(pair_a, 512), 512);
        assert!(tracker.unvalidated_targets.is_empty());
    }

    #[test]
    fn target_key_normalizes_ipv4_mapped_nat64_and_ipv6_slash64() {
        let v4 = UnvalidatedTargetKey::from_ip("192.0.2.99".parse::<IpAddr>().unwrap());
        let mapped = UnvalidatedTargetKey::from_ip("::ffff:192.0.2.99".parse::<IpAddr>().unwrap());
        let nat64 = UnvalidatedTargetKey::from_ip("64:ff9b::192.0.2.99".parse::<IpAddr>().unwrap());
        assert_eq!(v4, mapped);
        assert_eq!(v4, nat64);

        let v6_a = UnvalidatedTargetKey::from_ip("2001:db8:1:2::1".parse::<IpAddr>().unwrap());
        let v6_b =
            UnvalidatedTargetKey::from_ip("2001:db8:1:2:dead:beef::9".parse::<IpAddr>().unwrap());
        let v6_other = UnvalidatedTargetKey::from_ip("2001:db8:1:3::1".parse::<IpAddr>().unwrap());
        assert_eq!(v6_a, v6_b);
        assert_ne!(v6_a, v6_other);
    }

    #[test]
    fn target_budget_caps_at_1024_refills_512_per_15s_and_clears_on_network_change() {
        let clock = TestClock::default();
        let mut tracker = EntityPrepaymentTracker::<TestInstant>::new();
        let p1 = v4_pair("198.51.100.1:443", "192.0.2.99:50001");
        let p2 = v4_pair("198.51.100.1:443", "192.0.2.99:50002");
        let p3 = v4_pair("198.51.100.1:443", "192.0.2.99:50003");
        let p4 = v6_pair("[2001:db8::1]:443", "[64:ff9b::192.0.2.99]:50004");

        // 2 * 512 = 1024 B accepted at t=0.
        assert!(
            tracker
                .check_target_charge(p1, 512, 512, TestInstant::ZERO, |a, d| clock
                    .checked_add(a, d))
                .is_ok()
        );
        tracker.commit_probe_prechecked(
            PathId::new(1),
            p1,
            dummy_link(),
            512,
            512,
            TestInstant::ZERO,
        );
        assert!(
            tracker
                .check_target_charge(p2, 512, 512, TestInstant::ZERO, |a, d| clock
                    .checked_add(a, d))
                .is_ok()
        );
        tracker.commit_probe_prechecked(
            PathId::new(2),
            p2,
            dummy_link(),
            512,
            512,
            TestInstant::ZERO,
        );

        // 3rd port and NAT64 equivalent both hit the same exhausted target bucket.
        let err = tracker
            .check_target_charge(p3, 512, 512, TestInstant::from_secs(14), |a, d| {
                clock.checked_add(a, d)
            })
            .unwrap_err();
        assert_eq!(err.available(), 0);
        assert_eq!(err.required(), 512);
        assert_eq!(err.retry_after(), Duration::from_secs(1));
        assert!(
            tracker
                .check_target_charge(p4, 512, 512, TestInstant::from_secs(14), |a, d| clock
                    .checked_add(a, d),)
                .is_err()
        );

        // At t=15s, 512 B refills (1 more probe allowed, then exhausted again).
        assert!(
            tracker
                .check_target_charge(p3, 512, 512, TestInstant::from_secs(15), |a, d| clock
                    .checked_add(a, d),)
                .is_ok()
        );
        tracker.commit_probe_prechecked(
            PathId::new(3),
            p3,
            dummy_link(),
            512,
            512,
            TestInstant::from_secs(15),
        );
        assert!(
            tracker
                .check_target_charge(p4, 512, 512, TestInstant::from_secs(15), |a, d| clock
                    .checked_add(a, d),)
                .is_err()
        );

        // Local network change clears per-target buckets while keeping active 4-tuples.
        tracker.on_local_network_change();
        assert!(tracker.unvalidated_targets.is_empty());
        assert_eq!(tracker.link_prepayment(p1, 512), 0);
        assert!(
            tracker
                .check_target_charge(p4, 512, 512, TestInstant::from_secs(15), |a, d| clock
                    .checked_add(a, d),)
                .is_ok()
        );
    }

    #[test]
    fn target_table_is_bounded_at_64_and_evicts_least_recently_used() {
        let clock = TestClock::default();
        let mut tracker = EntityPrepaymentTracker::<TestInstant>::new();

        for idx in 0..MAX_TRACKED_UNVALIDATED_TARGETS {
            let now = TestInstant(u64::try_from(idx).unwrap());
            let pair = PairAddresses::V4 {
                entity: "198.51.100.1:443".parse().unwrap(),
                client: SocketAddrV4::new(
                    Ipv4Addr::new(192, 0, 2, u8::try_from(idx + 1).unwrap()),
                    5000,
                ),
            };
            tracker.commit_probe_prechecked(
                PathId::new(u32::try_from(idx + 1).unwrap()),
                pair,
                dummy_link(),
                512,
                512,
                now,
            );
        }
        assert_eq!(
            tracker.unvalidated_targets.len(),
            MAX_TRACKED_UNVALIDATED_TARGETS
        );

        // Insert 65th target at t=1s (none refilled yet): oldest (192.0.2.1) is evicted.
        let extra = PairAddresses::V4 {
            entity: "198.51.100.1:443".parse().unwrap(),
            client: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 5000),
        };
        assert!(
            tracker
                .check_target_charge(extra, 512, 512, TestInstant::from_secs(1), |a, d| clock
                    .checked_add(a, d),)
                .is_ok()
        );
        tracker.commit_probe_prechecked(
            PathId::new(100),
            extra,
            dummy_link(),
            512,
            512,
            TestInstant::from_secs(1),
        );
        assert_eq!(
            tracker.unvalidated_targets.len(),
            MAX_TRACKED_UNVALIDATED_TARGETS
        );
        assert!(
            !tracker
                .unvalidated_targets
                .contains_key(&UnvalidatedTargetKey::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert!(
            tracker
                .unvalidated_targets
                .contains_key(&UnvalidatedTargetKey::V4(Ipv4Addr::new(198, 51, 100, 99)))
        );

        // After 15s all 512 B debits refill back to 1024 B and are pruned on check.
        let extra2 = PairAddresses::V4 {
            entity: "198.51.100.1:443".parse().unwrap(),
            client: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 5000),
        };
        assert!(
            tracker
                .check_target_charge(extra2, 512, 512, TestInstant::from_secs(20), |a, d| clock
                    .checked_add(a, d),)
                .is_ok()
        );
        assert!(tracker.unvalidated_targets.is_empty());
    }

    #[test]
    fn ipv6_flowinfo_and_scope_id_normalize_to_same_tuple() {
        let mut tracker = EntityPrepaymentTracker::<TestInstant>::new();
        let entity_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let client_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let scoped = PairAddresses::V6 {
            entity: SocketAddrV6::new(entity_ip, 443, 7, 3),
            client: SocketAddrV6::new(client_ip, 55555, 9, 4),
        };
        let plain = PairAddresses::V6 {
            entity: SocketAddrV6::new(entity_ip, 443, 0, 0),
            client: SocketAddrV6::new(client_ip, 55555, 0, 0),
        };

        tracker.commit_probe_prechecked(
            PathId::new(1),
            scoped,
            dummy_link(),
            512,
            512,
            TestInstant::ZERO,
        );
        assert_eq!(tracker.link_prepayment(plain, 512), 0);
    }
}
