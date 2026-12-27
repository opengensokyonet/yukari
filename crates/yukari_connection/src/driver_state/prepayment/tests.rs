use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use nitori_clock::MonotonicClock;
use sakuya_link::{BindingId, LinkId};
use sakuya_wire_multipath::path_id::PathId;
use yukari_wire::frame::pair_path::PairAddresses;

use super::{MAX_TRACKED_UNVALIDATED_TARGETS, UnvalidatedPrepaymentTracker, UnvalidatedTargetKey};
use crate::{
    quota::{ProbeQuotaConfig, ProbeTokenBucket, QuotaExhaustedError, ReachabilityReserve},
    test_support::{TestClock, TestInstant},
};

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

struct QuotaSim {
    bucket: ProbeTokenBucket<TestInstant>,
    tracker: UnvalidatedPrepaymentTracker<TestInstant>,
    next: u32,
}

impl QuotaSim {
    fn new(config: ProbeQuotaConfig) -> Self {
        Self {
            bucket: ProbeTokenBucket::new(config, TestInstant::ZERO),
            tracker: UnvalidatedPrepaymentTracker::for_entity(),
            next: 1,
        }
    }

    fn round(&mut self, client: SocketAddr, now: TestInstant) -> Option<u64> {
        let clock = TestClock::default();
        let pair = match client {
            SocketAddr::V4(client) => PairAddresses::V4 {
                entity: "198.51.100.1:443".parse().unwrap(),
                client,
            },
            SocketAddr::V6(client) => PairAddresses::V6 {
                entity: "[2001:db8::1]:443".parse().unwrap(),
                client,
            },
        };
        let bytes = self
            .bucket
            .check_charge_entity_with(now, |a, d| clock.checked_add(a, d))
            .ok()?;
        let identity = LinkId::new::<Self>((), (), &BindingId::new());
        let link = self.tracker.link_prepayment(pair, Some(&identity), bytes);
        self.tracker
            .check_target_charge(pair, link, bytes, now, |a, d| clock.checked_add(a, d))
            .ok()?;
        self.bucket.commit_entity_charge();
        let id = PathId::new(self.next);
        self.next += 1;
        self.tracker
            .commit_probe_prechecked(id, pair, identity, link, bytes, now);
        self.tracker.on_path_ended(id);
        Some(link)
    }
}

fn quota_with(capacity: u64, prepaid: u64) -> ProbeQuotaConfig {
    ProbeQuotaConfig::new(
        capacity,
        512,
        Duration::from_secs(5),
        prepaid,
        ReachabilityReserve::default_values(),
    )
    .unwrap()
}

fn rotating_v4(index: u16, port: u16) -> SocketAddr {
    format!("203.0.{}.{}:{port}", index / 200, index % 200 + 1)
        .parse()
        .unwrap()
}

fn victim_total_with_rotation(config: ProbeQuotaConfig) -> u64 {
    let mut sim = QuotaSim::new(config);
    let victim: SocketAddr = "192.0.2.99:55555".parse().unwrap();
    let mut total = 0;
    let mut other = 0;
    loop {
        while let Some(sent) = sim.round(victim, TestInstant::ZERO) {
            total += sent;
        }
        let mut progressed = false;
        for _ in 0..MAX_TRACKED_UNVALIDATED_TARGETS {
            progressed |= sim
                .round(rotating_v4(other, 1), TestInstant::ZERO)
                .is_some();
            other += 1;
        }
        if !progressed {
            return total;
        }
    }
}

#[test]
fn active_four_tuple_dedup_tracks_overlapping_paths_and_requires_matching_link_validation() {
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
    let pair_a = v4_pair("198.51.100.1:443", "192.0.2.99:55555");
    let pair_b = v4_pair("198.51.100.1:443", "192.0.2.99:55556");
    let link_a = dummy_link();
    let link_b = dummy_link();
    let wrong_link = dummy_link();

    assert_eq!(tracker.link_prepayment(pair_a, Some(&link_a), 512), 512);
    tracker.commit_probe_prechecked(
        PathId::new(1),
        pair_a,
        link_a.clone(),
        512,
        512,
        TestInstant::ZERO,
    );

    assert_eq!(tracker.link_prepayment(pair_a, Some(&link_a), 512), 0);
    assert_eq!(tracker.link_prepayment(pair_b, Some(&link_b), 512), 512);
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
    assert_eq!(tracker.link_prepayment(pair_a, Some(&link_a), 512), 0);

    // Unrelated link validation from an attacker IP must NOT clear pair_a or
    // the victim's target budget.
    tracker.on_link_validated(&wrong_link, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert_eq!(tracker.link_prepayment(pair_a, Some(&link_a), 512), 0);
    assert_eq!(tracker.unvalidated_targets.len(), 1);

    // Matching link validation clears both the 4-tuple and the target bucket.
    tracker.on_link_validated(&link_a, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))));
    assert_eq!(tracker.link_prepayment(pair_a, Some(&link_a), 512), 512);
    assert!(tracker.unvalidated_targets.is_empty());
}

#[test]
fn same_link_id_across_distinct_entity_aliases_deduplicates_prepayment() {
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
    let pair_primary = v4_pair("198.51.100.1:443", "192.0.2.99:1001");
    let pair_alias = v4_pair("203.0.113.7:4433", "192.0.2.99:1001");
    let shared_link = dummy_link();

    assert_eq!(
        tracker.link_prepayment(pair_primary, Some(&shared_link), 1199),
        1199
    );
    tracker.commit_probe_prechecked(
        PathId::new(1),
        pair_primary,
        shared_link.clone(),
        1199,
        1199,
        TestInstant::ZERO,
    );

    // Different published entity address backed by the same underlying LinkId
    // must receive 0 prepayment so the shared LinkEntry stays <= prepaid_per_probe.
    assert_eq!(
        tracker.link_prepayment(pair_alias, Some(&shared_link), 1199),
        0
    );
    tracker.commit_probe_prechecked(
        PathId::new(2),
        pair_alias,
        shared_link.clone(),
        0,
        1199,
        TestInstant::ZERO,
    );

    // Ending Path 1 alone keeps Path 2 holding shared_link.
    tracker.on_link_path_ended(PathId::new(1), &shared_link);
    assert_eq!(
        tracker.link_prepayment(pair_primary, Some(&shared_link), 1199),
        0
    );

    // Ending the LinkEntry releases shared_link completely.
    tracker.on_link_entry_ended(&shared_link);
    assert_eq!(
        tracker.link_prepayment(pair_primary, Some(&shared_link), 1199),
        1199
    );
}

#[test]
fn validation_from_another_port_on_same_ip_clears_target_without_clearing_other_victims() {
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
    let p1 = v4_pair("198.51.100.1:443", "192.0.2.77:50001");
    let p2 = v4_pair("198.51.100.1:443", "192.0.2.77:50002");
    let p3 = v4_pair("198.51.100.1:443", "192.0.2.77:50003");
    let victim = v4_pair("198.51.100.1:443", "192.0.2.99:55555");

    for (id, pair) in [(1, p1), (2, p2)] {
        tracker.commit_probe_prechecked(
            PathId::new(id),
            pair,
            dummy_link(),
            512,
            512,
            TestInstant::ZERO,
        );
    }
    tracker.commit_probe_prechecked(
        PathId::new(10),
        victim,
        dummy_link(),
        512,
        512,
        TestInstant::ZERO,
    );
    tracker.commit_probe_prechecked(
        PathId::new(11),
        v4_pair("198.51.100.1:443", "192.0.2.99:55556"),
        dummy_link(),
        512,
        512,
        TestInstant::ZERO,
    );

    assert!(
        tracker
            .check_target_charge(p3, 512, 512, TestInstant::ZERO, |a, d| clock
                .checked_add(a, d))
            .is_err()
    );

    // Client behind symmetric NAT validates on a fresh LinkId from 192.0.2.77:61000.
    let nat_link = dummy_link();
    tracker.on_link_validated(&nat_link, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))));

    // 192.0.2.77 is lifted immediately, while unrelated 192.0.2.99 stays capped.
    assert!(
        tracker
            .check_target_charge(p3, 512, 512, TestInstant::ZERO, |a, d| clock
                .checked_add(a, d))
            .is_ok()
    );
    assert!(
        tracker
            .check_target_charge(
                v4_pair("198.51.100.1:443", "192.0.2.99:55557"),
                512,
                512,
                TestInstant::ZERO,
                |a, d| clock.checked_add(a, d),
            )
            .is_err()
    );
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
fn six_to_four_prefixes_of_one_ipv4_host_share_a_key() {
    let v4 = UnvalidatedTargetKey::from_ip("192.0.2.99".parse::<IpAddr>().unwrap());
    let a = UnvalidatedTargetKey::from_ip("2002:c000:263:1::1".parse::<IpAddr>().unwrap());
    let b = UnvalidatedTargetKey::from_ip("2002:c000:263:2::1".parse::<IpAddr>().unwrap());
    assert_eq!(a, v4);
    assert_eq!(a, b);
}

#[test]
fn teredo_addresses_of_one_ipv4_client_share_a_key() {
    // 0x3fff:fd9c bitwise-inverted is 192.0.2.99.
    let v4 = UnvalidatedTargetKey::from_ip("192.0.2.99".parse::<IpAddr>().unwrap());
    let a =
        UnvalidatedTargetKey::from_ip("2001:0:808:808:0:0:3fff:fd9c".parse::<IpAddr>().unwrap());
    let b =
        UnvalidatedTargetKey::from_ip("2001:0:808:404:0:0:3fff:fd9c".parse::<IpAddr>().unwrap());
    assert_eq!(a, v4);
    assert_eq!(a, b);
}

#[test]
fn target_budget_caps_at_1024_refills_512_per_15s_and_clears_on_network_change() {
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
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
    assert!(matches!(err, QuotaExhaustedError::UnvalidatedTarget { .. }));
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
    assert_eq!(tracker.link_prepayment(p1, None, 512), 0);
    assert!(
        tracker
            .check_target_charge(p4, 512, 512, TestInstant::from_secs(15), |a, d| clock
                .checked_add(a, d),)
            .is_ok()
    );
}

#[test]
fn two_ports_fit_for_any_valid_prepaid_per_probe() {
    for prepaid in [64, 512, 513, 800, 1199] {
        let mut sim = QuotaSim::new(quota_with(8192, prepaid));
        assert_eq!(
            sim.round(rotating_v4(1, 1), TestInstant::ZERO),
            Some(prepaid)
        );
        assert_eq!(
            sim.round(rotating_v4(1, 2), TestInstant::ZERO),
            Some(prepaid),
            "second port refused with prepaid {prepaid}"
        );
        assert_eq!(
            sim.round(rotating_v4(1, 3), TestInstant::ZERO),
            None,
            "third port must exceed 2 * prepaid ({prepaid})"
        );
        assert_eq!(
            sim.round(rotating_v4(1, 3), TestInstant::from_secs(15)),
            Some(prepaid),
            "15s refill must restore one prepaid_per_probe ({prepaid})"
        );
    }
}

#[test]
fn target_table_rejects_new_targets_when_full_instead_of_evicting_victim() {
    assert_eq!(
        victim_total_with_rotation(ProbeQuotaConfig::standard()),
        1024
    );
    let small = victim_total_with_rotation(quota_with(8192, 64));
    assert_eq!(small, 128, "small prepaid victim got {small}");
    let large = victim_total_with_rotation(quota_with(128 * 1024, 512));
    assert_eq!(large, 1024, "large bucket victim got {large}");

    // Directly check table-full refusal and automatic recovery once full entries prune.
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
    for idx in 0..MAX_TRACKED_UNVALIDATED_TARGETS {
        let now = TestInstant(u64::try_from(idx).unwrap());
        let pair = PairAddresses::V4 {
            entity: "198.51.100.1:443".parse().unwrap(),
            client: SocketAddrV4::new(
                Ipv4Addr::new(192, 0, 2, u8::try_from(idx + 1).unwrap()),
                5000,
            ),
        };
        assert!(
            tracker
                .check_target_charge(pair, 512, 512, now, |a, d| clock.checked_add(a, d))
                .is_ok()
        );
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

    let extra = PairAddresses::V4 {
        entity: "198.51.100.1:443".parse().unwrap(),
        client: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 5000),
    };
    let err = tracker
        .check_target_charge(extra, 512, 512, TestInstant::from_secs(1), |a, d| {
            clock.checked_add(a, d)
        })
        .expect_err("65th unvalidated target must be rejected when no entry is full");
    assert_eq!(err.available(), 0);
    assert_eq!(err.required(), 512);
    assert_eq!(err.retry_after(), Duration::from_secs(14));
    assert!(matches!(err, QuotaExhaustedError::TargetTableFull { .. }));
    assert!(
        tracker
            .unvalidated_targets
            .contains_key(&UnvalidatedTargetKey::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );

    // After 15s all 512 B debits refill back to 2 * 512 B and are pruned on check.
    assert!(
        tracker
            .check_target_charge(extra, 512, 512, TestInstant::from_secs(20), |a, d| clock
                .checked_add(a, d),)
            .is_ok()
    );
    assert!(tracker.unvalidated_targets.is_empty());
}

#[test]
fn ipv6_flowinfo_and_scope_id_normalize_to_same_tuple() {
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_entity();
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
    assert_eq!(tracker.link_prepayment(plain, None, 512), 0);
}

#[test]
fn client_tracker_keys_and_lifts_by_entity_address() {
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_client();
    let p1 = v4_pair("198.51.100.99:40001", "192.0.2.1:50000");
    let p2 = v4_pair("198.51.100.99:40002", "192.0.2.2:50001");
    let p3 = v4_pair("198.51.100.99:40003", "192.0.2.3:50002");
    let other_entity = v4_pair("203.0.113.50:443", "192.0.2.1:50000");
    let link_1 = dummy_link();

    tracker.commit_probe_prechecked(
        PathId::new(1),
        p1,
        link_1.clone(),
        512,
        512,
        TestInstant::ZERO,
    );
    tracker.commit_probe_prechecked(
        PathId::new(2),
        p2,
        dummy_link(),
        512,
        512,
        TestInstant::ZERO,
    );

    // Same entity IP across different client local IPs hits the exhausted target bucket,
    // while another entity IP sharing the same client local IP stays unaffected.
    assert!(
        tracker
            .check_target_charge(p3, 512, 512, TestInstant::ZERO, |a, d| clock
                .checked_add(a, d))
            .is_err()
    );
    assert!(
        tracker
            .check_target_charge(other_entity, 512, 512, TestInstant::ZERO, |a, d| clock
                .checked_add(a, d))
            .is_ok()
    );

    // Validating link_1 (toward 198.51.100.99) lifts the entity target immediately.
    assert!(tracker.on_link_validated(&link_1, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))));
    assert!(
        tracker
            .check_target_charge(p3, 512, 512, TestInstant::ZERO, |a, d| clock
                .checked_add(a, d))
            .is_ok()
    );
}

#[test]
fn target_retry_after_is_read_only_and_matches_check_target_charge() {
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_client();
    let target_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let p1 = v4_pair("198.51.100.99:40001", "192.0.2.1:50000");
    let p2 = v4_pair("198.51.100.99:40002", "192.0.2.1:50000");

    assert_eq!(
        tracker.target_retry_after(target_ip, 512, 512, TestInstant::ZERO, |a, d| clock
            .checked_add(a, d)),
        None
    );
    tracker.commit_probe_prechecked(
        PathId::new(1),
        p1,
        dummy_link(),
        512,
        512,
        TestInstant::ZERO,
    );
    assert_eq!(
        tracker.target_retry_after(target_ip, 512, 512, TestInstant::ZERO, |a, d| clock
            .checked_add(a, d)),
        None
    );
    tracker.commit_probe_prechecked(
        PathId::new(2),
        p2,
        dummy_link(),
        512,
        512,
        TestInstant::ZERO,
    );

    let snapshot_before = tracker.unvalidated_targets.clone();
    assert_eq!(
        tracker.target_retry_after(target_ip, 512, 512, TestInstant::from_secs(14), |a, d| {
            clock.checked_add(a, d)
        }),
        Some(Duration::from_secs(1))
    );
    assert_eq!(
        tracker.target_retry_after(target_ip, 512, 512, TestInstant::from_secs(15), |a, d| {
            clock.checked_add(a, d)
        }),
        None
    );
    assert_eq!(
        tracker.target_retry_after(target_ip, 512, 512, TestInstant::from_secs(30), |a, d| {
            clock.checked_add(a, d)
        }),
        None
    );
    // Read-only queries must leave live buckets and refill timestamps untouched.
    assert_eq!(tracker.unvalidated_targets, snapshot_before);
}

#[test]
fn target_retry_after_reports_table_full_slot_release_without_pruning() {
    let clock = TestClock::default();
    let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_client();
    for idx in 0..MAX_TRACKED_UNVALIDATED_TARGETS {
        let now = TestInstant(u64::try_from(idx).unwrap());
        let pair = PairAddresses::V4 {
            entity: SocketAddrV4::new(
                Ipv4Addr::new(198, 51, 100, u8::try_from(idx + 1).unwrap()),
                443,
            ),
            client: "192.0.2.1:50000".parse().unwrap(),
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

    let extra_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    assert_eq!(
        tracker.target_retry_after(extra_ip, 512, 512, TestInstant::from_secs(1), |a, d| {
            clock.checked_add(a, d)
        }),
        Some(Duration::from_secs(14))
    );
    // At t=15s, the earliest 512 B debit has refilled to capacity so a slot can prune.
    assert_eq!(
        tracker.target_retry_after(extra_ip, 512, 512, TestInstant::from_secs(15), |a, d| {
            clock.checked_add(a, d)
        }),
        None
    );
    assert_eq!(
        tracker.unvalidated_targets.len(),
        MAX_TRACKED_UNVALIDATED_TARGETS
    );
}

/// A driver sleeps for the predicted wait and then submits. A disagreement
/// between the prediction and the check would make it spin or oversleep.
#[test]
fn target_retry_after_agrees_with_check_target_charge_over_random_schedules() {
    let clock = TestClock::default();
    let add = |at: TestInstant, by: Duration| clock.checked_add(at, by);
    // xorshift64 from a fixed seed.
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    let mut refused_by_budget = 0_u32;
    let mut refused_by_full_table = 0_u32;
    for prepaid in [1, 512, 1199] {
        // Few hosts exhaust their budgets, many hosts fill the table.
        for hosts in [3, 400] {
            let mut tracker = UnvalidatedPrepaymentTracker::<TestInstant>::for_client();
            let mut now = TestInstant::ZERO;
            for id in 1..=2000_u32 {
                // Alternate bursts with stretches in which budgets refill.
                let max_step_ms = if id % 1000 < 500 { 20 } else { 700 };
                now = now + Duration::from_millis(next() % max_step_ms);
                let host = next() % hosts;
                let entity = format!(
                    "203.0.{}.{}:{}",
                    host / 200,
                    host % 200 + 1,
                    1000 + next() % 5
                );
                let pair = v4_pair(&entity, "192.0.2.1:50000");
                let ip = pair.entity().ip();

                let predicted = tracker.target_retry_after(ip, prepaid, prepaid, now, add);
                let checked = tracker.check_target_charge(pair, prepaid, prepaid, now, add);
                assert_eq!(
                    predicted,
                    checked.err().map(|error| error.retry_after()),
                    "{entity} at {now:?}"
                );
                let Some(wait) = predicted else {
                    let path_id = PathId::new(id);
                    let link = dummy_link();
                    tracker.commit_probe_prechecked(path_id, pair, link, prepaid, prepaid, now);
                    // Overlapping probes are not the subject here.
                    tracker.on_path_ended(path_id);
                    continue;
                };
                let key = UnvalidatedTargetKey::from_ip(ip);
                if tracker.unvalidated_targets.contains_key(&key) {
                    refused_by_budget += 1;
                } else {
                    refused_by_full_table += 1;
                }
                assert!(!wait.is_zero(), "a zero wait would make the driver spin");
                assert_eq!(
                    tracker.target_retry_after(ip, prepaid, prepaid, now + wait, add),
                    None,
                    "{entity} still refused after the announced {wait:?}"
                );
            }
        }
    }
    assert!(refused_by_budget > 0);
    assert!(refused_by_full_table > 0);
}
