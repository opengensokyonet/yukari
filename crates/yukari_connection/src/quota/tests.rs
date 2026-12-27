use core::time::Duration;

use super::{
    MAX_UNVALIDATED_PREPAID_EXCLUSIVE, ProbeQuotaConfig, ProbeQuotaConfigError, ProbeTokenBucket,
    QuotaExhaustedError, ReachabilityReserve, ReachabilityReserveError,
};
use crate::test_support::{TestClock, TestInstant};
use yukari_wire::reachability::Reachability;

#[test]
fn reserve_validation_and_defaults() {
    let def = ReachabilityReserve::default_values();
    assert_eq!(def.punch(), 2048);
    assert_eq!(def.open(), 1024);
    assert_eq!(def.relay(), 0);
    assert_eq!(def.for_reachability(Reachability::Punch), 2048);
    assert_eq!(def.for_reachability(Reachability::Open), 1024);
    assert_eq!(def.for_reachability(Reachability::Relay), 0);

    assert_eq!(
        ReachabilityReserve::new(100, 200, 50),
        Err(ReachabilityReserveError::OpenExceedsPunch {
            open: 200,
            punch: 100
        })
    );
    assert_eq!(
        ReachabilityReserve::new(300, 100, 101),
        Err(ReachabilityReserveError::RelayExceedsOpen {
            relay: 101,
            open: 100
        })
    );
    assert!(ReachabilityReserve::new(100, 100, 100).is_ok());
}

#[test]
fn config_validation_rejects_every_invalid_parameter() {
    let std_cfg = ProbeQuotaConfig::standard();
    assert_eq!(std_cfg.capacity(), 8192);
    assert_eq!(std_cfg.refill_bytes(), 512);
    assert_eq!(std_cfg.refill_interval(), Duration::from_secs(5));
    assert_eq!(std_cfg.prepaid_per_probe(), 512);

    let r = ReachabilityReserve::default_values();
    assert_eq!(
        ProbeQuotaConfig::new(0, 512, Duration::from_secs(5), 512, r),
        Err(ProbeQuotaConfigError::ZeroCapacity)
    );
    assert_eq!(
        ProbeQuotaConfig::new(8192, 0, Duration::from_secs(5), 512, r),
        Err(ProbeQuotaConfigError::ZeroRefillBytes)
    );
    assert_eq!(
        ProbeQuotaConfig::new(8192, 512, Duration::ZERO, 512, r),
        Err(ProbeQuotaConfigError::ZeroRefillInterval)
    );
    assert_eq!(
        ProbeQuotaConfig::new(8192, 512, Duration::from_secs(5), 0, r),
        Err(ProbeQuotaConfigError::ZeroPrepaidPerProbe)
    );
    assert_eq!(
        ProbeQuotaConfig::new(
            8192,
            512,
            Duration::from_secs(5),
            MAX_UNVALIDATED_PREPAID_EXCLUSIVE,
            r,
        ),
        Err(ProbeQuotaConfigError::PrepaidTooLarge {
            prepaid_per_probe: MAX_UNVALIDATED_PREPAID_EXCLUSIVE
        })
    );
    assert_eq!(
        ProbeQuotaConfig::new(400, 512, Duration::from_secs(5), 512, r),
        Err(ProbeQuotaConfigError::PrepaidExceedsCapacity {
            prepaid_per_probe: 512,
            capacity: 400
        })
    );
    assert_eq!(
        ProbeQuotaConfig::new(1024, 512, Duration::from_secs(5), 512, r),
        Err(ProbeQuotaConfigError::ReserveExceedsCapacity {
            punch_reserve: 2048,
            capacity: 1024
        })
    );

    let max_reserve = ReachabilityReserve::new(u64::MAX, 1024, 0).unwrap();
    assert_eq!(
        ProbeQuotaConfig::new(u64::MAX, 512, Duration::from_secs(5), 512, max_reserve),
        Err(ProbeQuotaConfigError::QuotaSumOverflow {
            punch_reserve: u64::MAX,
            prepaid_per_probe: 512,
        })
    );
}

#[test]
fn client_three_tier_reserves_protect_open_and_relay() {
    let clock = TestClock::default();
    let mut bucket = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    // Punch floor = 2048, prepaid = 512 -> 12 charges drop 8192 -> 2048.
    for _ in 0..12 {
        assert!(bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Punch));
        let prepaid = bucket
            .try_charge_client(&clock, TestInstant::ZERO, Reachability::Punch)
            .unwrap();
        assert_eq!(prepaid.bytes(), 512);
    }
    assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 2048);
    assert!(!bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Punch));
    let err = bucket
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Punch)
        .unwrap_err();
    assert_eq!(err.available(), 2048);
    assert_eq!(err.required(), 2560);

    // Open floor = 1024 -> 2 more charges drop 2048 -> 1024.
    for _ in 0..2 {
        assert!(bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Open));
        bucket
            .try_charge_client(&clock, TestInstant::ZERO, Reachability::Open)
            .unwrap();
    }
    assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 1024);
    assert!(!bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Open));
    let error = bucket
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Open)
        .unwrap_err();
    assert!(matches!(error, QuotaExhaustedError::Connection { .. }));
    assert_eq!(error.available(), 1024);
    assert_eq!(error.required(), 1536);
    assert_eq!(error.retry_after(), Duration::from_secs(5));

    // Relay floor = 0 -> 2 more charges drop 1024 -> 0.
    for _ in 0..2 {
        assert!(bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Relay));
        bucket
            .try_charge_client(&clock, TestInstant::ZERO, Reachability::Relay)
            .unwrap();
    }
    assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 0);
    assert!(!bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Relay));
    let error = bucket
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Relay)
        .unwrap_err();
    assert!(matches!(error, QuotaExhaustedError::Connection { .. }));
    assert_eq!(error.available(), 0);
    assert_eq!(error.required(), 512);
    assert_eq!(error.retry_after(), Duration::from_secs(5));
}

#[test]
fn entity_charge_has_no_reserve_and_network_change_refills_to_capacity() {
    let clock = TestClock::default();
    let mut bucket = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    for _ in 0..16 {
        assert!(bucket.can_charge_entity(&clock, TestInstant::ZERO));
        bucket.try_charge_entity(&clock, TestInstant::ZERO).unwrap();
    }
    assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 0);
    assert!(!bucket.can_charge_entity(&clock, TestInstant::ZERO));
    assert!(bucket.try_charge_entity(&clock, TestInstant::ZERO).is_err());

    bucket.refill_on_local_network_change(TestInstant::from_secs(10));
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(10)),
        8192
    );

    // Non-monotonic timestamp on local network change does not rewind last_refill.
    bucket
        .try_charge_entity(&clock, TestInstant::from_secs(10))
        .unwrap();
    bucket.refill_on_local_network_change(TestInstant::from_secs(3));
    assert_eq!(bucket.next_refill_at(&clock), None);
    bucket
        .try_charge_entity(&clock, TestInstant::from_secs(10))
        .unwrap();
    assert_eq!(
        bucket.next_refill_at(&clock),
        Some(TestInstant::from_secs(15))
    );
}

#[test]
fn discrete_refill_preserves_sub_interval_remainder_and_handles_large_steps() {
    let clock = TestClock::default();
    let mut bucket = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    for _ in 0..16 {
        bucket.try_charge_entity(&clock, TestInstant::ZERO).unwrap();
    }
    assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 0);

    // High-frequency small steps: 2s + 2s + 2s = 6s -> 1 interval (5s) + 1s remainder.
    assert_eq!(bucket.available_bytes(&clock, TestInstant::from_secs(2)), 0);
    assert_eq!(bucket.available_bytes(&clock, TestInstant::from_secs(4)), 0);
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(6)),
        512
    );

    // Remainder 1s + 3s = 4s < 5s -> still 512.
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(9)),
        512
    );
    // 1s + 4s = 5s -> second refill at t=10s!
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(10)),
        1024
    );

    // Non-monotonic timestamp is ignored safely.
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(3)),
        1024
    );

    // Huge elapsed time saturates cleanly at capacity without overflow.
    assert_eq!(
        bucket.available_bytes(&clock, TestInstant::from_secs(u64::MAX / 2000)),
        8192
    );
}

#[test]
fn checked_add_overflow_does_not_panic() {
    let start = TestInstant::from_secs(10);
    let clock = TestClock::with_max_instant(start, TestInstant::from_secs(12));
    let mut bucket = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), start);
    bucket.try_charge_entity(&clock, start).unwrap();
    // start + 5s = 15s > max(12s) -> next_refill_at returns None without panicking.
    assert_eq!(bucket.next_refill_at(&clock), None);

    // Advancing time so refill runs when checked_add returns None falls back to `now`.
    let clock_overflow = TestClock::with_max_instant(start, TestInstant::from_secs(16));
    let later = TestInstant::from_secs(17);
    assert_eq!(bucket.available_bytes(&clock_overflow, later), 8192);
    assert!(bucket.can_charge_client(&clock_overflow, later, Reachability::Punch));
    assert!(bucket.can_charge_entity(&clock_overflow, later));
    assert!(
        bucket
            .try_charge_client(&clock_overflow, later, Reachability::Punch)
            .is_ok()
    );
    assert_eq!(bucket.next_refill_at(&clock_overflow), None);
}
