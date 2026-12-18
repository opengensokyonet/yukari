//! Per-connection probe quota token bucket and client reachability reserves.

use core::fmt::Debug;
use core::ops::Sub;
use core::time::Duration;

use nitori_clock::MonotonicClock;
use snafu::Snafu;
use yukari_wire::reachability::Reachability;

/// Minimum QUIC datagram size in bytes (RFC 9000 §14.1).
pub const MIN_DATAGRAM_SIZE: u64 = 1200;

/// Strict upper bound on `prepaid_per_probe` in bytes.
///
/// Under RFC 9000 §8.2.1 / §14.1, an unvalidated path may send at most three
/// times the bytes received before address validation and Initial-sized probes
/// are at least [`MIN_DATAGRAM_SIZE`] (`1200`) bytes; capping each prepaid probe
/// charge strictly below `1200` prevents a single probe prepayment from matching
/// or exceeding a full unvalidated datagram budget.
pub const MAX_UNVALIDATED_PREPAID_EXCLUSIVE: u64 = MIN_DATAGRAM_SIZE;

/// Failures when constructing a [`ReachabilityReserve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ReachabilityReserveError {
    /// `relay` reserve exceeded `open` reserve.
    #[snafu(display("relay reserve ({relay}) must not exceed open reserve ({open})"))]
    RelayExceedsOpen {
        /// Configured relay reserve in bytes.
        relay: u64,
        /// Configured open reserve in bytes.
        open: u64,
    },
    /// `open` reserve exceeded `punch` reserve.
    #[snafu(display("open reserve ({open}) must not exceed punch reserve ({punch})"))]
    OpenExceedsPunch {
        /// Configured open reserve in bytes.
        open: u64,
        /// Configured punch reserve in bytes.
        punch: u64,
    },
}

/// Three-tier client probe quota reserves ordered as `relay <= open <= punch`.
///
/// Lower-cost reachability classes keep reserved headroom so `Punch` probes
/// cannot starve `Open` or `Relay` probes, and `Open` probes cannot starve
/// `Relay` probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReachabilityReserve {
    punch: u64,
    open: u64,
    relay: u64,
}

impl ReachabilityReserve {
    /// Creates a validated [`ReachabilityReserve`] enforcing
    /// `relay <= open && open <= punch`.
    ///
    /// # Errors
    ///
    /// Returns [`ReachabilityReserveError`] if the reserve ordering invariant is
    /// violated.
    pub const fn new(punch: u64, open: u64, relay: u64) -> Result<Self, ReachabilityReserveError> {
        if relay > open {
            return Err(ReachabilityReserveError::RelayExceedsOpen { relay, open });
        }
        if open > punch {
            return Err(ReachabilityReserveError::OpenExceedsPunch { open, punch });
        }
        Ok(Self { punch, open, relay })
    }

    /// Standard three-tier reserve values: `punch = 2048`, `open = 1024`,
    /// `relay = 0`.
    pub const fn default_values() -> Self {
        Self {
            punch: 2048,
            open: 1024,
            relay: 0,
        }
    }

    /// Returns the reserve floor for `reachability`.
    pub const fn for_reachability(&self, reachability: Reachability) -> u64 {
        match reachability {
            Reachability::Punch => self.punch,
            Reachability::Open => self.open,
            Reachability::Relay => self.relay,
        }
    }

    /// Reserve floor for `Punch` probes.
    pub const fn punch(&self) -> u64 {
        self.punch
    }

    /// Reserve floor for `Open` probes.
    pub const fn open(&self) -> u64 {
        self.open
    }

    /// Reserve floor for `Relay` probes.
    pub const fn relay(&self) -> u64 {
        self.relay
    }
}

impl Default for ReachabilityReserve {
    fn default() -> Self {
        Self::default_values()
    }
}

/// Failures when constructing a [`ProbeQuotaConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ProbeQuotaConfigError {
    /// Token bucket capacity was zero.
    #[snafu(display("probe quota capacity must be greater than zero"))]
    ZeroCapacity,
    /// Refill amount per interval was zero.
    #[snafu(display("probe quota refill_bytes must be greater than zero"))]
    ZeroRefillBytes,
    /// Refill interval was zero.
    #[snafu(display("probe quota refill_interval must be greater than zero"))]
    ZeroRefillInterval,
    /// Prepaid charge per probe was zero.
    #[snafu(display("probe quota prepaid_per_probe must be greater than zero"))]
    ZeroPrepaidPerProbe,
    /// Prepaid charge per probe was at or above [`MAX_UNVALIDATED_PREPAID_EXCLUSIVE`].
    #[snafu(display(
        "probe quota prepaid_per_probe ({prepaid_per_probe}) must be below {MAX_UNVALIDATED_PREPAID_EXCLUSIVE}"
    ))]
    PrepaidTooLarge {
        /// Rejected prepaid byte charge.
        prepaid_per_probe: u64,
    },
    /// Prepaid charge per probe exceeded bucket capacity.
    #[snafu(display(
        "probe quota prepaid_per_probe ({prepaid_per_probe}) must not exceed capacity ({capacity})"
    ))]
    PrepaidExceedsCapacity {
        /// Rejected prepaid byte charge.
        prepaid_per_probe: u64,
        /// Configured bucket capacity.
        capacity: u64,
    },
    /// Highest reserve (`punch`) exceeded bucket capacity.
    #[snafu(display(
        "punch reserve ({punch_reserve}) must not exceed bucket capacity ({capacity})"
    ))]
    ReserveExceedsCapacity {
        /// Configured punch reserve.
        punch_reserve: u64,
        /// Configured bucket capacity.
        capacity: u64,
    },
    /// `punch` reserve plus `prepaid_per_probe` overflowed `u64`.
    #[snafu(display(
        "punch reserve ({punch_reserve}) plus prepaid_per_probe ({prepaid_per_probe}) overflows u64"
    ))]
    QuotaSumOverflow {
        /// Configured punch reserve.
        punch_reserve: u64,
        /// Configured prepaid byte charge.
        prepaid_per_probe: u64,
    },
}

/// Validated configuration for [`ProbeTokenBucket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeQuotaConfig {
    capacity: u64,
    refill_bytes: u64,
    refill_interval: Duration,
    prepaid_per_probe: u64,
    reserve: ReachabilityReserve,
}

impl ProbeQuotaConfig {
    /// Constructs and validates a [`ProbeQuotaConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ProbeQuotaConfigError`] if any parameter violates its bound.
    pub const fn new(
        capacity: u64,
        refill_bytes: u64,
        refill_interval: Duration,
        prepaid_per_probe: u64,
        reserve: ReachabilityReserve,
    ) -> Result<Self, ProbeQuotaConfigError> {
        if capacity == 0 {
            return Err(ProbeQuotaConfigError::ZeroCapacity);
        }
        if refill_bytes == 0 {
            return Err(ProbeQuotaConfigError::ZeroRefillBytes);
        }
        if refill_interval.is_zero() {
            return Err(ProbeQuotaConfigError::ZeroRefillInterval);
        }
        if prepaid_per_probe == 0 {
            return Err(ProbeQuotaConfigError::ZeroPrepaidPerProbe);
        }
        if prepaid_per_probe >= MAX_UNVALIDATED_PREPAID_EXCLUSIVE {
            return Err(ProbeQuotaConfigError::PrepaidTooLarge { prepaid_per_probe });
        }
        if prepaid_per_probe > capacity {
            return Err(ProbeQuotaConfigError::PrepaidExceedsCapacity {
                prepaid_per_probe,
                capacity,
            });
        }
        if reserve.punch() > capacity {
            return Err(ProbeQuotaConfigError::ReserveExceedsCapacity {
                punch_reserve: reserve.punch(),
                capacity,
            });
        }
        if reserve.punch().checked_add(prepaid_per_probe).is_none() {
            return Err(ProbeQuotaConfigError::QuotaSumOverflow {
                punch_reserve: reserve.punch(),
                prepaid_per_probe,
            });
        }
        Ok(Self {
            capacity,
            refill_bytes,
            refill_interval,
            prepaid_per_probe,
            reserve,
        })
    }

    /// Standard per-connection probe quota configuration:
    /// - `capacity = 8192` bytes
    /// - `refill_bytes = 512` bytes
    /// - `refill_interval = 5s`
    /// - `prepaid_per_probe = 512` bytes
    /// - `reserve = ReachabilityReserve::default_values()`
    pub const fn standard() -> Self {
        Self {
            capacity: 8192,
            refill_bytes: 512,
            refill_interval: Duration::from_secs(5),
            prepaid_per_probe: 512,
            reserve: ReachabilityReserve::default_values(),
        }
    }

    /// Bucket capacity in bytes.
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Bytes refilled per discrete interval.
    pub const fn refill_bytes(&self) -> u64 {
        self.refill_bytes
    }

    /// Time between discrete refills.
    pub const fn refill_interval(&self) -> Duration {
        self.refill_interval
    }

    /// Bytes debited per probe attempt.
    pub const fn prepaid_per_probe(&self) -> u64 {
        self.prepaid_per_probe
    }

    /// Three-tier client reachability reserves.
    pub const fn reserve(&self) -> ReachabilityReserve {
        self.reserve
    }
}

impl Default for ProbeQuotaConfig {
    fn default() -> Self {
        Self::standard()
    }
}

/// Capability token proving a probe attempt passed quota debit.
///
/// Cannot be constructed outside this module and does not implement `Clone` or
/// `Copy` so a single charge cannot be duplicated.
#[derive(Debug, PartialEq, Eq)]
pub struct ProbePrepayment {
    bytes: u64,
}

impl ProbePrepayment {
    /// Number of bytes debited from the token bucket for this probe.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// Probe quota could not satisfy a charge request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("probe quota exhausted: {available} bytes available, {required} bytes required"))]
pub struct QuotaExhaustedError {
    available: u64,
    required: u64,
}

impl QuotaExhaustedError {
    /// Bytes currently available in the bucket after time refill.
    pub const fn available(&self) -> u64 {
        self.available
    }

    /// Minimum bytes required to satisfy the probe charge (including any
    /// client reserve).
    pub const fn required(&self) -> u64 {
        self.required
    }
}

/// Per-connection token bucket gating unvalidated probe attempts.
///
/// Refills discretely over time and resets to full capacity only on a local
/// network change event—never in response to peer frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTokenBucket<I> {
    config: ProbeQuotaConfig,
    tokens: u64,
    last_refill: I,
}

impl<I> ProbeTokenBucket<I>
where
    I: Ord + Copy + Sub<Output = Duration>,
{
    /// Creates a new full token bucket anchored at `now`.
    pub const fn new(config: ProbeQuotaConfig, now: I) -> Self {
        let tokens = config.capacity();
        Self {
            config,
            tokens,
            last_refill: now,
        }
    }

    /// Advances discrete time-based refills up to `now`, preserving any
    /// sub-interval remainder in `last_refill`.
    pub fn refill<C>(&mut self, clock: &C, now: I)
    where
        C: MonotonicClock<Instant = I>,
    {
        self.refill_with(now, |at, by| clock.checked_add(at, by));
    }

    pub(crate) fn refill_with(
        &mut self,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) {
        if now <= self.last_refill {
            return;
        }
        let capacity = self.config.capacity();
        if self.tokens >= capacity {
            self.tokens = capacity;
            self.last_refill = now;
            return;
        }
        let elapsed = now - self.last_refill;
        let interval_nanos = self.config.refill_interval().as_nanos();
        // invariant: `ProbeQuotaConfig` guarantees `refill_interval > Duration::ZERO`.
        let steps_u128 = elapsed.as_nanos() / interval_nanos;
        if steps_u128 == 0 {
            return;
        }
        let added = u64::try_from(steps_u128)
            .ok()
            .and_then(|steps| steps.checked_mul(self.config.refill_bytes()))
            .unwrap_or(u64::MAX);
        let new_tokens = self.tokens.saturating_add(added);
        if new_tokens >= capacity {
            self.tokens = capacity;
            self.last_refill = now;
            return;
        }
        self.tokens = new_tokens;
        // invariant: `steps_u128 * interval_nanos <= elapsed.as_nanos()`, so
        // `consumed <= elapsed` and `last_refill + consumed <= now`.
        let consumed_nanos = steps_u128.saturating_mul(interval_nanos);
        let secs = u64::try_from(consumed_nanos / 1_000_000_000).unwrap_or(u64::MAX);
        let subsec_nanos = (consumed_nanos % 1_000_000_000) as u32;
        let consumed = Duration::new(secs, subsec_nanos);
        self.last_refill = checked_add(self.last_refill, consumed).unwrap_or(now);
    }

    /// Refills the bucket to full capacity and advances the refill baseline to
    /// `self.last_refill.max(now)`.
    ///
    /// Callers must invoke this only for verified local network change events,
    /// never in response to incoming peer frames.
    pub fn refill_on_local_network_change(&mut self, now: I) {
        self.tokens = self.config.capacity();
        self.last_refill = self.last_refill.max(now);
    }

    /// Attempts to debit one client-side probe for `reachability` at `now`,
    /// enforcing the reachability reserve floor.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaExhaustedError`] if `tokens < prepaid_per_probe` or
    /// `tokens - prepaid_per_probe < reserve`.
    pub fn try_charge_client<C>(
        &mut self,
        clock: &C,
        now: I,
        reachability: Reachability,
    ) -> Result<ProbePrepayment, QuotaExhaustedError>
    where
        C: MonotonicClock<Instant = I>,
    {
        self.try_charge_client_with(now, reachability, |at, by| clock.checked_add(at, by))
    }

    pub(crate) fn check_charge_client_with(
        &mut self,
        now: I,
        reachability: Reachability,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<u64, QuotaExhaustedError> {
        self.refill_with(now, checked_add);
        let prepaid = self.config.prepaid_per_probe();
        let reserve = self.config.reserve().for_reachability(reachability);
        // invariant: `ProbeQuotaConfig::new` guarantees `reserve.punch() + prepaid_per_probe` fits in `u64`.
        let required = prepaid + reserve;
        let Some(after_charge) = self.tokens.checked_sub(prepaid) else {
            return Err(QuotaExhaustedError {
                available: self.tokens,
                required,
            });
        };
        if after_charge < reserve {
            return Err(QuotaExhaustedError {
                available: self.tokens,
                required,
            });
        }
        Ok(prepaid)
    }

    pub(crate) fn try_charge_client_with(
        &mut self,
        now: I,
        reachability: Reachability,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<ProbePrepayment, QuotaExhaustedError> {
        let prepaid = self.check_charge_client_with(now, reachability, checked_add)?;
        self.tokens -= prepaid;
        Ok(ProbePrepayment { bytes: prepaid })
    }

    /// Attempts to debit one entity-side active probe (for `Punch` candidates)
    /// at `now`, without client reachability reserve floors.
    ///
    /// # Errors
    ///
    /// Returns [`QuotaExhaustedError`] if `tokens < prepaid_per_probe`.
    pub fn try_charge_entity<C>(
        &mut self,
        clock: &C,
        now: I,
    ) -> Result<ProbePrepayment, QuotaExhaustedError>
    where
        C: MonotonicClock<Instant = I>,
    {
        self.try_charge_entity_with(now, |at, by| clock.checked_add(at, by))
    }

    pub(crate) fn try_charge_entity_with(
        &mut self,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<ProbePrepayment, QuotaExhaustedError> {
        self.refill_with(now, checked_add);
        let prepaid = self.config.prepaid_per_probe();
        let Some(after_charge) = self.tokens.checked_sub(prepaid) else {
            return Err(QuotaExhaustedError {
                available: self.tokens,
                required: prepaid,
            });
        };
        self.tokens = after_charge;
        Ok(ProbePrepayment { bytes: prepaid })
    }

    /// Refills up to `now` and returns the current available bytes.
    pub fn available_bytes<C>(&mut self, clock: &C, now: I) -> u64
    where
        C: MonotonicClock<Instant = I>,
    {
        self.available_bytes_with(now, |at, by| clock.checked_add(at, by))
    }

    pub(crate) fn available_bytes_with(
        &mut self,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> u64 {
        self.refill_with(now, checked_add);
        self.tokens
    }

    /// Refills up to `now` and returns whether a client probe for
    /// `reachability` would succeed.
    pub fn can_charge_client<C>(&mut self, clock: &C, now: I, reachability: Reachability) -> bool
    where
        C: MonotonicClock<Instant = I>,
    {
        self.check_charge_client_with(now, reachability, |at, by| clock.checked_add(at, by))
            .is_ok()
    }

    /// Refills up to `now` and returns whether an entity active probe would
    /// succeed.
    pub fn can_charge_entity<C>(&mut self, clock: &C, now: I) -> bool
    where
        C: MonotonicClock<Instant = I>,
    {
        self.refill(clock, now);
        self.tokens >= self.config.prepaid_per_probe()
    }

    /// Returns the instant at which the next discrete refill will add bytes,
    /// or `None` if the bucket is already at full capacity or the sum overflows
    /// `clock`.
    pub fn next_refill_at<C>(&self, clock: &C) -> Option<I>
    where
        C: MonotonicClock<Instant = I>,
    {
        self.next_refill_at_with(|at, by| clock.checked_add(at, by))
    }

    pub(crate) fn next_refill_at_with(
        &self,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Option<I> {
        if self.tokens >= self.config.capacity() {
            None
        } else {
            checked_add(self.last_refill, self.config.refill_interval())
        }
    }

    /// Returns the quota configuration.
    pub const fn config(&self) -> &ProbeQuotaConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::{
        MAX_UNVALIDATED_PREPAID_EXCLUSIVE, ProbeQuotaConfig, ProbeQuotaConfigError,
        ProbeTokenBucket, QuotaExhaustedError, ReachabilityReserve, ReachabilityReserveError,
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
        assert_eq!(
            bucket
                .try_charge_client(&clock, TestInstant::ZERO, Reachability::Open)
                .unwrap_err(),
            QuotaExhaustedError {
                available: 1024,
                required: 1536
            }
        );

        // Relay floor = 0 -> 2 more charges drop 1024 -> 0.
        for _ in 0..2 {
            assert!(bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Relay));
            bucket
                .try_charge_client(&clock, TestInstant::ZERO, Reachability::Relay)
                .unwrap();
        }
        assert_eq!(bucket.available_bytes(&clock, TestInstant::ZERO), 0);
        assert!(!bucket.can_charge_client(&clock, TestInstant::ZERO, Reachability::Relay));
        assert_eq!(
            bucket
                .try_charge_client(&clock, TestInstant::ZERO, Reachability::Relay)
                .unwrap_err(),
            QuotaExhaustedError {
                available: 0,
                required: 512
            }
        );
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
}
