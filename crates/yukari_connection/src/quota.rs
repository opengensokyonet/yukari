//! Per-connection probe quota token bucket and client reachability reserves.

use core::fmt::Debug;
use core::ops::Sub;
use core::time::Duration;

use nitori_clock::MonotonicClock;
use snafu::Snafu;
use yukari_wire::reachability::Reachability;

#[cfg(feature = "test-util")]
pub use crate::driver_state::prepayment::test_util;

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

/// Connection balance and charge at the time of a refused probe.
///
/// ```compile_fail,E0451
/// use yukari_connection::quota::ConnectionShortfall;
/// use std::time::Duration;
/// let _ = ConnectionShortfall { available: 1, required: 0, retry_after: Duration::ZERO };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionShortfall {
    available: u64,
    required: u64,
    retry_after: Duration,
}

/// Unvalidated target allowance and prepayment at the time of refusal.
///
/// ```compile_fail,E0451
/// use yukari_connection::quota::TargetShortfall;
/// use std::time::Duration;
/// let _ = TargetShortfall { available: 512, required: 512, retry_after: Duration::from_secs(1) };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetShortfall {
    available: u64,
    required: u64,
    retry_after: Duration,
}

/// Prepayment and earliest slot release for an untracked target.
///
/// ```compile_fail,E0451
/// use yukari_connection::quota::TargetTableWait;
/// use std::time::Duration;
/// let _ = TargetTableWait { required: 0, retry_after: Duration::from_secs(1) };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetTableWait {
    required: u64,
    retry_after: Duration,
}

/// The limit that refused a probe at admission time.
///
/// Measurements come from the rejecting limit. Inspect them with
/// [`Self::available`], [`Self::required`] and [`Self::retry_after`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum QuotaExhaustedError {
    /// The connection bucket cannot pay while preserving its reserve.
    #[snafu(display(
        "connection probe quota exhausted: {} bytes available, {} bytes required",
        shortfall.available, shortfall.required
    ))]
    Connection {
        /// Balance, charge including any reserve, and time until refill.
        shortfall: ConnectionShortfall,
    },
    /// The unvalidated target cannot accept another prepayment.
    #[snafu(display(
        "unvalidated target quota exhausted: {} bytes available, {} bytes required",
        shortfall.available, shortfall.required
    ))]
    UnvalidatedTarget {
        /// Allowance, prepayment, and time until target refill.
        shortfall: TargetShortfall,
    },
    /// A new target needs a slot. Tracked targets can still be probed.
    #[snafu(display("unvalidated target table full"))]
    TargetTableFull {
        /// Prepayment and expected wait for a slot.
        wait: TargetTableWait,
    },
}

impl QuotaExhaustedError {
    pub(crate) fn unvalidated_target(available: u64, required: u64, retry_after: Duration) -> Self {
        debug_assert!(available < required);
        Self::UnvalidatedTarget {
            shortfall: TargetShortfall {
                available,
                required,
                retry_after,
            },
        }
    }

    pub(crate) fn target_table_full(required: u64, retry_after: Duration) -> Self {
        debug_assert!(required > 0);
        Self::TargetTableFull {
            wait: TargetTableWait {
                required,
                retry_after,
            },
        }
    }

    /// Bytes available in the limiting bucket, or zero without a target slot.
    pub const fn available(&self) -> u64 {
        match self {
            Self::Connection { shortfall } => shortfall.available,
            Self::UnvalidatedTarget { shortfall } => shortfall.available,
            Self::TargetTableFull { .. } => 0,
        }
    }

    /// Minimum bytes needed for this charge, including any client reserve.
    pub const fn required(&self) -> u64 {
        match self {
            Self::Connection { shortfall } => shortfall.required,
            Self::UnvalidatedTarget { shortfall } => shortfall.required,
            Self::TargetTableFull { wait } => wait.required,
        }
    }

    /// Suggested wait until the next refill or slot release.
    pub const fn retry_after(&self) -> Duration {
        match self {
            Self::Connection { shortfall } => shortfall.retry_after,
            Self::UnvalidatedTarget { shortfall } => shortfall.retry_after,
            Self::TargetTableFull { wait } => wait.retry_after,
        }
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

    fn next_refill_delay(&self, now: I) -> Duration {
        if self.tokens >= self.config.capacity() {
            self.config.refill_interval()
        } else if now >= self.last_refill {
            self.config
                .refill_interval()
                .saturating_sub(now - self.last_refill)
        } else {
            (self.last_refill - now).saturating_add(self.config.refill_interval())
        }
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
        if self.tokens < required {
            return Err(QuotaExhaustedError::Connection {
                shortfall: ConnectionShortfall {
                    available: self.tokens,
                    required,
                    retry_after: self.next_refill_delay(now),
                },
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
        self.check_charge_entity_with(now, |at, by| clock.checked_add(at, by))?;
        Ok(self.commit_entity_charge())
    }

    pub(crate) fn check_charge_entity_with(
        &mut self,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<u64, QuotaExhaustedError> {
        self.refill_with(now, checked_add);
        let required = self.config.prepaid_per_probe();
        if self.tokens < required {
            return Err(QuotaExhaustedError::Connection {
                shortfall: ConnectionShortfall {
                    available: self.tokens,
                    required,
                    retry_after: self.next_refill_delay(now),
                },
            });
        }
        Ok(required)
    }

    /// The same loan checked the balance before claiming the path.
    pub(crate) fn commit_entity_charge(&mut self) -> ProbePrepayment {
        let bytes = self.config.prepaid_per_probe();
        debug_assert!(self.tokens >= bytes);
        self.tokens -= bytes;
        ProbePrepayment { bytes }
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
        self.check_charge_entity_with(now, |at, by| clock.checked_add(at, by))
            .is_ok()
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
mod tests;
