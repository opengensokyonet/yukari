use core::future::{Future, Ready, ready};
use core::ops::{Add, Sub};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;

use nitori_clock::MonotonicClock;

/// Deterministic millisecond-resolution monotonic instant for unit tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TestInstant(pub(crate) u64);

impl TestInstant {
    pub(crate) const ZERO: Self = Self(0);

    pub(crate) const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    pub(crate) const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1000))
    }
}

impl Add<Duration> for TestInstant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        let ms = u64::try_from(rhs.as_millis()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(ms))
    }
}

impl Sub for TestInstant {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Self::Output {
        Duration::from_millis(self.0.saturating_sub(rhs.0))
    }
}

/// Deterministic test clock supporting optional upper bound on `checked_add`.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct TestClock {
    now: TestInstant,
    max_instant: Option<TestInstant>,
}

impl Default for TestClock {
    fn default() -> Self {
        Self {
            now: TestInstant::ZERO,
            max_instant: None,
        }
    }
}

#[allow(dead_code)]
impl TestClock {
    pub(crate) const fn with_max_instant(now: TestInstant, max: TestInstant) -> Self {
        Self {
            now,
            max_instant: Some(max),
        }
    }
}

#[allow(dead_code)]
pub(crate) struct ReadySleep(Ready<()>);

impl Future for ReadySleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl MonotonicClock for TestClock {
    type Instant = TestInstant;
    type Sleep = ReadySleep;

    fn now(&self) -> Self::Instant {
        self.now
    }

    fn checked_add(&self, at: Self::Instant, by: Duration) -> Option<Self::Instant> {
        let ms = u64::try_from(by.as_millis()).ok()?;
        let sum = at.0.checked_add(ms).map(TestInstant)?;
        match self.max_instant {
            Some(max) if sum > max => None,
            _ => Some(sum),
        }
    }

    fn sleep_until(&self, _at: Self::Instant) -> Self::Sleep {
        ReadySleep(ready(()))
    }

    fn timer_granularity(&self) -> Duration {
        Duration::from_millis(1)
    }
}

/// A charge rejected by the connection bucket with its open-address reserve intact.
pub(crate) fn connection_error() -> yukari_connection::quota::QuotaExhaustedError {
    use yukari_connection::quota::{ProbeQuotaConfig, ProbeTokenBucket};
    use yukari_wire::reachability::Reachability;

    let clock = TestClock::default();
    let mut bucket = ProbeTokenBucket::new(ProbeQuotaConfig::standard(), TestInstant::ZERO);
    for _ in 0..14 {
        bucket
            .try_charge_client(&clock, TestInstant::ZERO, Reachability::Open)
            .unwrap();
    }
    bucket
        .try_charge_client(&clock, TestInstant::ZERO, Reachability::Open)
        .unwrap_err()
}

pub(crate) fn target_error(wait: Duration) -> yukari_connection::quota::QuotaExhaustedError {
    let elapsed = Duration::from_secs(15) - wait;
    yukari_connection::quota::test_util::check_depleted_target(elapsed).unwrap_err()
}
