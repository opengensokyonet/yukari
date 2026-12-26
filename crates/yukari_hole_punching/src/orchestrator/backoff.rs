//! Exponential retry backoff of one failing choice.

use core::time::Duration;

use crate::policy::OrchestratorConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BackoffState<I> {
    pub(super) failures: u32,
    pub(super) retry_after: Option<I>,
    pub(super) deadline_armed: bool,
}

impl<I: Ord + Copy> BackoffState<I> {
    /// The state after one more failure at `now`: a wait of
    /// `initial * 2^(n-1)`, capped at `max`.
    pub(super) fn after_failure(
        previous: Option<&Self>,
        config: &OrchestratorConfig,
        now: I,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Self {
        let failures = previous.map_or(1, |b| b.failures.saturating_add(1));
        let delay = compute_backoff(
            config.retry_backoff_initial(),
            config.retry_backoff_max(),
            failures,
        );
        let retry_after = checked_add(now, delay).filter(|&at| at > now);
        Self {
            failures,
            retry_after,
            deadline_armed: retry_after.is_some(),
        }
    }

    /// Whether the choice still has to wait at `now`.
    ///
    /// An unrepresentable deadline cannot expire. Retrying on every refresh
    /// would loop between immediately failing links.
    pub(super) fn is_waiting(&self, now: I) -> bool {
        self.retry_after.is_none_or(|retry_after| now < retry_after)
    }

    /// Stops a deadline that has arrived from waking the driver again.
    pub(super) fn disarm_if_due(&mut self, now: I) {
        if self
            .retry_after
            .is_none_or(|retry_after| now >= retry_after)
        {
            self.deadline_armed = false;
        }
    }

    /// The deadline that still has to wake the driver.
    pub(super) fn armed_deadline(&self) -> Option<I> {
        self.retry_after.filter(|_| self.deadline_armed)
    }
}

fn compute_backoff(initial: Duration, max: Duration, failures: u32) -> Duration {
    let mut delay = initial;
    for _ in 1..failures {
        if delay >= max {
            return max;
        }
        delay = delay.saturating_mul(2);
    }
    delay.min(max)
}

#[test]
fn backoff_doubles_past_31_shifts_until_capped() {
    let delay =
        |failures| compute_backoff(Duration::from_nanos(1), Duration::from_secs(10), failures);
    assert_eq!(delay(32), Duration::from_nanos(2_147_483_648));
    assert_eq!(delay(33), Duration::from_nanos(4_294_967_296));
    assert_eq!(delay(34), Duration::from_nanos(8_589_934_592));
    assert_eq!(delay(35), Duration::from_secs(10));
    assert_eq!(delay(u32::MAX), Duration::from_secs(10));
}
