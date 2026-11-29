//! Growing waits for retries: each wait doubles up to a cap, with a random extra so nodes
//! retrying together spread out.

use std::time::Duration;

/// The extra wait: up to this share of the wait, at random.
const JITTER_PERCENT: u64 = 25;

#[derive(Clone, Debug)]
pub struct Backoff {
    first: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    /// Waits from `first`, doubling, never past `max` (before the random extra).
    pub fn new(first: Duration, max: Duration) -> Self {
        Self { first, max, next: first.min(max) }
    }

    /// The wait before the next try.
    pub fn next_wait(&mut self) -> Duration {
        let wait = self.next;
        self.next = self.next.saturating_mul(2).min(self.max);
        let extra_ms = wait.as_millis() as u64 * JITTER_PERCENT / 100;
        wait + Duration::from_millis(if extra_ms == 0 { 0 } else { rand::random::<u64>() % (extra_ms + 1) })
    }

    /// Back to the first wait, after a success.
    pub fn reset(&mut self) {
        self.next = self.first.min(self.max);
    }

    /// The `count`-th wait (from 1) without the random extra, for retries counted elsewhere.
    pub fn nth(first: Duration, max: Duration, count: u32) -> Duration {
        first.saturating_mul(1 << count.saturating_sub(1).min(16)).min(max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_double_up_to_the_cap_with_a_bounded_extra() {
        let mut backoff = Backoff::new(Duration::from_secs(2), Duration::from_secs(10));
        let waits: Vec<Duration> = (0..5).map(|_| backoff.next_wait()).collect();
        for (wait, base) in waits.iter().zip([2, 4, 8, 10, 10]) {
            let base = Duration::from_secs(base);
            assert!(*wait >= base && *wait <= base + base / 4, "{wait:?} for {base:?}");
        }
        backoff.reset();
        assert!(backoff.next_wait() < Duration::from_secs(3));
        assert_eq!(Backoff::nth(Duration::from_secs(1), Duration::from_secs(16), 1), Duration::from_secs(1));
        assert_eq!(Backoff::nth(Duration::from_secs(1), Duration::from_secs(16), 4), Duration::from_secs(8));
        assert_eq!(Backoff::nth(Duration::from_secs(1), Duration::from_secs(16), 40), Duration::from_secs(16));
    }
}
