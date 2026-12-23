//! A minimum duration for failed password sign-ins.
//!
//! A wrong password is checked with the Argon2 cost stored in its hash, and an
//! unknown account with the configured one. After a change of cost the two
//! differ by tens of milliseconds, enough to tell whether an account exists.
//! Holding every failure until one shared deadline hides the difference.

use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};

/// How many past failures set the pace.
const WINDOW: usize = 32;
/// The longest a failure is ever held.
pub(crate) const MAX_FLOOR: Duration = Duration::from_secs(5);

/// The deadline of failed sign-ins: at least the configured minimum, and a
/// quarter above the slowest recent failure, so load and older, heavier
/// hashes stay covered.
pub(crate) struct FailureFloor {
    minimum: Duration,
    recent: Mutex<Recent>,
}

struct Recent {
    durations: [Duration; WINDOW],
    next: usize,
}

impl FailureFloor {
    pub(crate) fn new(minimum: Duration) -> Self {
        Self {
            minimum,
            recent: Mutex::new(Recent {
                durations: [Duration::ZERO; WINDOW],
                next: 0,
            }),
        }
    }

    /// How long a failure that took `natural` must last in all.
    ///
    /// Judged by the failures before it: one that is slower than all of them
    /// shows, and raises the ones that follow until the window forgets it.
    /// Only a minimum above the heaviest hash hides it always. `natural` never includes
    /// a wait, or each failure would push the next one further.
    pub(crate) fn hold(&self, natural: Duration) -> Duration {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        let slowest = recent
            .durations
            .iter()
            .max()
            .copied()
            .unwrap_or(Duration::ZERO);
        let slot = recent.next;
        recent.durations[slot] = natural;
        recent.next = (slot + 1) % WINDOW;
        (slowest + slowest / 4).max(self.minimum).min(MAX_FLOOR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMUM: Duration = Duration::from_millis(250);
    const FAST: Duration = Duration::from_millis(30);

    #[test]
    fn fast_failures_stay_at_the_minimum() {
        let floor = FailureFloor::new(MINIMUM);
        for _ in 0..100 {
            assert_eq!(floor.hold(FAST), MINIMUM);
        }
    }

    #[test]
    fn a_slow_failure_raises_the_next_ones_until_it_leaves_the_window() {
        let floor = FailureFloor::new(MINIMUM);
        let slow = Duration::from_millis(400);
        assert_eq!(floor.hold(slow), MINIMUM);
        for _ in 0..WINDOW {
            assert_eq!(floor.hold(FAST), Duration::from_millis(500));
        }
        assert_eq!(floor.hold(FAST), MINIMUM);
    }

    #[test]
    fn nothing_is_held_past_the_maximum() {
        let floor = FailureFloor::new(MINIMUM);
        floor.hold(Duration::from_secs(60));
        assert_eq!(floor.hold(FAST), MAX_FLOOR);
    }

    #[test]
    fn a_zero_minimum_leaves_only_the_pace_of_past_failures() {
        let floor = FailureFloor::new(Duration::ZERO);
        assert_eq!(floor.hold(Duration::from_millis(40)), Duration::ZERO);
        assert_eq!(floor.hold(FAST), Duration::from_millis(50));
    }
}
