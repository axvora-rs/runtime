//! Error-budget tracking over a bounded rolling window.
//!
//! [`ErrorBudgetTracker`] keeps the most recent events for one objective and
//! derives the error budget, its remaining share, and the burn rate from good
//! events over total events:
//!
//! - allowed bad events = `total * (1 - target)`
//! - remaining budget = allowed bad events - actual bad events (saturating)
//! - burn rate = bad events / allowed bad events, fixed point where
//!   [`BURN_RATE_SCALE`] means exactly on budget
//!
//! The window is time-based and bounded in both age and sample count. A
//! poisoned lock is recovered rather than propagated, and all arithmetic
//! saturates, so recording never panics on the request path.

use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::{
    Metrics, ObservabilityError,
    slo::{BASIS_POINTS_SCALE, SloObjective},
};

/// Maximum samples retained by one tracker, regardless of window length.
pub const MAX_SLO_WINDOW_EVENTS: usize = 4096;
/// Fixed-point scale for burn rates: `1000` is exactly on budget (1x).
pub const BURN_RATE_SCALE: u64 = 1000;

/// Outcome of one recorded event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventOutcome {
    Good,
    Bad,
}

/// State of an error budget at a point in time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetState {
    /// Bad events are below the allowed budget.
    Healthy,
    /// The budget is exactly consumed; the next bad event breaches it.
    Exhausted,
    /// Bad events exceed the allowed budget.
    Breached,
}

impl BudgetState {
    /// Every state, for cardinality checks and exhaustive iteration.
    pub const ALL: [Self; 3] = [Self::Healthy, Self::Exhausted, Self::Breached];

    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Exhausted => "exhausted",
            Self::Breached => "breached",
        }
    }
}

/// Immutable snapshot of one objective's budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorBudget {
    pub objective: SloObjective,
    pub total: u64,
    pub good: u64,
    pub bad: u64,
    pub allowed_bad: u64,
    pub remaining: u64,
    pub burn_rate_milli: u64,
    pub state: BudgetState,
}

impl ErrorBudget {
    /// Observed error ratio in basis points, capped at 100%.
    pub fn error_basis_points(&self) -> u16 {
        if self.total == 0 {
            return 0;
        }
        let scaled = u128::from(self.bad) * u128::from(BASIS_POINTS_SCALE) / u128::from(self.total);
        u16::try_from(scaled.min(u128::from(BASIS_POINTS_SCALE))).unwrap_or(10_000)
    }

    /// Remaining budget as permille of the allowed budget (`0..=1000`).
    ///
    /// A fully consumed budget is `0`. When the target leaves no allowed
    /// errors at all, the fraction is `1000` until a bad event arrives and
    /// `0` afterwards.
    pub fn remaining_permille(&self) -> u64 {
        if self.allowed_bad == 0 {
            return if self.bad == 0 { 1_000 } else { 0 };
        }
        let scaled =
            u128::from(self.remaining) * u128::from(BURN_RATE_SCALE) / u128::from(self.allowed_bad);
        u64::try_from(scaled.min(u128::from(u64::MAX))).unwrap_or(u64::MAX)
    }

    /// Bounded label set: service, kind, and state, all from closed enums.
    pub fn labels(&self) -> [(&'static str, &'static str); 3] {
        let [service, kind] = self.objective.labels();
        [service, kind, ("slo_state", self.state.label())]
    }
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    at: u64,
    good: bool,
}

#[derive(Debug, Default)]
struct WindowState {
    samples: VecDeque<Sample>,
}

/// Bounded, fail-safe error-budget tracker for one objective.
///
/// Share one instance behind an `Arc` rather than cloning it.
#[derive(Debug)]
pub struct ErrorBudgetTracker {
    inner: Mutex<WindowState>,
    objective: SloObjective,
    capacity: usize,
}

impl ErrorBudgetTracker {
    /// Tracker with the maximum retained sample count.
    pub fn new(objective: SloObjective) -> Self {
        Self {
            inner: Mutex::new(WindowState::default()),
            objective,
            capacity: MAX_SLO_WINDOW_EVENTS,
        }
    }

    /// Tracker with an explicit sample cap, which keeps memory bounded on
    /// high-traffic objectives. The cap must be `1..=MAX_SLO_WINDOW_EVENTS`.
    pub fn with_capacity(
        objective: SloObjective,
        capacity: usize,
    ) -> Result<Self, ObservabilityError> {
        if capacity == 0 || capacity > MAX_SLO_WINDOW_EVENTS {
            return Err(ObservabilityError::InvalidSloConfig(format!(
                "capacity must be between 1 and {MAX_SLO_WINDOW_EVENTS}"
            )));
        }
        Ok(Self {
            inner: Mutex::new(WindowState::default()),
            objective,
            capacity,
        })
    }

    pub fn objective(&self) -> SloObjective {
        self.objective
    }

    /// Records one event at `at_seconds` (a monotonic timestamp).
    ///
    /// Events older than the objective's window are evicted first, and the
    /// oldest sample is dropped when the cap is reached, so retained state is
    /// bounded by both time and count.
    pub fn record(&self, at_seconds: u64, outcome: EventOutcome) {
        let mut state = self.lock();
        evict(
            &mut state.samples,
            at_seconds,
            self.objective.window_seconds(),
        );
        if state.samples.len() >= self.capacity {
            state.samples.pop_front();
        }
        state.samples.push_back(Sample {
            at: at_seconds,
            good: outcome == EventOutcome::Good,
        });
    }

    /// Computes the budget over the window ending at `now_seconds`.
    pub fn snapshot(&self, now_seconds: u64) -> ErrorBudget {
        let mut state = self.lock();
        evict(
            &mut state.samples,
            now_seconds,
            self.objective.window_seconds(),
        );
        summarize(self.objective, state.samples.iter(), now_seconds)
    }

    /// Publishes the remaining budget and burn rate as bounded gauges.
    ///
    /// Series are labeled only with the closed objective and state
    /// vocabularies, so the registry grows by at most two series per
    /// objective.
    pub fn publish(&self, metrics: &Metrics, now_seconds: u64) -> Result<(), ObservabilityError> {
        let budget = self.snapshot(now_seconds);
        let labels = budget.labels();
        metrics.set_gauge(
            "axvora_slo_error_budget_remaining_permille",
            &labels,
            i64::try_from(budget.remaining_permille()).unwrap_or(i64::MAX),
        )?;
        metrics.set_gauge(
            "axvora_slo_burn_rate_milli",
            &labels,
            i64::try_from(budget.burn_rate_milli).unwrap_or(i64::MAX),
        )
    }

    fn lock(&self) -> MutexGuard<'_, WindowState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Poisons the internal lock so the fail-safe path can be tested.
    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            panic!("intentional poison for the fail-safe test");
        }));
    }
}

fn evict(samples: &mut VecDeque<Sample>, now: u64, window_seconds: u32) {
    let window = u64::from(window_seconds);
    while let Some(front) = samples.front() {
        if front.at.saturating_add(window) < now {
            samples.pop_front();
        } else {
            break;
        }
    }
}

fn summarize<'a>(
    objective: SloObjective,
    samples: impl Iterator<Item = &'a Sample>,
    now: u64,
) -> ErrorBudget {
    let window = u64::from(objective.window_seconds());
    let mut total = 0u64;
    let mut good = 0u64;
    for sample in samples {
        if sample.at > now || sample.at.saturating_add(window) < now {
            continue;
        }
        total = total.saturating_add(1);
        if sample.good {
            good = good.saturating_add(1);
        }
    }
    let bad = total.saturating_sub(good);
    let allowed_bad = allowed_bad(total, objective.allowed_error_basis_points());
    let remaining = allowed_bad.saturating_sub(bad);
    let burn_rate_milli = burn_rate_milli(bad, allowed_bad);
    let state = if bad > allowed_bad {
        BudgetState::Breached
    } else if total > 0 && bad > 0 && bad == allowed_bad {
        BudgetState::Exhausted
    } else {
        BudgetState::Healthy
    };
    ErrorBudget {
        objective,
        total,
        good,
        bad,
        allowed_bad,
        remaining,
        burn_rate_milli,
        state,
    }
}

fn allowed_bad(total: u64, allowed_basis_points: u16) -> u64 {
    let scaled =
        u128::from(total) * u128::from(allowed_basis_points) / u128::from(BASIS_POINTS_SCALE);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

fn burn_rate_milli(bad: u64, allowed_bad: u64) -> u64 {
    if allowed_bad == 0 {
        return if bad == 0 { 0 } else { u64::MAX };
    }
    let scaled = u128::from(bad) * u128::from(BURN_RATE_SCALE) / u128::from(allowed_bad);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}
