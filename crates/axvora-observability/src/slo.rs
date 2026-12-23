//! Service objectives and error budgets.
//!
//! [`SloObjective`] is validated, typed configuration over a closed service
//! vocabulary. [`ErrorBudgetTracker`] turns good/total event counts into the
//! remaining error budget and burn rate for one objective. Together they back
//! the `SLOs are defined` and `Error budgets are tracked` acceptance criteria;
//! metrics and traces are provided by [`Metrics`](crate::Metrics) and the OTLP
//! pipeline.

mod budget;
mod objective;

pub use budget::{
    BURN_RATE_SCALE, BudgetState, ErrorBudget, ErrorBudgetTracker, EventOutcome,
    MAX_SLO_WINDOW_EVENTS,
};
pub use objective::{
    BASIS_POINTS_SCALE, DEFAULT_AVAILABILITY_TARGET_BASIS_POINTS,
    DEFAULT_LATENCY_TARGET_BASIS_POINTS, DEFAULT_LATENCY_THRESHOLD_MILLIS, DEFAULT_WINDOW_SECONDS,
    MAX_LATENCY_THRESHOLD_MILLIS, MAX_SLO_WINDOW_SECONDS, MIN_SLO_WINDOW_SECONDS, ServiceLabel,
    SloKind, SloObjective, default_objectives,
};

#[cfg(test)]
mod tests;
