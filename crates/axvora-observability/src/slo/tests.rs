use std::collections::BTreeSet;

use crate::{Metrics, ObservabilityError};

use super::*;

fn objective(target_basis_points: u16) -> SloObjective {
    SloObjective::new(
        ServiceLabel::Host,
        SloKind::Availability,
        target_basis_points,
        3_600,
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

fn tracker(target_basis_points: u16) -> ErrorBudgetTracker {
    ErrorBudgetTracker::new(objective(target_basis_points))
}

fn record(tracker: &ErrorBudgetTracker, at: u64, good: u64, bad: u64) {
    for _ in 0..good {
        tracker.record(at, EventOutcome::Good);
    }
    for _ in 0..bad {
        tracker.record(at, EventOutcome::Bad);
    }
}

#[test]
fn objective_is_met_when_no_events_fail() {
    let tracker = tracker(9_900);
    record(&tracker, 0, 100, 0);

    let budget = tracker.snapshot(0);
    assert_eq!(budget.state, BudgetState::Healthy);
    assert_eq!((budget.total, budget.good, budget.bad), (100, 100, 0));
    assert_eq!(budget.allowed_bad, 1);
    assert_eq!(budget.remaining, 1);
    assert_eq!(budget.burn_rate_milli, 0);
    assert_eq!(budget.error_basis_points(), 0);
    assert_eq!(budget.remaining_permille(), 1_000);
}

#[test]
fn objective_is_breached_when_failures_exceed_the_budget() {
    let tracker = tracker(9_900);
    record(&tracker, 0, 98, 2);

    let budget = tracker.snapshot(0);
    assert_eq!(budget.state, BudgetState::Breached);
    assert_eq!(budget.bad, 2);
    assert_eq!(budget.allowed_bad, 1);
    assert_eq!(budget.remaining, 0);
    assert_eq!(budget.error_basis_points(), 200);
}

#[test]
fn budget_exhaustion_is_reported_at_exactly_the_allowed_errors() {
    let tracker = tracker(9_900);
    record(&tracker, 0, 99, 1);

    let budget = tracker.snapshot(0);
    assert_eq!(budget.state, BudgetState::Exhausted);
    assert_eq!(budget.remaining, 0);
    assert_eq!(budget.remaining_permille(), 0);
    assert_eq!(budget.burn_rate_milli, BURN_RATE_SCALE);
}

#[test]
fn burn_rate_is_bad_events_over_allowed_events() {
    let tracker = tracker(9_900);
    record(&tracker, 0, 197, 3);

    // 1% of 200 events allows 2 bad events, so 3 bad events burn 1.5x.
    let budget = tracker.snapshot(0);
    assert_eq!(budget.allowed_bad, 2);
    assert_eq!(budget.burn_rate_milli, 1_500);

    // A 100% target allows no error budget at all.
    let strict = ErrorBudgetTracker::new(objective(10_000));
    record(&strict, 0, 1, 0);
    assert_eq!(strict.snapshot(0).burn_rate_milli, 0);
    record(&strict, 0, 0, 1);
    assert_eq!(strict.snapshot(0).burn_rate_milli, u64::MAX);
}

#[test]
fn window_rollover_evicts_old_events() {
    let tracker = ErrorBudgetTracker::new(
        SloObjective::new(
            ServiceLabel::Host,
            SloKind::Latency {
                threshold_millis: 250,
            },
            9_900,
            60,
        )
        .unwrap_or_else(|error| panic!("{error}")),
    );
    tracker.record(0, EventOutcome::Good);
    tracker.record(30, EventOutcome::Bad);

    let mid = tracker.snapshot(30);
    assert_eq!((mid.total, mid.bad), (2, 1));

    // At 61s the event at 0s has aged out; the event at 30s is still inside.
    let later = tracker.snapshot(61);
    assert_eq!((later.total, later.bad), (1, 1));

    // Recording also evicts, so state cannot grow past the window.
    tracker.record(61, EventOutcome::Good);
    assert_eq!(tracker.snapshot(61).total, 2);
    assert_eq!(tracker.snapshot(200).total, 0);
}

#[test]
fn invalid_configuration_is_rejected() {
    let availability = SloKind::Availability;
    assert!(matches!(
        SloObjective::new(ServiceLabel::Host, availability, 0, 3_600),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
    assert!(matches!(
        SloObjective::new(ServiceLabel::Host, availability, 10_001, 3_600),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
    assert!(matches!(
        SloObjective::new(ServiceLabel::Host, availability, 9_900, 0),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
    assert!(matches!(
        SloObjective::new(
            ServiceLabel::Host,
            availability,
            9_900,
            MAX_SLO_WINDOW_SECONDS + 1
        ),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
    for threshold_millis in [0, MAX_LATENCY_THRESHOLD_MILLIS + 1] {
        assert!(matches!(
            SloObjective::new(
                ServiceLabel::Host,
                SloKind::Latency { threshold_millis },
                9_900,
                3_600
            ),
            Err(ObservabilityError::InvalidSloConfig(_))
        ));
    }
    assert!(matches!(
        ErrorBudgetTracker::with_capacity(objective(9_900), 0),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
    assert!(matches!(
        ErrorBudgetTracker::with_capacity(objective(9_900), MAX_SLO_WINDOW_EVENTS + 1),
        Err(ObservabilityError::InvalidSloConfig(_))
    ));
}

#[test]
fn labels_are_bounded_and_carry_no_free_form_data() {
    let services: BTreeSet<_> = ServiceLabel::ALL
        .into_iter()
        .map(ServiceLabel::label)
        .collect();
    assert_eq!(services.len(), ServiceLabel::ALL.len());

    let states: BTreeSet<_> = BudgetState::ALL
        .into_iter()
        .map(BudgetState::label)
        .collect();
    assert_eq!(states.len(), BudgetState::ALL.len());

    let defaults: Vec<_> = default_objectives().collect();
    assert_eq!(defaults.len(), ServiceLabel::ALL.len() * 2);
    let series: BTreeSet<_> = defaults
        .iter()
        .map(|objective| objective.labels())
        .collect();
    assert_eq!(series.len(), defaults.len());

    let tracker = tracker(9_900);
    record(&tracker, 0, 1, 0);
    let labels = tracker.snapshot(0).labels();
    assert_eq!(
        labels.map(|(name, _)| name),
        ["slo_service", "slo_kind", "slo_state"]
    );
    assert_eq!(labels[0].1, "host");
    assert_eq!(labels[1].1, "availability");
    assert!(states.contains(labels[2].1));

    // The sample cap bounds retained state even under sustained traffic.
    let capped = ErrorBudgetTracker::with_capacity(objective(9_900), 2)
        .unwrap_or_else(|error| panic!("{error}"));
    record(&capped, 0, 10, 0);
    assert_eq!(capped.snapshot(0).total, 2);
}

#[test]
fn publish_emits_bounded_gauges() {
    let metrics = Metrics::new(16);
    let tracker = tracker(9_900);
    record(&tracker, 0, 99, 1);
    tracker
        .publish(&metrics, 0)
        .unwrap_or_else(|error| panic!("{error}"));

    let rendered = metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(rendered.contains(
        "axvora_slo_error_budget_remaining_permille{slo_kind=\"availability\",slo_service=\"host\",slo_state=\"exhausted\"} 0"
    ));
    assert!(rendered.contains(
        "axvora_slo_burn_rate_milli{slo_kind=\"availability\",slo_service=\"host\",slo_state=\"exhausted\"} 1000"
    ));
}

#[test]
fn poisoned_lock_is_recovered() {
    let tracker = tracker(9_900);
    record(&tracker, 0, 1, 0);
    tracker.poison_for_test();

    // The poisoned lock is recovered instead of panicking on the request path.
    let budget = tracker.snapshot(0);
    assert_eq!(budget.total, 1);
    tracker.record(1, EventOutcome::Good);
    assert_eq!(tracker.snapshot(1).total, 2);
}
