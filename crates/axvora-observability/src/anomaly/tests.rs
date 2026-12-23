use std::collections::BTreeSet;

use crate::ObservabilityError;

use super::*;

fn config() -> AnomalyConfig {
    AnomalyConfig {
        window: 4,
        errors: Threshold {
            warn: 2,
            critical: 3,
        },
        rejected: Threshold {
            warn: 2,
            critical: 3,
        },
        saturation: Threshold {
            warn: 800,
            critical: 950,
        },
    }
}

fn detector(config: AnomalyConfig) -> AnomalyDetector {
    AnomalyDetector::new(config).unwrap_or_else(|error| panic!("{error}"))
}

fn alert(signal: SignalKind, severity: Severity) -> Option<AnomalyAlert> {
    Some(AnomalyAlert { signal, severity })
}

#[test]
fn detects_anomalies_at_the_threshold() {
    let detector = detector(config());

    assert_eq!(detector.record(RuntimeSignal::Error), None);
    assert_eq!(
        detector.record(RuntimeSignal::Error),
        alert(SignalKind::Error, Severity::Warning)
    );
    assert_eq!(
        detector.record(RuntimeSignal::Error),
        alert(SignalKind::Error, Severity::Critical)
    );

    assert_eq!(detector.record(RuntimeSignal::RejectedRequest), None);
    assert_eq!(
        detector.record(RuntimeSignal::RejectedRequest),
        alert(SignalKind::RejectedRequest, Severity::Warning)
    );

    assert_eq!(detector.record(RuntimeSignal::Saturation(799)), None);
    assert_eq!(
        detector.record(RuntimeSignal::Saturation(800)),
        alert(SignalKind::Saturation, Severity::Warning)
    );
    assert_eq!(
        detector.record(RuntimeSignal::Saturation(950)),
        alert(SignalKind::Saturation, Severity::Critical)
    );
}

#[test]
fn normal_traffic_does_not_alert() {
    let detector = detector(config());
    for _ in 0..50 {
        assert_eq!(detector.record(RuntimeSignal::Success), None);
    }
    assert_eq!(detector.record(RuntimeSignal::Error), None);
    assert_eq!(detector.record(RuntimeSignal::RejectedRequest), None);
    assert_eq!(detector.record(RuntimeSignal::Saturation(500)), None);
}

#[test]
fn rolling_window_ages_out_old_events() {
    let detector = detector(AnomalyConfig {
        window: 2,
        ..config()
    });
    assert_eq!(detector.record(RuntimeSignal::Error), None);
    assert_eq!(
        detector.record(RuntimeSignal::Error),
        alert(SignalKind::Error, Severity::Warning)
    );
    // Healthy samples evict the burst, so a later single error stays quiet.
    assert_eq!(detector.record(RuntimeSignal::Success), None);
    assert_eq!(detector.record(RuntimeSignal::Success), None);
    assert_eq!(detector.record(RuntimeSignal::Error), None);
}

#[test]
fn alert_labels_are_bounded_and_closed() {
    let mut series = BTreeSet::new();
    for signal in SignalKind::ALL {
        for severity in Severity::ALL {
            let labels = AnomalyAlert { signal, severity }.labels();
            let keys: BTreeSet<&str> = labels.iter().map(|(key, _)| *key).collect();
            assert_eq!(keys, BTreeSet::from(["signal", "severity"]));
            for (_, value) in labels {
                assert!(
                    [
                        "error",
                        "rejected_request",
                        "saturation",
                        "warning",
                        "critical"
                    ]
                    .contains(&value),
                    "`{value}` is not a closed label value"
                );
            }
            series.insert((signal.label(), severity.label()));
        }
    }
    assert_eq!(series.len(), AnomalyAlert::MAX_SERIES);
}

#[test]
fn records_carry_no_pii() {
    // Detection input is a closed enum: there is no field through which a
    // tenant, principal, path, or payload could enter. The rendered records
    // are therefore a subset of the closed vocabulary.
    let expected: BTreeSet<String> = SignalKind::ALL
        .iter()
        .flat_map(|signal| {
            Severity::ALL.map(|severity| {
                AnomalyAlert {
                    signal: *signal,
                    severity,
                }
                .to_string()
            })
        })
        .collect();

    let detector = detector(config());
    let mut records = BTreeSet::new();
    for _ in 0..4 {
        if let Some(alert) = detector.record(RuntimeSignal::Error) {
            records.insert(alert.to_string());
        }
    }
    assert!(!records.is_empty());
    for record in &records {
        assert!(expected.contains(record), "unexpected record: {record}");
        for forbidden in ["tenant", "user", "principal", "/", "@", "\n", "\t"] {
            assert!(
                !record.contains(forbidden),
                "record leaked `{forbidden}`: {record}"
            );
        }
    }
}

#[test]
fn detector_failure_is_fail_safe() {
    let detector = detector(AnomalyConfig {
        errors: Threshold {
            warn: 1,
            critical: 2,
        },
        ..config()
    });

    // Poison the internal lock from a panicking guard.
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = detector
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        panic!("intentional poison for the fail-safe test");
    }));
    assert!(poisoned.is_err());

    // A poisoned lock is recovered instead of panicking on the request path.
    assert_eq!(
        detector.record(RuntimeSignal::Error),
        alert(SignalKind::Error, Severity::Warning)
    );

    // Out-of-range saturation is clamped, and long bursts stay saturating.
    assert_eq!(
        detector.record(RuntimeSignal::Saturation(u16::MAX)),
        alert(SignalKind::Saturation, Severity::Critical)
    );
    for _ in 0..10_000 {
        detector.record(RuntimeSignal::Error);
    }
}

#[test]
fn invalid_config_is_rejected_without_panicking() {
    let cases = [
        AnomalyConfig {
            window: 0,
            ..config()
        },
        AnomalyConfig {
            window: MAX_ANOMALY_WINDOW + 1,
            ..config()
        },
        AnomalyConfig {
            errors: Threshold {
                warn: 0,
                critical: 1,
            },
            ..config()
        },
        AnomalyConfig {
            rejected: Threshold {
                warn: 5,
                critical: 4,
            },
            ..config()
        },
        AnomalyConfig {
            saturation: Threshold {
                warn: 900,
                critical: 1001,
            },
            ..config()
        },
    ];
    for case in cases {
        assert!(
            matches!(
                AnomalyDetector::new(case),
                Err(ObservabilityError::InvalidAnomalyConfig(_))
            ),
            "configuration should be rejected: {case:?}"
        );
    }
}
