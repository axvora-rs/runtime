use axvora_observability::{Metrics, ObservabilityError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Counter,
    Gauge,
    Histogram,
}

fn write(metrics: &Metrics, kind: Kind, name: &str, label: &str) -> Result<(), ObservabilityError> {
    let labels = [("id", label)];
    match kind {
        Kind::Counter => metrics.increment(name, &labels).map(|_| ()),
        Kind::Gauge => metrics.set_gauge(name, &labels, 1),
        Kind::Histogram => metrics.observe(name, &labels, 0.1),
    }
}

fn samples(kind: Kind, name: &str) -> Vec<String> {
    match kind {
        Kind::Counter => vec![format!("{name}_total")],
        Kind::Gauge => vec![name.to_owned()],
        Kind::Histogram => ["_bucket", "_sum", "_count"]
            .into_iter()
            .map(|suffix| format!("{name}{suffix}"))
            .collect(),
    }
}

#[test]
fn collisions_match_rendered_sample_names_in_both_orders() {
    let kinds = [Kind::Counter, Kind::Gauge, Kind::Histogram];
    let names = [
        "work",
        "work_total",
        "work_bucket",
        "work_sum",
        "work_count",
    ];
    for first_kind in kinds {
        for second_kind in kinds {
            for first_name in names {
                for second_name in names {
                    let metrics = Metrics::new(4);
                    write(&metrics, first_kind, first_name, "a")
                        .unwrap_or_else(|error| panic!("{error}"));
                    let same_family = first_kind == second_kind && first_name == second_name;
                    let collision = !same_family
                        && samples(first_kind, first_name)
                            .iter()
                            .any(|sample| samples(second_kind, second_name).contains(sample));
                    let result = write(&metrics, second_kind, second_name, "b");
                    if collision {
                        assert!(matches!(
                            result,
                            Err(ObservabilityError::MetricNameConflict(_))
                        ));
                        assert_eq!(metrics.series(), 1);
                    } else {
                        assert!(
                            result.is_ok(),
                            "{first_kind:?} {first_name}, {second_kind:?} {second_name}: {result:?}"
                        );
                        assert_eq!(metrics.series(), 2);
                    }
                }
            }
        }
    }
}

#[test]
fn rejected_writes_leave_the_registry_and_family_index_unchanged() {
    let metrics = Metrics::new(2);
    metrics
        .add("requests", &[], u64::MAX)
        .unwrap_or_else(|error| panic!("{error}"));
    metrics
        .observe("duration", &[], f64::MAX)
        .unwrap_or_else(|error| panic!("{error}"));
    let before = metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(matches!(
        metrics.increment("requests", &[]),
        Err(ObservabilityError::MetricOverflow)
    ));
    assert!(matches!(
        metrics.observe("duration", &[], f64::MAX),
        Err(ObservabilityError::MetricOverflow)
    ));
    assert!(matches!(
        metrics.increment("unregistered", &[]),
        Err(ObservabilityError::SeriesLimit(2))
    ));
    assert!(matches!(
        metrics.set_gauge("unregistered_total", &[], 1),
        Err(ObservabilityError::SeriesLimit(2))
    ));
    assert_eq!(metrics.series(), 2);
    assert_eq!(
        metrics
            .render_prometheus()
            .unwrap_or_else(|error| panic!("{error}")),
        before
    );
}

#[test]
fn many_series_keep_family_collisions_and_updates_correct() {
    let metrics = Metrics::new(12_000);
    for id in 0..6_000 {
        let label = id.to_string();
        let name = format!("gauge_{id}");
        write(&metrics, Kind::Gauge, &name, &label).unwrap_or_else(|error| panic!("{error}"));
        write(&metrics, Kind::Counter, "requests", &label)
            .unwrap_or_else(|error| panic!("{error}"));
    }
    assert_eq!(metrics.series(), 12_000);
    assert_eq!(metrics.increment("requests", &[("id", "0")]), Ok(2));
    assert!(matches!(
        metrics.set_gauge("requests_total", &[], 1),
        Err(ObservabilityError::MetricNameConflict(_))
    ));
    assert_eq!(metrics.series(), 12_000);
}
