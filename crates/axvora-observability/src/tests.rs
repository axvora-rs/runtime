use super::*;

#[test]
fn renders_counters_gauges_and_histograms() {
    let metrics = Metrics::new(100);
    metrics
        .increment("http_requests", &[("route", "/health"), ("method", "GET")])
        .unwrap_or_else(|error| panic!("{error}"));
    metrics
        .add(
            "http_requests",
            &[("route", "/health"), ("method", "GET")],
            2,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    metrics
        .set_gauge("queue_depth", &[], 7)
        .unwrap_or_else(|error| panic!("{error}"));
    metrics
        .observe("request_seconds", &[("route", "/health")], 0.03)
        .unwrap_or_else(|error| panic!("{error}"));

    let rendered = metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(rendered.contains("http_requests_total{method=\"GET\",route=\"/health\"} 3"));
    assert!(rendered.contains("queue_depth 7"));
    assert!(rendered.contains("request_seconds_bucket{route=\"/health\",le=\"0.025\"} 0"));
    assert!(rendered.contains("request_seconds_bucket{route=\"/health\",le=\"0.05\"} 1"));
    assert!(rendered.contains("request_seconds_count{route=\"/health\"} 1"));
}

#[test]
fn escapes_label_values() {
    let metrics = Metrics::new(10);
    assert!(matches!(
        metrics.increment("errors", &[("detail", "a\nb")]),
        Err(ObservabilityError::MetricInputLimit(_))
    ));
    metrics
        .increment("errors", &[("detail", "a\"b\\c")])
        .unwrap_or_else(|error| panic!("{error}"));
    let rendered = metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(rendered.contains(r#"detail="a\"b\\c""#));
}

#[test]
fn rejects_invalid_names_and_bounds_series() {
    let metrics = Metrics::new(1);
    assert!(matches!(
        metrics.increment("bad-name", &[]),
        Err(ObservabilityError::InvalidMetricName(_))
    ));
    assert!(matches!(
        metrics.increment("ok_metric", &[("bad-label", "x")]),
        Err(ObservabilityError::InvalidLabelName(_))
    ));
    metrics
        .increment("first", &[])
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(matches!(
        metrics.increment("second", &[]),
        Err(ObservabilityError::SeriesLimit(1))
    ));
    metrics
        .increment("first", &[])
        .unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn custom_buckets_replace_defaults_and_append_infinity() {
    let metrics = Metrics::new(10)
        .with_buckets(&[0.1, 0.5, 1.0])
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(metrics.buckets(), &[0.1, 0.5, 1.0, f64::INFINITY]);
    metrics
        .observe("job_seconds", &[], 0.75)
        .unwrap_or_else(|error| panic!("{error}"));
    let rendered = metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        rendered.contains("job_seconds_bucket{le=\"0.1\"} 0"),
        "{rendered}"
    );
    assert!(
        rendered.contains("job_seconds_bucket{le=\"0.5\"} 0"),
        "{rendered}"
    );
    assert!(
        rendered.contains("job_seconds_bucket{le=\"1\"} 1"),
        "{rendered}"
    );
    assert!(
        rendered.contains("job_seconds_bucket{le=\"+Inf\"} 1"),
        "{rendered}"
    );
}

#[test]
fn rejects_invalid_bucket_bounds() {
    for bounds in [
        vec![],
        vec![f64::NAN],
        vec![f64::INFINITY],
        vec![1.0, 0.5],
        vec![0.5, 0.5],
    ] {
        assert!(
            matches!(
                Metrics::new(10).with_buckets(&bounds),
                Err(ObservabilityError::InvalidBuckets(_))
            ),
            "bounds {bounds:?} should be rejected"
        );
    }
    let too_many = vec![0.0; MAX_HISTOGRAM_BUCKETS + 1];
    assert!(matches!(
        Metrics::new(10).with_buckets(&too_many),
        Err(ObservabilityError::InvalidBuckets(_))
    ));
}

#[test]
fn readiness_and_liveness_use_distinct_scopes() {
    let health = HealthRegistry::new();
    health
        .report(
            "database",
            HealthStatus::Healthy,
            None,
            HealthScope::READINESS,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    health
        .report(
            "cache",
            HealthStatus::Unhealthy,
            Some("connection refused".to_owned()),
            HealthScope::READINESS,
        )
        .unwrap_or_else(|error| panic!("{error}"));

    let readiness = health.readiness().unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(readiness.status, HealthStatus::Unhealthy);
    assert_eq!(readiness.http_status(), 503);
    assert!(!readiness.is_ready());

    let liveness = health.liveness().unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        liveness.status,
        HealthStatus::Healthy,
        "an optional dependency failure must not restart the process"
    );

    health
        .report("worker", HealthStatus::Degraded, None, HealthScope::BOTH)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        health
            .liveness()
            .unwrap_or_else(|error| panic!("{error}"))
            .status,
        HealthStatus::Degraded
    );
    health
        .remove("worker")
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        health
            .liveness()
            .unwrap_or_else(|error| panic!("{error}"))
            .status,
        HealthStatus::Healthy
    );
}
