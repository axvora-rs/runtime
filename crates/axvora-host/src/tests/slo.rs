use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{body::Body, http::Request, routing::get};
use axvora_observability::{Metrics, ServiceLabel, SloKind, SloObjective};
use tower::ServiceExt as _;

use super::*;
use crate::HttpMetrics;

struct SloService;

#[async_trait]
impl Service for SloService {
    fn descriptor(&self) -> ServiceDescriptor {
        ServiceDescriptor::new(valid_id("slo"), "0.1.0")
    }
}

impl HttpService for SloService {
    fn router(&self) -> Router {
        Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .route("/fail", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    StatusCode::OK
                }),
            )
            .route("/tenant/acme-secret", get(|| async { StatusCode::OK }))
    }
}

fn router(http: Arc<HttpMetrics>) -> Router {
    AxvoraBuilder::new()
        .register_http(SloService)
        .http_metrics(http)
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router()
}

async fn call(router: &Router, path: &str) -> StatusCode {
    router
        .clone()
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"))
        .status()
}

fn rendered(metrics: &Metrics) -> String {
    metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"))
}

fn gauge(metrics: &Metrics, name: &str, kind: &str, state: &str) -> Option<i64> {
    rendered(metrics).lines().find_map(|line| {
        let (series, value) = line.rsplit_once(' ')?;
        (series.starts_with(name)
            && series.contains(&format!("slo_kind=\"{kind}\""))
            && series.contains(&format!("slo_state=\"{state}\"")))
        .then(|| value.parse().ok())
        .flatten()
    })
}

fn objective(target_basis_points: u16) -> SloObjective {
    SloObjective::new(
        ServiceLabel::Host,
        SloKind::Availability,
        target_basis_points,
        3_600,
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

#[tokio::test]
async fn successful_traffic_keeps_the_default_budget_healthy() {
    let metrics = Arc::new(Metrics::new(64));
    let http = HttpMetrics::new(Arc::clone(&metrics)).with_slo(ServiceLabel::Host);
    let router = router(Arc::new(http));

    for _ in 0..10 {
        assert_eq!(call(&router, "/ok").await, StatusCode::OK);
    }

    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_error_budget_remaining_permille",
            "availability",
            "healthy"
        ),
        Some(1_000)
    );
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_burn_rate_milli",
            "availability",
            "healthy"
        ),
        Some(0)
    );
    assert!(!rendered(&metrics).contains("slo_state=\"breached\""));
}

#[tokio::test]
async fn server_errors_raise_burn_rate_and_exhaust_the_budget() {
    let metrics = Arc::new(Metrics::new(64));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_slo_objectives([objective(9_000)])
        .unwrap_or_else(|error| panic!("{error}"));
    let router = router(Arc::new(http));

    for _ in 0..10 {
        assert_eq!(call(&router, "/ok").await, StatusCode::OK);
    }
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_burn_rate_milli",
            "availability",
            "healthy"
        ),
        Some(0)
    );

    // 11 events at a 90% target allow one bad event: exactly consumed.
    assert_eq!(
        call(&router, "/fail").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_burn_rate_milli",
            "availability",
            "exhausted"
        ),
        Some(1_000)
    );

    // The next 5xx exceeds the budget and doubles the burn rate.
    assert_eq!(
        call(&router, "/fail").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_burn_rate_milli",
            "availability",
            "breached"
        ),
        Some(2_000)
    );
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_error_budget_remaining_permille",
            "availability",
            "breached"
        ),
        Some(0)
    );
}

#[tokio::test]
async fn latency_threshold_breach_counts_as_bad() {
    let metrics = Arc::new(Metrics::new(64));
    let latency = SloObjective::new(
        ServiceLabel::Host,
        SloKind::Latency {
            threshold_millis: 1,
        },
        9_900,
        3_600,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_slo_objectives([latency])
        .unwrap_or_else(|error| panic!("{error}"));
    let slow_router = router(Arc::new(http));

    // The handler sleeps 20ms, far beyond the 1ms threshold.
    assert_eq!(call(&slow_router, "/slow").await, StatusCode::OK);
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_burn_rate_milli",
            "latency",
            "breached"
        ),
        Some(i64::MAX)
    );

    // A generous threshold treats the same fast request as good.
    let metrics = Arc::new(Metrics::new(64));
    let generous = SloObjective::new(
        ServiceLabel::Host,
        SloKind::Latency {
            threshold_millis: 60_000,
        },
        9_900,
        3_600,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_slo_objectives([generous])
        .unwrap_or_else(|error| panic!("{error}"));
    let fast_router = router(Arc::new(http));
    assert_eq!(call(&fast_router, "/ok").await, StatusCode::OK);
    assert_eq!(
        gauge(
            &metrics,
            "axvora_slo_error_budget_remaining_permille",
            "latency",
            "healthy"
        ),
        Some(1_000)
    );
}

#[tokio::test]
async fn slo_labels_are_bounded_and_capture_no_pii() {
    let metrics = Arc::new(Metrics::new(64));
    let http = HttpMetrics::new(Arc::clone(&metrics)).with_slo(ServiceLabel::Host);
    let router = router(Arc::new(http));

    assert_eq!(call(&router, "/tenant/acme-secret").await, StatusCode::OK);
    assert_eq!(
        call(&router, "/fail").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );

    let output = rendered(&metrics);
    let series: BTreeSet<&str> = output
        .lines()
        .filter(|line| line.starts_with("axvora_slo_"))
        .collect();
    assert!(!series.is_empty());
    for line in &series {
        assert!(!line.contains("acme") && !line.contains("tenant"), "{line}");
        let Some((series_name, _)) = line.split_once(' ') else {
            panic!("missing value: {line}");
        };
        let Some((_, labels)) = series_name.split_once('{') else {
            panic!("missing labels: {line}");
        };
        for pair in labels.trim_end_matches('}').split(',') {
            let Some((key, value)) = pair.split_once('=') else {
                panic!("malformed label: {pair}");
            };
            assert!(
                ["slo_kind", "slo_service", "slo_state"].contains(&key),
                "unbounded label key: {key}"
            );
            let value = value.trim_matches('"');
            assert!(
                [
                    "availability",
                    "latency",
                    "host",
                    "healthy",
                    "exhausted",
                    "breached"
                ]
                .contains(&value),
                "unbounded label value: {value}"
            );
        }
    }
    // Two objectives, two gauges, at most three states each.
    assert!(series.len() <= 2 * 2 * 3);
}
