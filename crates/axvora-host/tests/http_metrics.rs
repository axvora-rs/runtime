use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use axvora_host::{AxvoraBuilder, HttpMetrics};
use axvora_observability::{HealthScope, HealthStatus, Metrics};
use tower::ServiceExt as _;

async fn request(router: Router, path: &str) -> StatusCode {
    router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"))
        .status()
}

#[tokio::test]
async fn records_status_and_duration_without_path_labels() {
    let registry = Arc::new(Metrics::new(8));
    let metrics = Arc::new(HttpMetrics::new(Arc::clone(&registry)));
    let builder = AxvoraBuilder::new().http_metrics(Arc::clone(&metrics));
    let health = builder.health_registry();
    let router = builder
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router();

    assert_eq!(
        request(router.clone(), "/health/live").await,
        StatusCode::OK
    );
    assert_eq!(
        request(router.clone(), "/private/one").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(router.clone(), "/private/two").await,
        StatusCode::NOT_FOUND
    );
    health
        .report(
            "database",
            HealthStatus::Unhealthy,
            None,
            HealthScope::READINESS,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        request(router, "/health/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    let rendered = metrics
        .registry()
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(rendered.contains("axvora_http_requests_total{status=\"200\"} 1\n"));
    assert!(rendered.contains("axvora_http_requests_total{status=\"404\"} 2\n"));
    assert!(rendered.contains("axvora_http_requests_total{status=\"503\"} 1\n"));
    assert!(rendered.contains("axvora_http_request_duration_seconds_bucket{le=\"+Inf\"} 4\n"));
    assert!(rendered.contains("axvora_http_request_duration_seconds_count 4\n"));
    assert!(!rendered.contains("private"));
    assert_eq!(metrics.recording_errors(), 0);
}

#[tokio::test]
async fn full_registry_does_not_change_responses_and_reports_failed_writes() {
    let metrics = Arc::new(HttpMetrics::new(Arc::new(Metrics::new(1))));
    let router = AxvoraBuilder::new()
        .http_metrics(Arc::clone(&metrics))
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router();

    assert_eq!(
        request(router.clone(), "/health/live").await,
        StatusCode::OK
    );
    assert_eq!(request(router, "/missing").await, StatusCode::NOT_FOUND);
    assert_eq!(metrics.recording_errors(), 3);
}
