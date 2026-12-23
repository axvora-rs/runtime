use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use axvora_host::{AxvoraBuilder, HttpMetrics};
use axvora_observability::{
    AnomalyConfig, ConsentCategory, ConsentGate, ConsentRegistry, ConsentScope, Metrics, SubjectId,
    Threshold,
};
use tower::ServiceExt as _;

fn scope() -> ConsentScope {
    ConsentScope::subject(
        SubjectId::new("subject-1").unwrap_or_else(|error| panic!("valid subject: {error}")),
    )
}

fn http(consent: &Arc<ConsentRegistry>, scope: &ConsentScope) -> Arc<HttpMetrics> {
    let metrics = Arc::new(Metrics::new(64));
    let gate = ConsentGate::new(Arc::clone(consent), scope.clone());
    let http = HttpMetrics::new(metrics)
        .with_anomaly_config(AnomalyConfig {
            window: 8,
            errors: Threshold {
                warn: 1,
                critical: 2,
            },
            rejected: Threshold {
                warn: 2,
                critical: 3,
            },
            saturation: Threshold {
                warn: 1000,
                critical: 1000,
            },
        })
        .unwrap_or_else(|error| panic!("valid anomaly config: {error}"))
        .with_consent(gate);
    Arc::new(http)
}

fn router(http: Arc<HttpMetrics>) -> Router {
    AxvoraBuilder::new()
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

fn rendered(http: &HttpMetrics) -> String {
    http.registry()
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"))
}

#[tokio::test]
async fn without_consent_only_essential_telemetry_is_emitted() {
    let consent = Arc::new(ConsentRegistry::new());
    let http = http(&consent, &scope());
    let router = router(Arc::clone(&http));

    assert_eq!(call(&router, "/missing").await, StatusCode::NOT_FOUND);

    let output = rendered(&http);
    // Essential: closed status label, no path.
    assert!(
        output.contains("axvora_http_requests_total{status=\"404\"} 1"),
        "{output}"
    );
    // Operational and analytics families are suppressed.
    assert!(
        !output.contains("axvora_http_request_duration_seconds"),
        "{output}"
    );
    assert!(!output.contains("axvora_anomalies"), "{output}");
    assert!(!output.contains("/missing"), "{output}");
}

#[tokio::test]
async fn withdrawal_suppresses_non_essential_telemetry_and_keeps_essential() {
    let consent = Arc::new(ConsentRegistry::new());
    let scope = scope();
    let http = http(&consent, &scope);
    let router = router(Arc::clone(&http));

    consent
        .grant(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    consent
        .grant(scope.clone(), ConsentCategory::Analytics)
        .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(call(&router, "/missing").await, StatusCode::NOT_FOUND);
    assert_eq!(call(&router, "/missing").await, StatusCode::NOT_FOUND);
    let granted = rendered(&http);
    assert!(
        granted.contains("axvora_http_request_duration_seconds_count 2"),
        "{granted}"
    );
    assert!(
        granted
            .contains("axvora_anomalies_total{severity=\"warning\",signal=\"rejected_request\"}"),
        "{granted}"
    );

    consent
        .withdraw(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    consent
        .withdraw(scope, ConsentCategory::Analytics)
        .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(call(&router, "/missing").await, StatusCode::NOT_FOUND);
    let withdrawn = rendered(&http);
    // Essential accounting keeps counting.
    assert!(
        withdrawn.contains("axvora_http_requests_total{status=\"404\"} 3"),
        "{withdrawn}"
    );
    // Suppressed families did not advance.
    assert!(
        withdrawn.contains("axvora_http_request_duration_seconds_count 2"),
        "{withdrawn}"
    );
    assert_eq!(
        withdrawn
            .lines()
            .filter(|line| line.starts_with("axvora_anomalies_total"))
            .count(),
        granted
            .lines()
            .filter(|line| line.starts_with("axvora_anomalies_total"))
            .count(),
        "{withdrawn}"
    );
}
