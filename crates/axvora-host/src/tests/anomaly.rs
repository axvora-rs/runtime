use std::collections::BTreeSet;

use axum::{body::Body, http::Request, routing::get};
use axvora_observability::{AnomalyAlert, AnomalyConfig, Metrics, Threshold};
use tower::ServiceExt as _;

use super::*;
use crate::HttpMetrics;

#[derive(Default)]
struct SignalService;

#[async_trait]
impl Service for SignalService {
    fn descriptor(&self) -> ServiceDescriptor {
        ServiceDescriptor::new(valid_id("signals"), "0.1.0")
    }
}

impl HttpService for SignalService {
    fn router(&self) -> Router {
        Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .route("/fail", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .route("/reject", get(|| async { StatusCode::TOO_MANY_REQUESTS }))
            .route("/denied", get(|| async { StatusCode::FORBIDDEN }))
            .route(
                "/invalid",
                get(|| async { StatusCode::UNPROCESSABLE_ENTITY }),
            )
    }
}

fn config() -> AnomalyConfig {
    AnomalyConfig {
        window: 8,
        errors: Threshold {
            warn: 2,
            critical: 3,
        },
        rejected: Threshold {
            warn: 2,
            critical: 3,
        },
        saturation: Threshold {
            warn: 1000,
            critical: 1000,
        },
    }
}

fn router(http: Arc<HttpMetrics>) -> Router {
    AxvoraBuilder::new()
        .register_http(SignalService)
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

#[tokio::test]
async fn live_http_path_raises_bounded_anomaly_alerts() {
    let metrics = Arc::new(Metrics::new(128));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_anomaly_config(config())
        .unwrap_or_else(|error| panic!("{error}"));
    let router = router(Arc::new(http));

    // One error is below the warning threshold.
    assert_eq!(
        call(&router, "/fail").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(!rendered(&metrics).contains("axvora_anomalies_total"));

    // The second error in the window crosses the threshold.
    assert_eq!(
        call(&router, "/fail").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let output = rendered(&metrics);
    assert!(
        output.contains("axvora_anomalies_total{severity=\"warning\",signal=\"error\"}"),
        "{output}"
    );

    // Auth/rate-limit/validation rejections share the rejected signal.
    assert_eq!(
        call(&router, "/reject").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(call(&router, "/denied").await, StatusCode::FORBIDDEN);
    let output = rendered(&metrics);
    assert!(
        output.contains("axvora_anomalies_total{severity=\"warning\",signal=\"rejected_request\"}"),
        "{output}"
    );

    // Labels stay inside the closed set and never echo the request path.
    let series: BTreeSet<&str> = output
        .lines()
        .filter(|line| line.starts_with("axvora_anomalies_total"))
        .map(|line| {
            let Some((_, rest)) = line.split_once('{') else {
                panic!("missing labels: {line}");
            };
            let Some((labels, _)) = rest.split_once('}') else {
                panic!("missing labels: {line}");
            };
            for pair in labels.split(',') {
                let Some((key, value)) = pair.split_once('=') else {
                    panic!("malformed label: {pair}");
                };
                assert!(
                    ["signal", "severity"].contains(&key),
                    "unbounded label key: {key}"
                );
                assert!(
                    [
                        "\"error\"",
                        "\"rejected_request\"",
                        "\"saturation\"",
                        "\"warning\"",
                        "\"critical\""
                    ]
                    .contains(&value),
                    "unbounded label value: {value}"
                );
            }
            assert!(!line.contains("/fail") && !line.contains("/denied"));
            labels
        })
        .collect();
    assert!(series.len() <= AnomalyAlert::MAX_SERIES);
}

#[tokio::test]
async fn normal_traffic_does_not_alert() {
    let metrics = Arc::new(Metrics::new(64));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_anomaly_config(config())
        .unwrap_or_else(|error| panic!("{error}"));
    let router = router(Arc::new(http));
    for _ in 0..25 {
        assert_eq!(call(&router, "/ok").await, StatusCode::OK);
    }
    assert!(!rendered(&metrics).contains("axvora_anomalies_total"));
}

#[tokio::test]
async fn in_flight_pressure_reports_saturation() {
    let metrics = Arc::new(Metrics::new(64));
    let http = HttpMetrics::new(Arc::clone(&metrics))
        .with_anomaly_config(AnomalyConfig {
            window: 4,
            errors: Threshold {
                warn: 1,
                critical: 1,
            },
            rejected: Threshold {
                warn: 1,
                critical: 1,
            },
            saturation: Threshold {
                warn: 500,
                critical: 900,
            },
        })
        .unwrap_or_else(|error| panic!("{error}"))
        .with_in_flight_limit(2);
    let router = router(Arc::new(http));
    // One request against a limit of two is 500 permille, exactly warning.
    assert_eq!(call(&router, "/ok").await, StatusCode::OK);
    let output = rendered(&metrics);
    assert!(
        output.contains("axvora_anomalies_total{severity=\"warning\",signal=\"saturation\"}"),
        "{output}"
    );
}

#[tokio::test]
async fn full_registry_never_changes_the_response() {
    let metrics = Arc::new(Metrics::new(1));
    let http = Arc::new(HttpMetrics::new(Arc::clone(&metrics)));
    let router = router(Arc::clone(&http));
    for _ in 0..3 {
        assert_eq!(call(&router, "/ok").await, StatusCode::OK);
    }
    assert!(http.recording_errors() > 0);
}
