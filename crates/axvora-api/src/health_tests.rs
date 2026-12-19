use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use tower::ServiceExt;

use super::*;
use std::time::Duration;

async fn get(router: &Router, path: &str) -> (StatusCode, String) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    (
        status,
        String::from_utf8(bytes.to_vec()).unwrap_or_else(|error| panic!("{error}")),
    )
}

fn ok_check() -> impl Fn() -> std::future::Ready<Result<(), String>> {
    || std::future::ready(Ok(()))
}

#[tokio::test]
async fn readiness_reports_up_components_without_error_detail() {
    let registry = HealthRegistry::new();
    registry
        .register("database", ok_check())
        .unwrap_or_else(|error| panic!("{error}"));
    registry
        .register("cache", || std::future::ready(Ok(())))
        .unwrap_or_else(|error| panic!("{error}"));
    let router = health_router(registry);
    let (status, body) = get(&router, "/health/ready").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"status\":\"UP\""), "{body}");
    assert!(body.contains("\"database\""), "{body}");
    assert!(body.contains("\"cache\""), "{body}");
    assert!(body.contains("\"duration_ms\""), "{body}");
}

#[tokio::test]
async fn readiness_hides_component_error_detail_and_reports_down() {
    let registry = HealthRegistry::new();
    registry
        .register("database", ok_check())
        .unwrap_or_else(|error| panic!("{error}"));
    registry
        .register("upstream", || {
            std::future::ready(Err(
                "connect postgres://user:hunter2@db.internal:5432 failed".to_owned(),
            ))
        })
        .unwrap_or_else(|error| panic!("{error}"));
    let router = health_router(registry);
    let (status, body) = get(&router, "/health/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("\"status\":\"DOWN\""), "{body}");
    assert!(body.contains("\"upstream\""), "{body}");
    assert!(
        !body.contains("hunter2"),
        "secret leaked into probe body: {body}"
    );
    assert!(
        !body.contains("postgres://"),
        "detail leaked into probe body: {body}"
    );
}

#[tokio::test]
async fn readiness_times_out_slow_checks() {
    let registry = HealthRegistry::with_timeout(Duration::from_millis(20));
    registry
        .register("slow", || async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .unwrap_or_else(|error| panic!("{error}"));
    let router = health_router(registry);
    let (status, body) = get(&router, "/health/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("\"DOWN\""), "{body}");
}

#[tokio::test]
async fn shutdown_marks_readiness_down_without_failing_liveness() {
    let registry = HealthRegistry::new();
    registry
        .register("broken", || {
            std::future::ready(Err("still down".to_owned()))
        })
        .unwrap_or_else(|error| panic!("{error}"));
    let router = health_router(registry.clone());
    let (status, body) = get(&router, "/health/live").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"status\":\"UP\""), "{body}");

    registry.set_shutting_down(true);
    let (status, body) = get(&router, "/health/live").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"status\":\"UP\""), "{body}");

    let (status, body) = get(&router, "/health/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("\"status\":\"DOWN\""), "{body}");
}

#[test]
fn registration_validates_names_duplicates_and_capacity() {
    let registry = HealthRegistry::new();
    assert!(matches!(
        registry.register("", ok_check()),
        Err(HealthError::InvalidName)
    ));
    assert!(matches!(
        registry.register("bad name/with slash", ok_check()),
        Err(HealthError::InvalidName)
    ));
    assert!(matches!(
        registry.register("x".repeat(65), ok_check()),
        Err(HealthError::InvalidName)
    ));
    registry
        .register("database", ok_check())
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(matches!(
        registry.register("database", ok_check()),
        Err(HealthError::DuplicateName(name)) if name == "database"
    ));
    for index in 1..MAX_HEALTH_CHECKS {
        registry
            .register(format!("check-{index}"), ok_check())
            .unwrap_or_else(|error| panic!("{error}"));
    }
    assert!(matches!(
        registry.register("one-too-many", ok_check()),
        Err(HealthError::TooManyChecks)
    ));
}
