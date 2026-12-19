use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode},
    response::Response,
    routing::post,
};
use tokio::sync::Notify;
use tower::ServiceExt;

use super::*;

async fn handler(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
    hits.fetch_add(1, Ordering::SeqCst);
    "created"
}

async fn pending_handler(State(started): State<Arc<Notify>>) -> &'static str {
    started.notify_one();
    std::future::pending().await
}

fn app(hits: Arc<AtomicUsize>) -> Router {
    app_with_store(hits, Arc::new(MemoryIdempotencyStore::new()))
}

fn app_with_store(hits: Arc<AtomicUsize>, store: Arc<dyn IdempotencyStore>) -> Router {
    let config = IdempotencyConfig::new(store);
    Router::new()
        .route("/items", post(handler))
        .with_state(hits)
        .layer(axum::middleware::from_fn_with_state(
            config,
            idempotency_middleware,
        ))
}

fn app_with_limits(
    hits: Arc<AtomicUsize>,
    store: Arc<dyn IdempotencyStore>,
    max_response_bytes: usize,
) -> Router {
    let config = IdempotencyConfig::new(store).with_response_limit(max_response_bytes);
    Router::new()
        .route("/items", post(handler))
        .with_state(hits)
        .layer(axum::middleware::from_fn_with_state(
            config,
            idempotency_middleware,
        ))
}

fn post_request(key: Option<&str>, body: &str) -> Request {
    post_request_with_scope("tenant-a", key, body)
}

fn post_request_with_scope(scope: &str, key: Option<&str>, body: &str) -> Request {
    let mut builder = Request::builder().method(Method::POST).uri("/items");
    if let Some(key) = key {
        builder = builder.header(IDEMPOTENCY_KEY, key);
    }
    let mut request = builder
        .body(Body::from(body.to_owned()))
        .unwrap_or_else(|error| panic!("{error}"));
    request
        .extensions_mut()
        .insert(IdempotencyScope::new(scope).unwrap_or_else(|error| panic!("{error}")));
    request
}

fn unscoped_post_request(key: &str, body: &str) -> Request {
    Request::builder()
        .method(Method::POST)
        .uri("/items")
        .header(IDEMPOTENCY_KEY, key)
        .body(Body::from(body.to_owned()))
        .unwrap_or_else(|error| panic!("{error}"))
}

async fn body(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    String::from_utf8(bytes.to_vec()).unwrap_or_else(|error| panic!("{error}"))
}

#[tokio::test]
async fn requests_without_a_key_are_not_deduplicated() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app(hits.clone());
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(post_request(None, "payload"))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn repeated_requests_replay_the_first_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app(hits.clone());
    let first = router
        .clone()
        .oneshot(post_request(Some("key-1"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(body(first).await, "created");
    let second = router
        .oneshot(post_request(Some("key-1"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        second.headers().get(IDEMPOTENCY_REPLAYED),
        Some(&HeaderValue::from_static("true"))
    );
    assert_eq!(body(second).await, "created");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn identical_keys_and_requests_are_isolated_by_trusted_scope() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app_with_store(hits.clone(), Arc::new(MemoryIdempotencyStore::new()));
    for scope in ["tenant-a", "tenant-b", "tenant-b"] {
        let response = router
            .clone()
            .oneshot(post_request_with_scope(
                scope,
                Some("shared-key"),
                "same-body",
            ))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(body(response).await, "created");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn legacy_key_only_stores_receive_namespaced_keys() {
    #[derive(Default)]
    struct LegacyStore(MemoryIdempotencyStore);

    impl IdempotencyStore for LegacyStore {
        fn begin(&self, key: &IdempotencyKey, fingerprint: &str) -> BeginOutcome {
            self.0.begin(key, fingerprint)
        }

        fn complete(&self, key: &IdempotencyKey, response: StoredResponse) {
            self.0.complete(key, response);
        }

        fn abandon(&self, key: &IdempotencyKey) {
            self.0.abandon(key);
        }
    }

    let hits = Arc::new(AtomicUsize::new(0));
    let router = app_with_store(hits.clone(), Arc::new(LegacyStore::default()));
    for scope in ["user-a", "user-b", "user-b"] {
        let response = router
            .clone()
            .oneshot(post_request_with_scope(
                scope,
                Some("shared-key"),
                "same-body",
            ))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(body(response).await, "created");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn requests_with_keys_fail_closed_without_a_trusted_scope() {
    let hits = Arc::new(AtomicUsize::new(0));
    let response = app(hits.clone())
        .oneshot(unscoped_post_request("key", "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn middleware_exposes_non_replayable_outcomes_and_store_capacity() {
    let hits = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(
        MemoryIdempotencyStore::with_limits(2, 4, Duration::from_secs(30))
            .unwrap_or_else(|error| panic!("{error}")),
    );
    let router = app_with_limits(hits.clone(), store, 1024);
    let first = router
        .clone()
        .oneshot(post_request(Some("large"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        first.headers().get(IDEMPOTENCY_REPLAYABLE),
        Some(&HeaderValue::from_static("false"))
    );
    let duplicate = router
        .clone()
        .oneshot(post_request(Some("large"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let second = router
        .clone()
        .oneshot(post_request(Some("other"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(second.status(), StatusCode::OK);
    let full = router
        .oneshot(post_request(Some("third"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_same_key_with_a_different_body_conflicts() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app(hits.clone());
    router
        .clone()
        .oneshot(post_request(Some("key-2"), "first"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let conflict = router
        .oneshot(post_request(Some("key-2"), "second"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_same_key_with_a_different_precondition_conflicts() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app(hits.clone());
    let mut first = post_request(Some("conditional-key"), "payload");
    first.headers_mut().insert(
        axum::http::header::IF_MATCH,
        HeaderValue::from_static("\"version-1\""),
    );
    let response = router
        .clone()
        .oneshot(first)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::OK);

    let mut retry = post_request(Some("conditional-key"), "payload");
    retry.headers_mut().insert(
        axum::http::header::IF_MATCH,
        HeaderValue::from_static("\"version-1\""),
    );
    let replay = router
        .clone()
        .oneshot(retry)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        replay.headers().get(IDEMPOTENCY_REPLAYED),
        Some(&HeaderValue::from_static("true"))
    );

    let mut second = post_request(Some("conditional-key"), "payload");
    second.headers_mut().insert(
        axum::http::header::IF_MATCH,
        HeaderValue::from_static("\"version-2\""),
    );
    let response = router
        .oneshot(second)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn different_keys_execute_independently() {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = app(hits.clone());
    router
        .clone()
        .oneshot(post_request(Some("key-3"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    router
        .oneshot(post_request(Some("key-4"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn invalid_keys_are_rejected() {
    let hits = Arc::new(AtomicUsize::new(0));
    let response = app(hits.clone())
        .oneshot(post_request(Some("has space"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn store_reports_in_flight_and_releases_abandoned_keys() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("key").unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(store.begin(&key, "one"), BeginOutcome::Proceed);
    assert_eq!(store.begin(&key, "one"), BeginOutcome::InFlight);
    assert_eq!(store.begin(&key, "two"), BeginOutcome::Conflict);
    store.abandon(&key);
    assert!(store.is_empty());
    assert_eq!(store.begin(&key, "two"), BeginOutcome::Proceed);
    store.complete(
        &key,
        StoredResponse {
            status: 200,
            content_type: None,
            body: b"done".to_vec(),
        },
    );
    assert!(matches!(store.begin(&key, "two"), BeginOutcome::Replay(_)));
    assert_eq!(store.begin(&key, "three"), BeginOutcome::Conflict);
    assert_eq!(store.len(), 1);
}

#[test]
fn memory_store_rejects_new_entries_at_capacity_and_tombstones_large_responses() {
    let store = MemoryIdempotencyStore::with_limits(1, 4, Duration::from_secs(30))
        .unwrap_or_else(|error| panic!("{error}"));
    let first = IdempotencyKey::parse("first").unwrap_or_else(|error| panic!("{error}"));
    let second = IdempotencyKey::parse("second").unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(store.begin(&first, "one"), BeginOutcome::Proceed);
    assert_eq!(store.begin(&second, "two"), BeginOutcome::Full);
    store.complete(
        &first,
        StoredResponse {
            status: 200,
            content_type: None,
            body: b"large".to_vec(),
        },
    );
    assert_eq!(store.begin(&first, "one"), BeginOutcome::Unreplayable);
    assert_eq!(store.begin(&second, "two"), BeginOutcome::Full);
}

#[test]
fn completed_memory_entries_expire_and_release_response_budget() {
    let ttl = Duration::from_secs(10);
    let store =
        MemoryIdempotencyStore::with_limits(1, 8, ttl).unwrap_or_else(|error| panic!("{error}"));
    let key = IdempotencyKey::parse("key").unwrap_or_else(|error| panic!("{error}"));
    let start = Instant::now();
    assert_eq!(store.begin_at(&key, "one", start), BeginOutcome::Proceed);
    store.complete_at(
        &key,
        StoredResponse {
            status: 200,
            content_type: None,
            body: b"done".to_vec(),
        },
        start,
    );
    assert!(matches!(
        store.begin_at(&key, "one", start + ttl - Duration::from_millis(1)),
        BeginOutcome::Replay(_)
    ));
    assert_eq!(
        store.begin_at(&key, "two", start + ttl),
        BeginOutcome::Proceed
    );
}

#[tokio::test]
async fn cancelling_an_in_flight_request_prevents_automatic_reexecution() {
    let store: Arc<dyn IdempotencyStore> = Arc::new(MemoryIdempotencyStore::new());
    let started = Arc::new(Notify::new());
    let router = Router::new()
        .route("/items", post(pending_handler))
        .with_state(Arc::clone(&started))
        .layer(axum::middleware::from_fn_with_state(
            IdempotencyConfig::new(Arc::clone(&store)),
            idempotency_middleware,
        ));
    let task = tokio::spawn(async move {
        router
            .oneshot(post_request(Some("cancel-key"), "payload"))
            .await
    });
    started.notified().await;
    task.abort();
    let _ = task.await;

    let response = app_with_store(Arc::new(AtomicUsize::new(0)), store)
        .oneshot(post_request(Some("cancel-key"), "payload"))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::CONFLICT);
}
