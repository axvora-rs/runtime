//! Idempotent request handling for unsafe HTTP methods.
//!
//! A client that repeats a request with the same `Idempotency-Key` header gets
//! the first stored response instead of a second execution. A key reused with
//! a different request is rejected, and a request that arrives while the first
//! one is still running is rejected rather than executed twice.
//!
//! The middleware buffers request and response bodies within configured
//! limits, so it targets JSON-style APIs, not streaming responses. Responses
//! that exceed the response limit fail with a server error instead of being
//! replayed incorrectly.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use sha2::{Digest, Sha256};

use crate::{ApiError, Problem, ValidationErrors};

/// Request header carrying the client-chosen idempotency key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Response header marking a replayed response.
pub const IDEMPOTENCY_REPLAYED: &str = "idempotency-replayed";

/// A validated idempotency key: 1 to 255 printable ASCII characters.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let valid = !value.is_empty()
            && value.len() <= 255
            && value.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
        if !valid {
            let mut errors = ValidationErrors::new();
            errors.add(
                "idempotency-key",
                "must contain between 1 and 255 printable ASCII characters",
            );
            return Err(ApiError::Validation(errors));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A fully buffered response that can be replayed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// The result of claiming an idempotency key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BeginOutcome {
    /// First use: execute the request and complete the key afterwards.
    Proceed,
    /// The same request is still running.
    InFlight,
    /// The same request already completed: replay this response.
    Replay(StoredResponse),
    /// The key was reused with a different request.
    Conflict,
}

/// Durable or in-memory storage for idempotency records.
pub trait IdempotencyStore: Send + Sync {
    /// Claims a key for `fingerprint`, returning what the caller should do.
    fn begin(&self, key: &IdempotencyKey, fingerprint: &str) -> BeginOutcome;
    /// Stores the response for a key previously claimed with [`Self::begin`].
    fn complete(&self, key: &IdempotencyKey, response: StoredResponse);
    /// Releases a claimed key without storing a response.
    fn abandon(&self, key: &IdempotencyKey);
}

#[derive(Clone, Debug)]
enum Entry {
    InFlight {
        fingerprint: String,
    },
    Completed {
        fingerprint: String,
        response: StoredResponse,
    },
}

/// In-memory idempotency store for tests and single-process hosts.
#[derive(Debug, Default)]
pub struct MemoryIdempotencyStore {
    entries: Mutex<BTreeMap<String, Entry>>,
}

impl MemoryIdempotencyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .map(|entries| entries.len())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl IdempotencyStore for MemoryIdempotencyStore {
    fn begin(&self, key: &IdempotencyKey, fingerprint: &str) -> BeginOutcome {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match entries.get(key.as_str()) {
            None => {
                entries.insert(
                    key.as_str().to_owned(),
                    Entry::InFlight {
                        fingerprint: fingerprint.to_owned(),
                    },
                );
                BeginOutcome::Proceed
            }
            Some(Entry::InFlight {
                fingerprint: active,
            }) => {
                if active == fingerprint {
                    BeginOutcome::InFlight
                } else {
                    BeginOutcome::Conflict
                }
            }
            Some(Entry::Completed {
                fingerprint: stored,
                response,
            }) => {
                if stored == fingerprint {
                    BeginOutcome::Replay(response.clone())
                } else {
                    BeginOutcome::Conflict
                }
            }
        }
    }

    fn complete(&self, key: &IdempotencyKey, response: StoredResponse) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(Entry::InFlight { fingerprint }) = entries.get(key.as_str()) {
            let fingerprint = fingerprint.clone();
            entries.insert(
                key.as_str().to_owned(),
                Entry::Completed {
                    fingerprint,
                    response,
                },
            );
        }
    }

    fn abandon(&self, key: &IdempotencyKey) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(entries.get(key.as_str()), Some(Entry::InFlight { .. })) {
            entries.remove(key.as_str());
        }
    }
}

/// Limits and storage for [`idempotency_middleware`].
#[derive(Clone)]
pub struct IdempotencyConfig {
    store: Arc<dyn IdempotencyStore>,
    max_request_bytes: usize,
    max_response_bytes: usize,
}

impl IdempotencyConfig {
    pub fn new(store: Arc<dyn IdempotencyStore>) -> Self {
        Self {
            store,
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 1024 * 1024,
        }
    }

    pub fn with_request_limit(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    pub fn with_response_limit(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub fn store(&self) -> &Arc<dyn IdempotencyStore> {
        &self.store
    }
}

/// Applies idempotency-key semantics to unsafe requests.
///
/// Requests without the header, and safe methods, pass through unchanged.
/// Register with `axum::middleware::from_fn_with_state(config, idempotency_middleware)`.
pub async fn idempotency_middleware(
    State(config): State<IdempotencyConfig>,
    request: Request,
    next: Next,
) -> Response {
    let Some(value) = request.headers().get(IDEMPOTENCY_KEY) else {
        return next.run(request).await;
    };
    let key = match value
        .to_str()
        .map_err(|_| invalid_key())
        .and_then(IdempotencyKey::parse)
    {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, config.max_request_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => return ApiError::PayloadTooLarge.into_response(),
    };
    let fingerprint = fingerprint(&parts.method, &parts.uri, &bytes);
    match config.store.begin(&key, &fingerprint) {
        BeginOutcome::Proceed => {
            let response = next
                .run(Request::from_parts(parts, Body::from(bytes)))
                .await;
            let (response_parts, response_body) = response.into_parts();
            let body = match axum::body::to_bytes(response_body, config.max_response_bytes).await {
                Ok(body) => body,
                Err(_) => {
                    config.store.abandon(&key);
                    return Problem::from_status(StatusCode::INTERNAL_SERVER_ERROR)
                        .with_detail("the response exceeds the idempotency buffer limit")
                        .into_response();
                }
            };
            config.store.complete(
                &key,
                StoredResponse {
                    status: response_parts.status.as_u16(),
                    content_type: response_parts
                        .headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                    body: body.to_vec(),
                },
            );
            Response::from_parts(response_parts, Body::from(body))
        }
        BeginOutcome::Replay(stored) => replay(stored),
        BeginOutcome::InFlight => Problem::from_status(StatusCode::CONFLICT)
            .with_detail("a request with this idempotency key is still in progress")
            .into_response(),
        BeginOutcome::Conflict => Problem::from_status(StatusCode::CONFLICT)
            .with_detail("the idempotency key was reused with a different request")
            .into_response(),
    }
}

fn invalid_key() -> ApiError {
    let mut errors = ValidationErrors::new();
    errors.add("idempotency-key", "must be valid printable ASCII");
    ApiError::Validation(errors)
}

fn fingerprint(method: &Method, uri: &axum::http::Uri, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(uri.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(body);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn replay(stored: StoredResponse) -> Response {
    let status = StatusCode::from_u16(stored.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = Response::new(Body::from(Bytes::from(stored.body)));
    *response.status_mut() = status;
    if let Some(content_type) = stored.content_type
        && let Ok(value) = HeaderValue::from_str(&content_type)
    {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
        .headers_mut()
        .insert(IDEMPOTENCY_REPLAYED, HeaderValue::from_static("true"));
    response
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, routing::post};
    use tower::ServiceExt;

    use super::*;

    async fn handler(State(hits): State<Arc<AtomicUsize>>) -> &'static str {
        hits.fetch_add(1, Ordering::SeqCst);
        "created"
    }

    fn app(hits: Arc<AtomicUsize>) -> Router {
        let config = IdempotencyConfig::new(Arc::new(MemoryIdempotencyStore::new()));
        Router::new()
            .route("/items", post(handler))
            .with_state(hits)
            .layer(axum::middleware::from_fn_with_state(
                config,
                idempotency_middleware,
            ))
    }

    fn post_request(key: Option<&str>, body: &str) -> Request {
        let mut builder = Request::builder().method(Method::POST).uri("/items");
        if let Some(key) = key {
            builder = builder.header(IDEMPOTENCY_KEY, key);
        }
        builder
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
}
