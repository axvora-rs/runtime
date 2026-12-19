use std::sync::Arc;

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

use super::{
    IDEMPOTENCY_KEY, IDEMPOTENCY_REPLAYABLE, IDEMPOTENCY_REPLAYED,
    memory_store::{BeginOutcome, IdempotencyStore, StoredResponse},
    types::{IdempotencyKey, IdempotencyScope},
};

const REPLAYABLE_RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "allow",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-range",
    "etag",
    "expires",
    "last-modified",
    "link",
    "location",
    "vary",
    "www-authenticate",
];

/// Limits and storage for [`idempotency_middleware`].
#[derive(Clone)]
pub struct IdempotencyConfig {
    store: Arc<dyn IdempotencyStore>,
    max_request_bytes: usize,
    max_response_bytes: usize,
}

struct InFlightGuard {
    store: Arc<dyn IdempotencyStore>,
    key: IdempotencyKey,
    armed: bool,
}

impl InFlightGuard {
    fn new(store: Arc<dyn IdempotencyStore>, key: IdempotencyKey) -> Self {
        Self {
            store,
            key,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.armed {
            // A dropped request may already have committed side effects. Keep
            // a tombstone so a retry cannot silently execute the operation a
            // second time.
            self.store.mark_unreplayable(&self.key);
        }
    }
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
/// Requests with a key require a trusted [`IdempotencyScope`] extension inserted
/// by authentication/tenant middleware that runs first. The middleware hashes
/// this scope into the store key, which isolates legacy store implementations
/// that key records only by [`IdempotencyKey`]. Register with
/// `axum::middleware::from_fn_with_state(config, idempotency_middleware)`.
/// The request fingerprint covers the method, URI, body, content type,
/// content encoding, and HTTP conditional headers. Routes whose behavior
/// depends on other headers need to account for those headers separately.
pub async fn idempotency_middleware(
    State(config): State<IdempotencyConfig>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return next.run(request).await;
    }

    let mut values = request.headers().get_all(IDEMPOTENCY_KEY).iter();
    let Some(value) = values.next() else {
        return next.run(request).await;
    };
    if values.next().is_some() {
        return invalid_key().into_response();
    }
    let key = match value
        .to_str()
        .map_err(|_| invalid_key())
        .and_then(IdempotencyKey::parse)
    {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let Some(scope) = request.extensions().get::<IdempotencyScope>().cloned() else {
        return Problem::from_status(StatusCode::INTERNAL_SERVER_ERROR)
            .with_detail("idempotency scope is not configured for this route")
            .into_response();
    };
    let storage_key = scoped_key(&scope, &key);
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, config.max_request_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => return ApiError::PayloadTooLarge.into_response(),
    };
    let fingerprint = fingerprint(&parts.method, &parts.uri, &parts.headers, &bytes);
    match config.store.begin(&storage_key, &fingerprint) {
        BeginOutcome::Proceed => {
            let mut in_flight = InFlightGuard::new(Arc::clone(&config.store), storage_key.clone());
            let response = next
                .run(Request::from_parts(parts, Body::from(bytes)))
                .await;
            let (response_parts, response_body) = response.into_parts();
            let body = match axum::body::to_bytes(response_body, config.max_response_bytes).await {
                Ok(body) => body,
                Err(_) => {
                    config.store.mark_unreplayable(&storage_key);
                    in_flight.disarm();
                    let mut response = Problem::from_status(StatusCode::INTERNAL_SERVER_ERROR)
                        .with_detail("the response exceeded the idempotency limit; reconcile the outcome before retrying")
                        .into_response();
                    response
                        .headers_mut()
                        .insert(IDEMPOTENCY_REPLAYABLE, HeaderValue::from_static("false"));
                    return response;
                }
            };
            let headers = response_parts
                .headers
                .iter()
                .filter(|(name, _)| REPLAYABLE_RESPONSE_HEADERS.contains(&name.as_str()))
                .filter_map(|(name, value)| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (name.as_str().to_owned(), value.to_owned()))
                })
                .collect();
            config.store.complete_with_headers(
                &storage_key,
                StoredResponse {
                    status: response_parts.status.as_u16(),
                    content_type: response_parts
                        .headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                    body: body.to_vec(),
                },
                headers,
            );
            let replayable = config.store.is_replayable(&storage_key, &fingerprint);
            if !replayable {
                config.store.mark_unreplayable(&storage_key);
            }
            in_flight.disarm();
            let mut response = Response::from_parts(response_parts, Body::from(body));
            if !replayable {
                response
                    .headers_mut()
                    .insert(IDEMPOTENCY_REPLAYABLE, HeaderValue::from_static("false"));
            }
            response
        }
        BeginOutcome::Replay(stored) => replay(
            stored,
            config.store.replay_headers(&storage_key, &fingerprint),
        ),
        BeginOutcome::Unreplayable => Problem::from_status(StatusCode::CONFLICT)
            .with_detail(
                "the previous request outcome cannot be replayed; reconcile it before retrying",
            )
            .into_response(),
        BeginOutcome::Full => Problem::from_status(StatusCode::SERVICE_UNAVAILABLE)
            .with_detail("the idempotency store is at capacity; retry this request later")
            .into_response(),
        BeginOutcome::InFlight => Problem::from_status(StatusCode::CONFLICT)
            .with_detail("a request with this idempotency key is still in progress")
            .into_response(),
        BeginOutcome::Conflict => Problem::from_status(StatusCode::CONFLICT)
            .with_detail("the idempotency key was reused with a different request")
            .into_response(),
    }
}

fn scoped_key(scope: &IdempotencyScope, key: &IdempotencyKey) -> IdempotencyKey {
    let mut hasher = Sha256::new();
    hasher.update(b"axvora-idempotency-scope-v1\0");
    hasher.update((scope.0.len() as u64).to_be_bytes());
    hasher.update(scope.0.as_bytes());
    hasher.update((key.as_str().len() as u64).to_be_bytes());
    hasher.update(key.as_str().as_bytes());
    let scoped_hash = format!("{:x}", hasher.finalize());
    IdempotencyKey(scoped_hash)
}

fn invalid_key() -> ApiError {
    let mut errors = ValidationErrors::new();
    errors.add("idempotency-key", "must be valid printable ASCII");
    ApiError::Validation(errors)
}

fn fingerprint(
    method: &Method,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(uri.to_string().as_bytes());
    hasher.update(b"\n");
    for name in [header::CONTENT_TYPE, header::CONTENT_ENCODING] {
        hash_header(&mut hasher, headers, &name);
    }
    hasher.update(body);
    let base = hasher.finalize();
    let preconditions = [
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
    ];
    if !preconditions.iter().any(|name| headers.contains_key(name)) {
        return format!("{base:x}");
    }
    // Keep existing fingerprints for unconditional requests. Conditional
    // requests use a separate domain so their headers cannot be confused with
    // arbitrary body bytes in an older fingerprint.
    let mut conditional = Sha256::new();
    conditional.update(b"axvora-idempotency-preconditions-v1\0");
    conditional.update(base);
    for name in preconditions {
        hash_header(&mut conditional, headers, &name);
    }
    format!("{:x}", conditional.finalize())
}

fn hash_header(hasher: &mut Sha256, headers: &axum::http::HeaderMap, name: &header::HeaderName) {
    hasher.update(name.as_str().as_bytes());
    hasher.update(b"\0");
    for value in headers.get_all(name).iter() {
        hasher.update((value.as_bytes().len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.update(b"\0");
}

fn replay(stored: StoredResponse, headers: Vec<(String, String)>) -> Response {
    let status = StatusCode::from_u16(stored.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = Response::new(Body::from(Bytes::from(stored.body)));
    *response.status_mut() = status;
    if let Some(content_type) = stored.content_type
        && let Ok(value) = HeaderValue::from_str(&content_type)
    {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::try_from(name),
            HeaderValue::from_str(&value),
        ) && REPLAYABLE_RESPONSE_HEADERS.contains(&name.as_str())
        {
            response.headers_mut().append(name, value);
        }
    }
    response
        .headers_mut()
        .insert(IDEMPOTENCY_REPLAYED, HeaderValue::from_static("true"));
    response
}
