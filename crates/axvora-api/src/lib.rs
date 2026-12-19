//! HTTP API primitives shared by optional AXVORA capabilities.
//!
//! This crate deliberately contains no application policy. It provides stable
//! wire types for errors ([RFC 9457] problem details), field validation, and
//! bounded pagination so that every capability returns the same shapes.
//!
//! [RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457

mod etag;
mod health;
mod idempotency;
mod trace_context;

pub use etag::{EntityTag, IfMatch, IfNoneMatch, Precondition, evaluate};
pub use health::{
    ComponentHealth, HealthCheck, HealthCheckFuture, HealthError, HealthRegistry, HealthReport,
    HealthStatus, MAX_HEALTH_CHECKS, MAX_HEALTH_NAME_BYTES, health_router,
};
pub use idempotency::{
    BeginOutcome, IDEMPOTENCY_KEY, IDEMPOTENCY_REPLAYABLE, IDEMPOTENCY_REPLAYED, IdempotencyConfig,
    IdempotencyKey, IdempotencyScope, IdempotencyScopeError, IdempotencyStore,
    IdempotencyStoreConfigError, MemoryIdempotencyStore, StoredResponse, idempotency_middleware,
};
pub use trace_context::{TRACEPARENT, TRACESTATE, TraceContext, TraceContextError};

use std::collections::BTreeMap;

use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The media type defined for problem details responses.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// An [RFC 9457] problem details document.
///
/// Unknown extension members are preserved, which lets capabilities add
/// machine-readable fields without changing this type.
///
/// [RFC 9457]: https://www.rfc-editor.org/rfc/rfc9457
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl Problem {
    /// Creates a problem with a stable type derived from the status code and a
    /// canonical title.
    pub fn from_status(status: StatusCode) -> Self {
        Self {
            problem_type: format!("https://axvora.dev/problems/{}", status.as_u16()),
            title: status
                .canonical_reason()
                .unwrap_or("Unknown error")
                .to_owned(),
            status: status.as_u16(),
            detail: None,
            instance: None,
            extensions: BTreeMap::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    /// Adds one extension member. Primitive values and nested JSON are allowed.
    pub fn with_extension(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extensions.insert(name.into(), value.into());
        self
    }

    /// Serializes the problem to its JSON representation.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Json(self).into_response();
        let mut response = Response::new(body.into_body());
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(PROBLEM_JSON),
        );
        response
    }
}

/// A transport-neutral API error that maps to a [`Problem`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ApiError {
    #[error("authentication is required")]
    Unauthorized,
    #[error("access to this resource is denied")]
    Forbidden,
    #[error("the requested resource was not found")]
    NotFound,
    #[error("the request conflicts with the current state")]
    Conflict,
    #[error("the request is invalid")]
    Validation(ValidationErrors),
    #[error("too many requests")]
    TooManyRequests,
    #[error("the request payload is too large")]
    PayloadTooLarge,
    #[error("the service could not complete the request")]
    Internal,
}

impl ApiError {
    /// Converts the error into a problem document without exposing internal
    /// cause details.
    pub fn into_problem(self) -> Problem {
        match self {
            Self::Validation(errors) => {
                let mut detail = String::from("one or more fields are invalid");
                if let Some(first) = errors.errors.first() {
                    detail = format!("field `{}`: {}", first.field, first.message);
                }
                Problem::from_status(StatusCode::UNPROCESSABLE_ENTITY)
                    .with_detail(detail)
                    .with_extension("errors", errors.to_value())
            }
            Self::Unauthorized => Problem::from_status(StatusCode::UNAUTHORIZED),
            Self::Forbidden => Problem::from_status(StatusCode::FORBIDDEN),
            Self::NotFound => Problem::from_status(StatusCode::NOT_FOUND),
            Self::Conflict => Problem::from_status(StatusCode::CONFLICT),
            Self::TooManyRequests => Problem::from_status(StatusCode::TOO_MANY_REQUESTS),
            Self::PayloadTooLarge => Problem::from_status(StatusCode::PAYLOAD_TOO_LARGE),
            Self::Internal => Problem::from_status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.into_problem().into_response()
    }
}

/// One invalid request field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

/// A deterministic collection of validation failures.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ValidationErrors {
    #[serde(default)]
    pub errors: Vec<FieldError>,
}

impl ValidationErrors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, field: impl Into<String>, message: impl Into<String>) {
        self.errors.push(FieldError {
            field: field.into(),
            message: message.into(),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn to_value(&self) -> Value {
        let mut root = Map::new();
        root.insert(
            "errors".to_owned(),
            Value::Array(
                self.errors
                    .iter()
                    .map(|error| {
                        let mut entry = Map::new();
                        entry.insert("field".to_owned(), Value::String(error.field.clone()));
                        entry.insert("message".to_owned(), Value::String(error.message.clone()));
                        Value::Object(entry)
                    })
                    .collect(),
            ),
        );
        Value::Object(root)
    }
}

impl From<ValidationErrors> for ApiError {
    fn from(errors: ValidationErrors) -> Self {
        Self::Validation(errors)
    }
}

/// Default number of items returned when a request omits `limit`.
pub const DEFAULT_PAGE_LIMIT: u32 = 20;
/// Hard upper bound for a single page.
pub const MAX_PAGE_LIMIT: u32 = 100;

/// A bounded, offset-based pagination request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pagination {
    limit: u32,
    offset: u64,
}

impl Pagination {
    /// Applies defaults and rejects limits above [`MAX_PAGE_LIMIT`].
    pub fn new(limit: Option<u32>, offset: Option<u64>) -> Result<Self, ApiError> {
        let limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if limit == 0 {
            let mut errors = ValidationErrors::new();
            errors.add("limit", "must be greater than zero");
            return Err(ApiError::Validation(errors));
        }
        if limit > MAX_PAGE_LIMIT {
            let mut errors = ValidationErrors::new();
            errors.add("limit", format!("must not exceed {MAX_PAGE_LIMIT}"));
            return Err(ApiError::Validation(errors));
        }
        Ok(Self {
            limit,
            offset: offset.unwrap_or(0),
        })
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Returns the SQL-style window for this page.
    pub fn window(&self) -> (u64, u64) {
        (u64::from(self.limit), self.offset)
    }
}

impl Default for Pagination {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_LIMIT,
            offset: 0,
        }
    }
}

/// A page of results plus the window used to produce it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub limit: u32,
    pub offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, pagination: Pagination) -> Self {
        Self {
            items,
            limit: pagination.limit,
            offset: pagination.offset,
            total: None,
        }
    }

    pub fn with_total(mut self, total: u64) -> Self {
        self.total = Some(total);
        self
    }
}

/// A request correlation identifier exposed to handlers and responses.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct RequestId(String);

impl RequestId {
    pub fn new(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            let mut errors = ValidationErrors::new();
            errors.add("request_id", "must contain between 1 and 128 characters");
            return Err(ApiError::Validation(errors));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_uses_status_and_canonical_title() {
        let problem = Problem::from_status(StatusCode::NOT_FOUND);
        assert_eq!(problem.status, 404);
        assert_eq!(problem.title, "Not Found");
        assert!(problem.problem_type.ends_with("/404"));
    }

    #[test]
    fn problem_extends_with_machine_readable_fields() {
        let problem = Problem::from_status(StatusCode::CONFLICT)
            .with_detail("already exists")
            .with_extension("code", "duplicate");
        let json = problem.to_json().unwrap_or_else(|error| panic!("{error}"));
        assert!(json.contains("\"code\":\"duplicate\""));
        assert!(json.contains("\"detail\":\"already exists\""));
    }

    #[test]
    fn api_error_does_not_leak_internal_details() {
        let problem = ApiError::Internal.into_problem();
        assert_eq!(problem.status, 500);
        assert!(problem.detail.is_none());
    }

    #[test]
    fn validation_errors_are_actionable() {
        let mut errors = ValidationErrors::new();
        errors.add("email", "must be a valid address");
        let problem = ApiError::Validation(errors).into_problem();
        assert_eq!(problem.status, 422);
        assert!(
            problem
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("email")
        );
        assert!(problem.extensions.contains_key("errors"));
    }

    #[test]
    fn pagination_defaults_and_rejects_oversized_limits() {
        let page = Pagination::new(None, None).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(page.limit(), DEFAULT_PAGE_LIMIT);
        assert_eq!(page.offset(), 0);
        assert!(Pagination::new(Some(0), None).is_err());
        assert!(Pagination::new(Some(MAX_PAGE_LIMIT + 1), None).is_err());
    }

    #[test]
    fn page_preserves_window() {
        let pagination =
            Pagination::new(Some(10), Some(30)).unwrap_or_else(|error| panic!("{error}"));
        let page = Page::new(vec![1, 2, 3], pagination).with_total(99);
        assert_eq!(page.limit, 10);
        assert_eq!(page.offset, 30);
        assert_eq!(page.total, Some(99));
    }

    #[test]
    fn request_id_is_bounded() {
        assert!(RequestId::new("").is_err());
        assert!(RequestId::new("a".repeat(129)).is_err());
    }
}
