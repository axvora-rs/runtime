//! Liveness and readiness probes, following the Spring Boot Actuator model:
//! liveness reports only process state, readiness aggregates named component
//! checks (databases can be registered by the application) with a per-check
//! timeout. Component failure details are never exposed in responses; only
//! the component name, its `UP`/`DOWN` status, and the check duration are
//! reported, so probe payloads cannot leak connection strings or provider
//! error text.

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;

/// Maximum number of registered component checks. Bounds readiness work.
pub const MAX_HEALTH_CHECKS: usize = 64;
/// Maximum component-name length in bytes.
pub const MAX_HEALTH_NAME_BYTES: usize = 64;

/// Boxed health-check future returned by [`HealthCheck::check`].
pub type HealthCheckFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// One component health check. `Err` detail stays server-side; it is never
/// serialized into probe responses.
pub trait HealthCheck: Send + Sync {
    fn check(&self) -> HealthCheckFuture;
}

impl<F, Fut> HealthCheck for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<(), String>> + Send + 'static,
{
    fn check(&self) -> HealthCheckFuture {
        Box::pin(self())
    }
}

/// Registration failures for [`HealthRegistry`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HealthError {
    #[error("health check name is invalid")]
    InvalidName,
    #[error("a health check named `{0}` is already registered")]
    DuplicateName(String),
    #[error("health check registry is full")]
    TooManyChecks,
}

/// Overall health status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HealthStatus {
    Up,
    Down,
}

/// Per-component probe result. Deliberately carries no error detail.
#[derive(Clone, Debug, Serialize)]
pub struct ComponentHealth {
    pub status: HealthStatus,
    pub duration_ms: u128,
}

/// Aggregated probe report returned by `/health/live` and `/health/ready`.
#[derive(Clone, Debug, Serialize)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub checks: BTreeMap<String, ComponentHealth>,
}

struct RegistryInner {
    checks: Mutex<BTreeMap<String, Arc<dyn HealthCheck>>>,
    check_timeout: Duration,
    shutting_down: AtomicBool,
}

/// Registry of component checks plus the graceful-shutdown state.
///
/// Clone-cheap: all clones share one registry. Register every check during
/// composition, before serving.
#[derive(Clone)]
pub struct HealthRegistry {
    inner: Arc<RegistryInner>,
}

impl Default for HealthRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthRegistry {
    /// Registry with a two-second per-check timeout.
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(2))
    }

    /// Registry with an explicit per-check timeout (clamped to at least 1ms).
    pub fn with_timeout(check_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                checks: Mutex::new(BTreeMap::new()),
                check_timeout: check_timeout.max(Duration::from_millis(1)),
                shutting_down: AtomicBool::new(false),
            }),
        }
    }

    /// Registers one component check under a bounded identifier name
    /// (`[a-zA-Z0-9._-]`, 1..=64 bytes). Names must be unique and the
    /// registry holds at most [`MAX_HEALTH_CHECKS`] checks.
    pub fn register(
        &self,
        name: impl Into<String>,
        check: impl HealthCheck + 'static,
    ) -> Result<(), HealthError> {
        let name = name.into();
        if !valid_name(&name) {
            return Err(HealthError::InvalidName);
        }
        let mut checks = self
            .inner
            .checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if checks.contains_key(&name) {
            return Err(HealthError::DuplicateName(name));
        }
        if checks.len() >= MAX_HEALTH_CHECKS {
            return Err(HealthError::TooManyChecks);
        }
        checks.insert(name, Arc::new(check));
        Ok(())
    }

    /// Marks the process as shutting down. Readiness reports `DOWN` immediately
    /// so orchestrators stop routing new work while liveness stays `UP` during
    /// graceful shutdown.
    pub fn set_shutting_down(&self, shutting_down: bool) {
        self.inner
            .shutting_down
            .store(shutting_down, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::SeqCst)
    }

    /// Liveness: reports that this process is still running, never component
    /// state or graceful-shutdown state.
    pub fn liveness(&self) -> HealthReport {
        HealthReport {
            status: HealthStatus::Up,
            checks: BTreeMap::new(),
        }
    }

    /// Readiness: runs every registered check concurrently, each bounded by
    /// the configured timeout. The report is `UP` only if every check is up
    /// and graceful shutdown has not started.
    pub async fn readiness(&self) -> HealthReport {
        if self.is_shutting_down() {
            return HealthReport {
                status: HealthStatus::Down,
                checks: BTreeMap::new(),
            };
        }

        let snapshot: Vec<(String, Arc<dyn HealthCheck>)> = self
            .inner
            .checks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(name, check)| (name.clone(), Arc::clone(check)))
            .collect::<Vec<_>>();
        let timeout = self.inner.check_timeout;
        let mut tasks = tokio::task::JoinSet::new();
        for (name, check) in snapshot {
            tasks.spawn(async move {
                let started = Instant::now();
                let outcome = tokio::time::timeout(timeout, check.check()).await;
                let component = match outcome {
                    Ok(Ok(())) => ComponentHealth {
                        status: HealthStatus::Up,
                        duration_ms: started.elapsed().as_millis(),
                    },
                    Ok(Err(_)) | Err(_) => ComponentHealth {
                        status: HealthStatus::Down,
                        duration_ms: started.elapsed().as_millis(),
                    },
                };
                (name, component)
            });
        }
        let mut checks = BTreeMap::new();
        let mut status = HealthStatus::Up;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((name, component)) => {
                    if component.status == HealthStatus::Down {
                        status = HealthStatus::Down;
                    }
                    checks.insert(name, component);
                }
                Err(_) => {
                    status = HealthStatus::Down;
                }
            }
        }
        if self.is_shutting_down() {
            status = HealthStatus::Down;
        }
        HealthReport { status, checks }
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEALTH_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn report_response(report: HealthReport) -> Response {
    let status = match report.status {
        HealthStatus::Up => StatusCode::OK,
        HealthStatus::Down => StatusCode::SERVICE_UNAVAILABLE,
    };
    let mut response = Json(report).into_response();
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Axum router exposing `GET /health/live` and `GET /health/ready` for this
/// registry. Mount it next to application routes; probes must stay reachable
/// without application authentication.
pub fn health_router(registry: HealthRegistry) -> Router {
    Router::new()
        .route("/health/live", get(live_handler))
        .route("/health/ready", get(ready_handler))
        .with_state(registry)
}

async fn live_handler(State(registry): State<HealthRegistry>) -> Response {
    report_response(registry.liveness())
}

async fn ready_handler(State(registry): State<HealthRegistry>) -> Response {
    report_response(registry.readiness().await)
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
