use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axvora_observability::Metrics;

/// Opt-in HTTP instrumentation backed by an application-owned registry.
///
/// Status codes are the only labels. Duration measures time until response
/// headers are available, excluding streamed response bodies.
#[derive(Debug)]
pub struct HttpMetrics {
    registry: Arc<Metrics>,
    recording_errors: AtomicU64,
}

impl HttpMetrics {
    /// Uses an existing registry. Reserve capacity for one histogram and each
    /// distinct response status in addition to the application's other series.
    pub fn new(registry: Arc<Metrics>) -> Self {
        Self {
            registry,
            recording_errors: AtomicU64::new(0),
        }
    }

    /// The registry containing the HTTP metric families.
    pub fn registry(&self) -> &Metrics {
        &self.registry
    }

    /// Number of individual metric writes that failed, for example when the
    /// registry is full. Recording failures never alter HTTP responses.
    pub fn recording_errors(&self) -> u64 {
        self.recording_errors.load(Ordering::Relaxed)
    }

    fn record(&self, status: u16, elapsed_seconds: f64) {
        let status = status.to_string();
        if self
            .registry
            .increment("axvora_http_requests", &[("status", &status)])
            .is_err()
        {
            self.recording_errors.fetch_add(1, Ordering::Relaxed);
        }
        if self
            .registry
            .observe("axvora_http_request_duration_seconds", &[], elapsed_seconds)
            .is_err()
        {
            self.recording_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) async fn record_http_metrics(
    State(metrics): State<Arc<HttpMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let response = next.run(request).await;
    metrics.record(response.status().as_u16(), started.elapsed().as_secs_f64());
    response
}
