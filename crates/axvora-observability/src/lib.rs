//! Metrics and health aggregation without a mandatory exporter.
//!
//! [`Metrics`] keeps a bounded set of counters, gauges, and histograms and
//! renders them in the Prometheus text exposition format. [`HealthRegistry`]
//! separates readiness from liveness so a degraded optional dependency does
//! not restart a healthy process.
//!
//! Both registries are plain in-process state. Shipping the rendered text to a
//! collector is the application's choice; nothing here opens sockets.

#[cfg(feature = "logging")]
pub mod logging;
#[cfg(feature = "otlp-http")]
pub mod otlp;

mod anomaly;
mod consent;
mod error;
mod health;
mod metrics;
#[cfg(any(feature = "logging", feature = "otlp-http"))]
mod sensitive;
mod slo;
#[cfg(test)]
mod tests;

pub use anomaly::{
    AnomalyAlert, AnomalyConfig, AnomalyDetector, MAX_ANOMALY_WINDOW, RuntimeSignal,
    SATURATION_SCALE, Severity, SignalKind, Threshold,
};
pub use consent::{
    ConsentCategory, ConsentDecision, ConsentGate, ConsentRecord, ConsentRegistry, ConsentScope,
    ConsentStatus, Emission, MAX_SUBJECT_ID_BYTES, SubjectId, TelemetryLabel,
};
pub use error::ObservabilityError;
pub use health::{HealthRegistry, HealthReport, HealthScope, HealthStatus};
pub use metrics::{
    DEFAULT_BUCKETS, MAX_HISTOGRAM_BUCKETS, MAX_METRIC_IDENTIFIER_BYTES,
    MAX_METRIC_LABEL_VALUE_BYTES, MAX_METRIC_LABELS, Metrics,
};
pub use slo::{
    BASIS_POINTS_SCALE, BURN_RATE_SCALE, BudgetState, DEFAULT_AVAILABILITY_TARGET_BASIS_POINTS,
    DEFAULT_LATENCY_TARGET_BASIS_POINTS, DEFAULT_LATENCY_THRESHOLD_MILLIS, DEFAULT_WINDOW_SECONDS,
    ErrorBudget, ErrorBudgetTracker, EventOutcome, MAX_LATENCY_THRESHOLD_MILLIS,
    MAX_SLO_WINDOW_EVENTS, MAX_SLO_WINDOW_SECONDS, MIN_SLO_WINDOW_SECONDS, ServiceLabel, SloKind,
    SloObjective, default_objectives,
};

#[cfg(feature = "request-debug")]
pub mod request;
#[cfg(feature = "request-debug")]
mod request_history;
#[cfg(feature = "request-debug")]
pub use request_history::{
    DEFAULT_REQUEST_HISTORY_CAPACITY, MAX_REQUEST_HISTORY_CAPACITY, RequestHistory, RequestRecord,
};
