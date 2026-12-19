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

mod error;
mod health;
mod metrics;
#[cfg(any(feature = "logging", feature = "otlp-http"))]
mod sensitive;
#[cfg(test)]
mod tests;

pub use error::ObservabilityError;
pub use health::{HealthRegistry, HealthReport, HealthScope, HealthStatus};
pub use metrics::{
    DEFAULT_BUCKETS, MAX_HISTOGRAM_BUCKETS, MAX_METRIC_IDENTIFIER_BYTES,
    MAX_METRIC_LABEL_VALUE_BYTES, MAX_METRIC_LABELS, Metrics,
};

#[cfg(feature = "request-debug")]
pub mod request;
#[cfg(feature = "request-debug")]
mod request_history;
#[cfg(feature = "request-debug")]
pub use request_history::{
    DEFAULT_REQUEST_HISTORY_CAPACITY, MAX_REQUEST_HISTORY_CAPACITY, RequestHistory, RequestRecord,
};
