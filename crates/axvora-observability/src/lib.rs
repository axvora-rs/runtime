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

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Mutex, RwLock},
};

/// Observability configuration or capacity failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ObservabilityError {
    #[error("metric name `{0}` is invalid")]
    InvalidMetricName(String),
    #[error("metric label name `{0}` is invalid")]
    InvalidLabelName(String),
    #[error("the metric series limit of {0} is exhausted")]
    SeriesLimit(usize),
    #[error("observability state was poisoned")]
    Poisoned,
    #[error("operating system randomness is unavailable")]
    Entropy,
    #[error("`{0}` is not a valid trace or span id")]
    InvalidSpanId(String),
    #[error("resource is invalid: {0}")]
    InvalidResource(String),
    #[error("OTLP endpoint is invalid or not secure: {0}")]
    InvalidEndpoint(String),
    #[error("trace export failed: {0}")]
    Export(String),
    #[error("logging setup failed: {0}")]
    Logging(String),
}

fn valid_identifier(value: &str, allow_colon: bool) -> bool {
    let mut bytes = value.bytes();
    let first = matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_' || (allow_colon && b == b':'));
    first && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || (allow_colon && b == b':'))
}

/// Default latency buckets in seconds.
pub const DEFAULT_BUCKETS: [f64; 12] = [
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    f64::INFINITY,
];

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SeriesKey {
    name: String,
    labels: Vec<(String, String)>,
}

impl SeriesKey {
    fn new(name: &str, labels: &[(&str, &str)]) -> Result<Self, ObservabilityError> {
        if !valid_identifier(name, true) {
            return Err(ObservabilityError::InvalidMetricName(name.to_owned()));
        }
        let mut labels = labels
            .iter()
            .map(|(label, value)| {
                if !valid_identifier(label, false) {
                    return Err(ObservabilityError::InvalidLabelName((*label).to_owned()));
                }
                Ok(((*label).to_owned(), (*value).to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        labels.sort();
        if labels.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(ObservabilityError::InvalidLabelName(labels[0].0.clone()));
        }
        Ok(Self {
            name: name.to_owned(),
            labels,
        })
    }

    fn render(&self, suffix: &str) -> String {
        let mut rendered = format!("{}{suffix}", self.name);
        if !self.labels.is_empty() {
            rendered.push('{');
            for (index, (label, value)) in self.labels.iter().enumerate() {
                if index > 0 {
                    rendered.push(',');
                }
                let _ = write!(rendered, "{label}=\"{}\"", escape_label(value));
            }
            rendered.push('}');
        }
        rendered
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[derive(Clone, Debug)]
struct Histogram {
    buckets: Vec<f64>,
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn new(buckets: &[f64]) -> Self {
        Self {
            buckets: buckets.to_vec(),
            counts: vec![0; buckets.len()],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, value: f64) {
        for (index, bound) in self.buckets.iter().enumerate() {
            if value <= *bound {
                self.counts[index] += 1;
            }
        }
        self.sum += value;
        self.count += 1;
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    counters: BTreeMap<SeriesKey, u64>,
    gauges: BTreeMap<SeriesKey, i64>,
    histograms: BTreeMap<SeriesKey, Histogram>,
    series: usize,
}

/// Bounded in-process metric registry.
#[derive(Debug)]
pub struct Metrics {
    inner: Mutex<MetricsInner>,
    series_limit: usize,
    buckets: Vec<f64>,
}

impl Metrics {
    /// Registry with a hard series limit and the default latency buckets.
    pub fn new(series_limit: usize) -> Self {
        Self {
            inner: Mutex::new(MetricsInner::default()),
            series_limit: series_limit.max(1),
            buckets: DEFAULT_BUCKETS.to_vec(),
        }
    }

    pub fn series(&self) -> usize {
        self.inner.lock().map(|inner| inner.series).unwrap_or(0)
    }

    fn reserve(
        inner: &mut MetricsInner,
        limit: usize,
        exists: bool,
    ) -> Result<(), ObservabilityError> {
        if !exists && inner.series >= limit {
            return Err(ObservabilityError::SeriesLimit(limit));
        }
        Ok(())
    }

    pub fn increment(
        &self,
        name: &str,
        labels: &[(&str, &str)],
    ) -> Result<u64, ObservabilityError> {
        self.add(name, labels, 1)
    }

    pub fn add(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: u64,
    ) -> Result<u64, ObservabilityError> {
        let key = SeriesKey::new(name, labels)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let exists = inner.counters.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        if !exists {
            inner.series += 1;
        }
        let counter = inner.counters.entry(key).or_insert(0);
        *counter = counter.saturating_add(value);
        Ok(*counter)
    }

    pub fn set_gauge(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: i64,
    ) -> Result<(), ObservabilityError> {
        let key = SeriesKey::new(name, labels)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let exists = inner.gauges.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        if !exists {
            inner.series += 1;
        }
        inner.gauges.insert(key, value);
        Ok(())
    }

    pub fn observe(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: f64,
    ) -> Result<(), ObservabilityError> {
        let key = SeriesKey::new(name, labels)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let exists = inner.histograms.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        if !exists {
            inner.series += 1;
        }
        inner
            .histograms
            .entry(key)
            .or_insert_with(|| Histogram::new(&self.buckets))
            .observe(value);
        Ok(())
    }

    /// Renders the Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> Result<String, ObservabilityError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let mut output = String::new();
        for (key, value) in &inner.counters {
            output.push_str(&key.render("_total"));
            let _ = writeln!(output, " {value}");
        }
        for (key, value) in &inner.gauges {
            output.push_str(&key.render(""));
            let _ = writeln!(output, " {value}");
        }
        for (key, histogram) in &inner.histograms {
            for (index, bound) in histogram.buckets.iter().enumerate() {
                let rendered_bound = if bound.is_infinite() {
                    "+Inf".to_owned()
                } else {
                    bound.to_string()
                };
                let mut labels = key.labels.clone();
                labels.push(("le".to_owned(), rendered_bound));
                let bucket_key = SeriesKey {
                    name: key.name.clone(),
                    labels,
                };
                output.push_str(&bucket_key.render("_bucket"));
                let _ = writeln!(output, " {}", histogram.counts[index]);
            }
            output.push_str(&key.render("_sum"));
            let _ = writeln!(output, " {}", histogram.sum);
            output.push_str(&key.render("_count"));
            let _ = writeln!(output, " {}", histogram.count);
        }
        Ok(output)
    }
}

/// Health of one component.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Whether a component affects readiness, liveness, or both.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HealthScope {
    pub readiness: bool,
    pub liveness: bool,
}

impl HealthScope {
    pub const READINESS: Self = Self {
        readiness: true,
        liveness: false,
    };
    pub const LIVENESS: Self = Self {
        readiness: false,
        liveness: true,
    };
    pub const BOTH: Self = Self {
        readiness: true,
        liveness: true,
    };
}

#[derive(Clone, Debug)]
struct Component {
    status: HealthStatus,
    detail: Option<String>,
    scope: HealthScope,
}

/// Aggregated health snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub components: BTreeMap<String, (HealthStatus, Option<String>)>,
}

impl HealthReport {
    /// HTTP status: 200 healthy, 200 degraded (still serving), 503 unhealthy.
    pub fn http_status(&self) -> u16 {
        match self.status {
            HealthStatus::Healthy | HealthStatus::Degraded => 200,
            HealthStatus::Unhealthy => 503,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.status != HealthStatus::Unhealthy
    }
}

/// Readiness and liveness aggregation for registered components.
#[derive(Debug, Default)]
pub struct HealthRegistry {
    components: RwLock<BTreeMap<String, Component>>,
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates a component and its current status.
    pub fn report(
        &self,
        name: impl Into<String>,
        status: HealthStatus,
        detail: Option<String>,
        scope: HealthScope,
    ) -> Result<(), ObservabilityError> {
        let mut components = self
            .components
            .write()
            .map_err(|_| ObservabilityError::Poisoned)?;
        components.insert(
            name.into(),
            Component {
                status,
                detail,
                scope,
            },
        );
        Ok(())
    }

    /// Removes a component (for example after a service shuts down).
    pub fn remove(&self, name: &str) -> Result<(), ObservabilityError> {
        self.components
            .write()
            .map_err(|_| ObservabilityError::Poisoned)?
            .remove(name);
        Ok(())
    }

    pub fn readiness(&self) -> Result<HealthReport, ObservabilityError> {
        self.aggregate(|scope| scope.readiness)
    }

    pub fn liveness(&self) -> Result<HealthReport, ObservabilityError> {
        self.aggregate(|scope| scope.liveness)
    }

    fn aggregate(
        &self,
        include: impl Fn(HealthScope) -> bool,
    ) -> Result<HealthReport, ObservabilityError> {
        let components = self
            .components
            .read()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let mut status = HealthStatus::Healthy;
        let mut included = BTreeMap::new();
        for (name, component) in components.iter() {
            if !include(component.scope) {
                continue;
            }
            status = status.max(component.status);
            included.insert(name.clone(), (component.status, component.detail.clone()));
        }
        Ok(HealthReport {
            status,
            components: included,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_gauges_and_histograms() {
        let metrics = Metrics::new(100);
        metrics
            .increment("http_requests", &[("route", "/health"), ("method", "GET")])
            .unwrap_or_else(|error| panic!("{error}"));
        metrics
            .add(
                "http_requests",
                &[("route", "/health"), ("method", "GET")],
                2,
            )
            .unwrap_or_else(|error| panic!("{error}"));
        metrics
            .set_gauge("queue_depth", &[], 7)
            .unwrap_or_else(|error| panic!("{error}"));
        metrics
            .observe("request_seconds", &[("route", "/health")], 0.03)
            .unwrap_or_else(|error| panic!("{error}"));

        let rendered = metrics
            .render_prometheus()
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(rendered.contains("http_requests_total{method=\"GET\",route=\"/health\"} 3"));
        assert!(rendered.contains("queue_depth 7"));
        assert!(rendered.contains("request_seconds_bucket{route=\"/health\",le=\"0.025\"} 0"));
        assert!(rendered.contains("request_seconds_bucket{route=\"/health\",le=\"0.05\"} 1"));
        assert!(rendered.contains("request_seconds_count{route=\"/health\"} 1"));
    }

    #[test]
    fn escapes_label_values() {
        let metrics = Metrics::new(10);
        metrics
            .increment("errors", &[("detail", "a\"b\\c\nd")])
            .unwrap_or_else(|error| panic!("{error}"));
        let rendered = metrics
            .render_prometheus()
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(rendered.contains(r#"detail="a\"b\\c\nd""#));
    }

    #[test]
    fn rejects_invalid_names_and_bounds_series() {
        let metrics = Metrics::new(1);
        assert!(matches!(
            metrics.increment("bad-name", &[]),
            Err(ObservabilityError::InvalidMetricName(_))
        ));
        assert!(matches!(
            metrics.increment("ok_metric", &[("bad-label", "x")]),
            Err(ObservabilityError::InvalidLabelName(_))
        ));
        metrics
            .increment("first", &[])
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(matches!(
            metrics.increment("second", &[]),
            Err(ObservabilityError::SeriesLimit(1))
        ));
        metrics
            .increment("first", &[])
            .unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn readiness_and_liveness_use_distinct_scopes() {
        let health = HealthRegistry::new();
        health
            .report(
                "database",
                HealthStatus::Healthy,
                None,
                HealthScope::READINESS,
            )
            .unwrap_or_else(|error| panic!("{error}"));
        health
            .report(
                "cache",
                HealthStatus::Unhealthy,
                Some("connection refused".to_owned()),
                HealthScope::READINESS,
            )
            .unwrap_or_else(|error| panic!("{error}"));

        let readiness = health.readiness().unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(readiness.status, HealthStatus::Unhealthy);
        assert_eq!(readiness.http_status(), 503);
        assert!(!readiness.is_ready());

        let liveness = health.liveness().unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            liveness.status,
            HealthStatus::Healthy,
            "an optional dependency failure must not restart the process"
        );

        health
            .report("worker", HealthStatus::Degraded, None, HealthScope::BOTH)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            health
                .liveness()
                .unwrap_or_else(|error| panic!("{error}"))
                .status,
            HealthStatus::Degraded
        );
        health
            .remove("worker")
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            health
                .liveness()
                .unwrap_or_else(|error| panic!("{error}"))
                .status,
            HealthStatus::Healthy
        );
    }
}
