use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axvora_observability::{
    AnomalyConfig, AnomalyDetector, ConsentCategory, ConsentGate, ErrorBudgetTracker, EventOutcome,
    Metrics, ObservabilityError, RuntimeSignal, SATURATION_SCALE, ServiceLabel, SloKind,
    SloObjective,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

/// Default concurrent-request level treated as full saturation.
pub const DEFAULT_IN_FLIGHT_LIMIT: u64 = 1024;
/// Maximum number of SLO objectives one HTTP instrumentation layer tracks.
pub const MAX_HTTP_SLO_OBJECTIVES: usize = 16;

/// Opt-in HTTP instrumentation backed by an application-owned registry.
///
/// Status codes are the only HTTP labels. Each completed request also feeds
/// the bounded [`AnomalyDetector`]: `2xx`/`3xx` age the windows, `4xx` counts as
/// a rejected request, `5xx` counts as an error, and concurrent in-flight work
/// reports saturation. Raised alerts are published as
/// `axvora_anomalies_total{severity,signal}` using the detector's closed label
/// set, so no tenant, principal, path, or payload can enter a label.
///
/// An optional [`ConsentGate`] classifies the output: the response-status
/// counter is [`ConsentCategory::Essential`] and always recorded, the latency
/// histogram and SLO bookkeeping are [`ConsentCategory::Operational`], and
/// anomaly profiling is [`ConsentCategory::Analytics`]. Without a gate the
/// historical behavior is preserved; with one, a missing or withdrawn grant
/// suppresses the non-essential families.
#[derive(Debug)]
pub struct HttpMetrics {
    registry: Arc<Metrics>,
    anomaly: AnomalyDetector,
    in_flight: AtomicU64,
    in_flight_limit: u64,
    recording_errors: AtomicU64,
    consent: Option<ConsentGate>,
    slo: Vec<ErrorBudgetTracker>,
    started: Instant,
}

impl HttpMetrics {
    /// Uses an existing registry. Reserve capacity for one histogram, each
    /// distinct response status, at most six anomaly series, and up to two SLO
    /// gauges per objective and state in addition to the application's other
    /// series.
    pub fn new(registry: Arc<Metrics>) -> Self {
        Self {
            registry,
            anomaly: AnomalyDetector::default(),
            in_flight: AtomicU64::new(0),
            in_flight_limit: DEFAULT_IN_FLIGHT_LIMIT,
            recording_errors: AtomicU64::new(0),
            consent: None,
            slo: Vec::new(),
            started: Instant::now(),
        }
    }

    /// Enforces consent decisions for the non-essential telemetry families.
    pub fn with_consent(mut self, consent: ConsentGate) -> Self {
        self.consent = Some(consent);
        self
    }

    /// Tracks the documented default availability and latency objectives for
    /// `service`. These defaults are starting points, not approved production
    /// SLOs.
    pub fn with_slo(mut self, service: ServiceLabel) -> Self {
        self.slo = vec![
            ErrorBudgetTracker::new(SloObjective::availability(service)),
            ErrorBudgetTracker::new(SloObjective::latency(service)),
        ];
        self
    }

    /// Tracks caller-supplied objectives. Between one and
    /// [`MAX_HTTP_SLO_OBJECTIVES`] are accepted; each objective owns two
    /// bounded gauges.
    pub fn with_slo_objectives(
        mut self,
        objectives: impl IntoIterator<Item = SloObjective>,
    ) -> Result<Self, ObservabilityError> {
        let trackers: Vec<_> = objectives
            .into_iter()
            .map(ErrorBudgetTracker::new)
            .collect();
        if trackers.is_empty() || trackers.len() > MAX_HTTP_SLO_OBJECTIVES {
            return Err(ObservabilityError::InvalidSloConfig(format!(
                "between 1 and {MAX_HTTP_SLO_OBJECTIVES} objectives are required"
            )));
        }
        self.slo = trackers;
        Ok(self)
    }

    /// Objectives currently tracked, in registration order.
    pub fn slo_objectives(&self) -> impl Iterator<Item = SloObjective> + '_ {
        self.slo.iter().map(ErrorBudgetTracker::objective)
    }

    /// Consent decision for `category`. Without a gate every category is
    /// allowed, preserving the pre-consent behavior.
    fn allows(&self, category: ConsentCategory) -> bool {
        self.consent
            .as_ref()
            .is_none_or(|consent| consent.allows(category))
    }

    /// Replaces the default anomaly thresholds. Invalid configurations are
    /// rejected here rather than at request time.
    pub fn with_anomaly_config(
        mut self,
        config: AnomalyConfig,
    ) -> Result<Self, ObservabilityError> {
        self.anomaly = AnomalyDetector::new(config)?;
        Ok(self)
    }

    /// Sets the concurrent-request level that counts as full saturation.
    /// Zero is treated as one so the ratio stays defined.
    pub fn with_in_flight_limit(mut self, limit: u64) -> Self {
        self.in_flight_limit = limit.max(1);
        self
    }

    /// The registry containing the HTTP and anomaly metric families.
    pub fn registry(&self) -> &Metrics {
        &self.registry
    }

    /// Number of individual metric writes that failed, for example when the
    /// registry is full. Recording failures never alter HTTP responses.
    pub fn recording_errors(&self) -> u64 {
        self.recording_errors.load(Ordering::Relaxed)
    }

    fn enter(&self) -> InFlight<'_> {
        let level = self
            .in_flight
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        InFlight {
            counter: &self.in_flight,
            level,
        }
    }

    fn record(&self, status: u16, elapsed_seconds: f64, in_flight: u64) {
        let status_label = status.to_string();
        // Essential: response-status accounting is always recorded.
        if self
            .registry
            .increment("axvora_http_requests", &[("status", &status_label)])
            .is_err()
        {
            self.recording_errors.fetch_add(1, Ordering::Relaxed);
        }
        if self.allows(ConsentCategory::Operational) {
            if self
                .registry
                .observe("axvora_http_request_duration_seconds", &[], elapsed_seconds)
                .is_err()
            {
                self.recording_errors.fetch_add(1, Ordering::Relaxed);
            }
            self.record_slo(status, elapsed_seconds);
        }
        if self.allows(ConsentCategory::Analytics) {
            self.observe(signal_for_status(status));
            self.observe(RuntimeSignal::Saturation(
                self.saturation_permille(in_flight),
            ));
        }
    }

    /// Feeds each configured objective and republishes its gauges.
    ///
    /// Availability counts a `5xx` response as a bad event. Latency counts a
    /// `5xx` or a request slower than the objective's threshold as bad. The
    /// work is best-effort: tracker locks recover from poisoning and metric
    /// write failures are counted, never propagated.
    fn record_slo(&self, status: u16, elapsed_seconds: f64) {
        let now = self.started.elapsed().as_secs();
        let failed = status >= 500;
        for tracker in &self.slo {
            let outcome = match tracker.objective().kind() {
                SloKind::Availability => {
                    if failed {
                        EventOutcome::Bad
                    } else {
                        EventOutcome::Good
                    }
                }
                SloKind::Latency { threshold_millis } => {
                    let exceeded = elapsed_seconds * 1000.0 > f64::from(threshold_millis);
                    if failed || exceeded {
                        EventOutcome::Bad
                    } else {
                        EventOutcome::Good
                    }
                }
            };
            tracker.record(now, outcome);
            if tracker.publish(&self.registry, now).is_err() {
                self.recording_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn observe(&self, signal: RuntimeSignal) {
        if let Some(alert) = self.anomaly.record(signal)
            && self
                .registry
                .increment("axvora_anomalies", &alert.labels())
                .is_err()
        {
            self.recording_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn saturation_permille(&self, in_flight: u64) -> u16 {
        let scaled = in_flight.saturating_mul(u64::from(SATURATION_SCALE)) / self.in_flight_limit;
        u16::try_from(scaled.min(u64::from(SATURATION_SCALE))).unwrap_or(SATURATION_SCALE)
    }
}

/// Restores the in-flight counter even if the middleware future is cancelled.
struct InFlight<'a> {
    counter: &'a AtomicU64,
    level: u64,
}

impl InFlight<'_> {
    fn level(&self) -> u64 {
        self.level
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

fn signal_for_status(status: u16) -> RuntimeSignal {
    match status {
        100..=399 => RuntimeSignal::Success,
        400..=499 => RuntimeSignal::RejectedRequest,
        _ => RuntimeSignal::Error,
    }
}

pub(crate) async fn record_http_metrics(
    State(metrics): State<Arc<HttpMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let in_flight = metrics.enter();
    let response = next.run(request).await;
    let level = in_flight.level();
    drop(in_flight);
    metrics.record(
        response.status().as_u16(),
        started.elapsed().as_secs_f64(),
        level,
    );
    response
}
