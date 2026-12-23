/// Observability configuration or capacity failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ObservabilityError {
    #[error("metric name `{0}` is invalid")]
    InvalidMetricName(String),
    #[error("metric name `{0}` conflicts with an existing metric family")]
    MetricNameConflict(String),
    #[error("metric label name `{0}` is invalid")]
    InvalidLabelName(String),
    #[error("metric input limit exceeded: {0}")]
    MetricInputLimit(&'static str),
    #[error("metric value overflowed its supported range")]
    MetricOverflow,
    #[error("histogram observation must be finite, got `{0}`")]
    InvalidObservation(String),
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
    #[error("histogram buckets are invalid: {0}")]
    InvalidBuckets(String),
    #[error("logging setup failed: {0}")]
    Logging(String),
    #[error("request history record is invalid: {0}")]
    InvalidRequestRecord(String),
    #[error("anomaly detector configuration is invalid: {0}")]
    InvalidAnomalyConfig(String),
    #[error("SLO configuration is invalid: {0}")]
    InvalidSloConfig(String),
    #[error("consent scope is invalid: {0}")]
    InvalidConsentScope(&'static str),
    #[error("consent record version overflowed its supported range")]
    ConsentVersionOverflow,
}
