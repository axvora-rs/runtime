//! Closed telemetry label vocabulary and consent-gated emission.

use std::sync::Arc;

use crate::{Metrics, ObservabilityError, Severity, SignalKind};

use super::{ConsentCategory, ConsentDecision, ConsentRegistry, ConsentScope};

/// Labels a consent-gated telemetry signal may carry.
///
/// This enum is closed: there is deliberately no variant for a path, query,
/// header, body, tenant, principal, or any other request data. The only
/// request-derived value is the numeric HTTP [`TelemetryLabel::Status`], which
/// is bounded to a `u16`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryLabel {
    /// HTTP response status code.
    Status(u16),
    /// Anomaly signal class.
    Signal(SignalKind),
    /// Anomaly severity.
    Severity(Severity),
    /// Consent category.
    Category(ConsentCategory),
    /// Consent decision.
    Decision(ConsentDecision),
}

impl TelemetryLabel {
    /// Stable label key. The set of keys is closed.
    pub fn key(self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Signal(_) => "signal",
            Self::Severity(_) => "severity",
            Self::Category(_) => "category",
            Self::Decision(_) => "decision",
        }
    }

    /// Bounded label value.
    pub fn value(self) -> String {
        match self {
            Self::Status(status) => status.to_string(),
            Self::Signal(signal) => signal.label().to_owned(),
            Self::Severity(severity) => severity.label().to_owned(),
            Self::Category(category) => category.label().to_owned(),
            Self::Decision(decision) => decision.label().to_owned(),
        }
    }

    /// Renders labels as owned pairs for the metrics registry.
    pub fn pairs(labels: &[Self]) -> Vec<(&'static str, String)> {
        labels
            .iter()
            .map(|label| (label.key(), label.value()))
            .collect()
    }
}

/// Whether a gated emission was written or suppressed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Emission {
    Emitted,
    Suppressed,
}

/// A consent-bound view of one telemetry subject.
///
/// The gate holds no request data: only the consent registry and the scope the
/// subject consented for. Every emission asks the registry first.
#[derive(Clone, Debug)]
pub struct ConsentGate {
    registry: Arc<ConsentRegistry>,
    scope: ConsentScope,
}

impl ConsentGate {
    pub fn new(registry: Arc<ConsentRegistry>, scope: ConsentScope) -> Self {
        Self { registry, scope }
    }

    /// Scope consent is evaluated for.
    pub fn scope(&self) -> &ConsentScope {
        &self.scope
    }

    /// Fail-closed decision for `category`.
    pub fn decision(&self, category: ConsentCategory) -> ConsentDecision {
        self.registry.decision(&self.scope, category)
    }

    /// Whether telemetry in `category` may be emitted.
    pub fn allows(&self, category: ConsentCategory) -> bool {
        self.decision(category).is_allowed()
    }

    /// Increments a counter only when `category` is permitted.
    pub fn counter(
        &self,
        metrics: &Metrics,
        category: ConsentCategory,
        name: &str,
        labels: &[TelemetryLabel],
    ) -> Result<Emission, ObservabilityError> {
        if !self.allows(category) {
            return Ok(Emission::Suppressed);
        }
        let owned = TelemetryLabel::pairs(labels);
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        metrics.increment(name, &borrowed)?;
        Ok(Emission::Emitted)
    }

    /// Observes a histogram value only when `category` is permitted.
    pub fn observe(
        &self,
        metrics: &Metrics,
        category: ConsentCategory,
        name: &str,
        labels: &[TelemetryLabel],
        value: f64,
    ) -> Result<Emission, ObservabilityError> {
        if !self.allows(category) {
            return Ok(Emission::Suppressed);
        }
        let owned = TelemetryLabel::pairs(labels);
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        metrics.observe(name, &borrowed, value)?;
        Ok(Emission::Emitted)
    }
}
