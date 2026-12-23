//! Closed alert vocabulary: signals, severities, and the alert record.
//!
//! Every label value originates from an enum in this module, so the alert
//! surface cannot carry user input, identifiers, or free-form text.

use std::fmt;

/// Closed set of runtime signal classes an alert can be attributed to.
///
/// This enum is the only source of the `signal` label value, so adding a
/// variant is the only way to add a series.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SignalKind {
    Error,
    RejectedRequest,
    Saturation,
}

impl SignalKind {
    /// Every signal class, for cardinality checks and exhaustive iteration.
    pub const ALL: [Self; 3] = [Self::Error, Self::RejectedRequest, Self::Saturation];

    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::RejectedRequest => "rejected_request",
            Self::Saturation => "saturation",
        }
    }
}

/// Severity of an anomaly alert. Closed set: exactly two values.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    /// Every severity, for cardinality checks and exhaustive iteration.
    pub const ALL: [Self; 2] = [Self::Warning, Self::Critical];

    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// One anomaly alert. Every field is a closed enum, so the alert cannot carry
/// payloads, identifiers, or free-form text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnomalyAlert {
    pub signal: SignalKind,
    pub severity: Severity,
}

impl AnomalyAlert {
    /// Upper bound on distinct alert series: 3 signals x 2 severities.
    pub const MAX_SERIES: usize = SignalKind::ALL.len() * Severity::ALL.len();

    /// Bounded label set suitable for a metrics registry.
    pub fn labels(self) -> [(&'static str, &'static str); 2] {
        [
            ("signal", self.signal.label()),
            ("severity", self.severity.label()),
        ]
    }
}

impl fmt::Display for AnomalyAlert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "anomaly signal={} severity={}",
            self.signal.label(),
            self.severity.label()
        )
    }
}

/// A runtime observation fed to [`AnomalyDetector::record`].
///
/// [`AnomalyDetector::record`]: super::AnomalyDetector::record
///
/// `Success` is a healthy sample: it ages the error and rejection windows so a
/// short burst eventually falls out. `Saturation` carries only a bounded level
/// in permille, never a queue name or tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeSignal {
    Success,
    Error,
    RejectedRequest,
    Saturation(u16),
}
