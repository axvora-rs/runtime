//! Bounded, fail-safe anomaly detection over closed runtime signals.
//!
//! [`AnomalyDetector`] watches three fixed signal classes - error bursts,
//! rejected requests, and saturation - in bounded rolling windows and raises
//! an [`AnomalyAlert`] when a configured threshold is crossed.
//!
//! Alerts deliberately carry no free-form data. Their only labels come from
//! closed enums ([`SignalKind`] and [`Severity`]), so cardinality is capped at
//! [`AnomalyAlert::MAX_SERIES`] and no tenant, principal, path, payload, or
//! user-supplied message can reach a label or a rendered record.
//!
//! Recording is fail-safe: a poisoned lock is recovered, window arithmetic is
//! saturating, and out-of-range saturation levels are clamped. Detection never
//! panics on the request path and never grows past its configured window.

use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard, PoisonError},
};

mod alert;
mod config;

pub use alert::{AnomalyAlert, RuntimeSignal, Severity, SignalKind};
pub use config::{AnomalyConfig, Threshold};

/// Maximum observations retained per rolling window.
pub const MAX_ANOMALY_WINDOW: usize = 4096;
/// Saturation is recorded in permille: `0` is idle, `1000` is fully saturated.
pub const SATURATION_SCALE: u16 = 1000;

#[derive(Debug)]
struct Window {
    values: VecDeque<u64>,
    sum: u64,
    capacity: usize,
}

impl Window {
    fn new(capacity: usize) -> Self {
        Self {
            values: VecDeque::with_capacity(capacity),
            sum: 0,
            capacity,
        }
    }

    fn push(&mut self, value: u64) {
        if self.values.len() == self.capacity
            && let Some(evicted) = self.values.pop_front()
        {
            self.sum = self.sum.saturating_sub(evicted);
        }
        self.values.push_back(value);
        self.sum = self.sum.saturating_add(value);
    }

    fn sum(&self) -> u64 {
        self.sum
    }
}

#[derive(Debug)]
struct DetectorState {
    errors: Window,
    rejected: Window,
    saturation: u64,
}

/// Thread-safe anomaly detector. Share one instance behind an `Arc` rather
/// than cloning it.
#[derive(Debug)]
pub struct AnomalyDetector {
    inner: Mutex<DetectorState>,
    config: AnomalyConfig,
}

impl Default for AnomalyDetector {
    /// A detector using the trusted [`AnomalyConfig::default`] thresholds.
    fn default() -> Self {
        Self::from_validated(AnomalyConfig::default())
    }
}

impl AnomalyDetector {
    /// Builds a detector, rejecting invalid thresholds up front so recording
    /// can never fail later.
    pub fn new(config: AnomalyConfig) -> Result<Self, crate::ObservabilityError> {
        config.validate()?;
        Ok(Self::from_validated(config))
    }

    fn from_validated(config: AnomalyConfig) -> Self {
        Self {
            inner: Mutex::new(DetectorState {
                errors: Window::new(config.window),
                rejected: Window::new(config.window),
                saturation: 0,
            }),
            config,
        }
    }

    pub fn config(&self) -> AnomalyConfig {
        self.config
    }

    /// Records one observation and returns an alert when a threshold is
    /// crossed. Never panics and never blocks on unbounded work.
    pub fn record(&self, signal: RuntimeSignal) -> Option<AnomalyAlert> {
        let mut state = self.lock();
        match signal {
            RuntimeSignal::Success => {
                state.errors.push(0);
                state.rejected.push(0);
                None
            }
            RuntimeSignal::Error => {
                state.errors.push(1);
                evaluate(SignalKind::Error, state.errors.sum(), self.config.errors)
            }
            RuntimeSignal::RejectedRequest => {
                state.rejected.push(1);
                evaluate(
                    SignalKind::RejectedRequest,
                    state.rejected.sum(),
                    self.config.rejected,
                )
            }
            RuntimeSignal::Saturation(level) => {
                state.saturation = u64::from(level.min(SATURATION_SCALE));
                evaluate(
                    SignalKind::Saturation,
                    state.saturation,
                    self.config.saturation,
                )
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, DetectorState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn evaluate(signal: SignalKind, value: u64, threshold: Threshold) -> Option<AnomalyAlert> {
    let severity = if value >= threshold.critical {
        Severity::Critical
    } else if value >= threshold.warn {
        Severity::Warning
    } else {
        return None;
    };
    Some(AnomalyAlert { signal, severity })
}

#[cfg(test)]
mod tests;
