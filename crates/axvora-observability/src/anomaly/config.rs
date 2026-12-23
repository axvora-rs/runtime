//! Validated thresholds for anomaly detection.

use crate::ObservabilityError;

use super::{MAX_ANOMALY_WINDOW, SATURATION_SCALE};

/// Warning and critical cut-offs for one signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Threshold {
    pub warn: u64,
    pub critical: u64,
}

/// Validated detector configuration. Counts are events per window; saturation
/// thresholds are permille (`0..=1000`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnomalyConfig {
    pub window: usize,
    pub errors: Threshold,
    pub rejected: Threshold,
    pub saturation: Threshold,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            window: 100,
            errors: Threshold {
                warn: 10,
                critical: 50,
            },
            rejected: Threshold {
                warn: 20,
                critical: 100,
            },
            saturation: Threshold {
                warn: 800,
                critical: 950,
            },
        }
    }
}

impl AnomalyConfig {
    pub(super) fn validate(&self) -> Result<(), ObservabilityError> {
        if self.window == 0 || self.window > MAX_ANOMALY_WINDOW {
            return Err(invalid(format!(
                "window must be between 1 and {MAX_ANOMALY_WINDOW}"
            )));
        }
        let ceiling = u64::from(SATURATION_SCALE);
        for (name, threshold, limit) in [
            ("error", self.errors, None),
            ("rejected", self.rejected, None),
            ("saturation", self.saturation, Some(ceiling)),
        ] {
            if threshold.warn == 0 || threshold.critical < threshold.warn {
                return Err(invalid(format!(
                    "{name} thresholds must satisfy 0 < warn <= critical"
                )));
            }
            if limit.is_some_and(|limit| threshold.critical > limit) {
                return Err(invalid(format!(
                    "{name} critical threshold exceeds {ceiling}"
                )));
            }
        }
        Ok(())
    }
}

fn invalid(reason: String) -> ObservabilityError {
    ObservabilityError::InvalidAnomalyConfig(reason)
}
