//! Typed SLO objectives over a closed service vocabulary.
//!
//! An objective is pure configuration: a service (from a closed enum), a kind
//! (availability or latency), a target in basis points, and a window. Nothing
//! here accepts free-form text, so an objective can never carry tenant,
//! principal, route, or payload data into a label.

use crate::ObservabilityError;

/// Basis-point scale: `10_000` basis points is 100%.
pub const BASIS_POINTS_SCALE: u32 = 10_000;

/// Shortest accepted SLO window (one minute).
pub const MIN_SLO_WINDOW_SECONDS: u32 = 60;
/// Longest accepted SLO window: 90 days.
pub const MAX_SLO_WINDOW_SECONDS: u32 = 90 * 24 * 60 * 60;
/// Longest accepted latency threshold: one hour.
pub const MAX_LATENCY_THRESHOLD_MILLIS: u32 = 60 * 60 * 1000;

/// Default availability target (99.90%).
pub const DEFAULT_AVAILABILITY_TARGET_BASIS_POINTS: u16 = 9_990;
/// Default latency target (99.00% of requests within the threshold).
pub const DEFAULT_LATENCY_TARGET_BASIS_POINTS: u16 = 9_900;
/// Default latency threshold in milliseconds.
pub const DEFAULT_LATENCY_THRESHOLD_MILLIS: u32 = 1_000;
/// Default rolling window for the documented objectives (30 days).
pub const DEFAULT_WINDOW_SECONDS: u32 = 30 * 24 * 60 * 60;

/// Closed set of services an objective can be attached to.
///
/// This enum is the only source of the `slo_service` label value, so the SLO
/// surface has at most one series per service per metric.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ServiceLabel {
    Host,
    Query,
    Storage,
    Jobs,
    Ai,
}

impl ServiceLabel {
    /// Every service, for cardinality checks and exhaustive iteration.
    pub const ALL: [Self; 5] = [Self::Host, Self::Query, Self::Storage, Self::Jobs, Self::Ai];

    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Query => "query",
            Self::Storage => "storage",
            Self::Jobs => "jobs",
            Self::Ai => "ai",
        }
    }
}

/// What an objective measures. Both variants use good events over total
/// events; latency additionally fixes the threshold that makes an event good.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloKind {
    Availability,
    Latency { threshold_millis: u32 },
}

impl SloKind {
    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Availability => "availability",
            Self::Latency { .. } => "latency",
        }
    }

    /// Latency threshold in milliseconds, when this is a latency objective.
    pub fn threshold_millis(self) -> Option<u32> {
        match self {
            Self::Availability => None,
            Self::Latency { threshold_millis } => Some(threshold_millis),
        }
    }
}

/// A validated service objective.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SloObjective {
    service: ServiceLabel,
    kind: SloKind,
    target_basis_points: u16,
    window_seconds: u32,
}

impl SloObjective {
    /// Validates and builds an objective.
    ///
    /// The target must be `1..=10_000` basis points, the window
    /// `60` seconds to 90 days, and a latency threshold
    /// `1..=3_600_000` milliseconds. Invalid input is rejected before an
    /// objective can be used to record anything.
    pub fn new(
        service: ServiceLabel,
        kind: SloKind,
        target_basis_points: u16,
        window_seconds: u32,
    ) -> Result<Self, ObservabilityError> {
        if target_basis_points == 0 || u32::from(target_basis_points) > BASIS_POINTS_SCALE {
            return Err(ObservabilityError::InvalidSloConfig(format!(
                "target must be between 1 and {BASIS_POINTS_SCALE} basis points"
            )));
        }
        if !(MIN_SLO_WINDOW_SECONDS..=MAX_SLO_WINDOW_SECONDS).contains(&window_seconds) {
            return Err(ObservabilityError::InvalidSloConfig(format!(
                "window must be between {MIN_SLO_WINDOW_SECONDS} and {MAX_SLO_WINDOW_SECONDS} seconds"
            )));
        }
        if let SloKind::Latency { threshold_millis } = kind
            && !(1..=MAX_LATENCY_THRESHOLD_MILLIS).contains(&threshold_millis)
        {
            return Err(ObservabilityError::InvalidSloConfig(format!(
                "latency threshold must be between 1 and {MAX_LATENCY_THRESHOLD_MILLIS} milliseconds"
            )));
        }
        Ok(Self {
            service,
            kind,
            target_basis_points,
            window_seconds,
        })
    }

    /// The documented default availability objective for a service.
    pub fn availability(service: ServiceLabel) -> Self {
        Self::trusted(
            service,
            SloKind::Availability,
            DEFAULT_AVAILABILITY_TARGET_BASIS_POINTS,
            DEFAULT_WINDOW_SECONDS,
        )
    }

    /// The documented default latency objective for a service.
    pub fn latency(service: ServiceLabel) -> Self {
        Self::trusted(
            service,
            SloKind::Latency {
                threshold_millis: DEFAULT_LATENCY_THRESHOLD_MILLIS,
            },
            DEFAULT_LATENCY_TARGET_BASIS_POINTS,
            DEFAULT_WINDOW_SECONDS,
        )
    }

    fn trusted(
        service: ServiceLabel,
        kind: SloKind,
        target_basis_points: u16,
        window_seconds: u32,
    ) -> Self {
        Self {
            service,
            kind,
            target_basis_points,
            window_seconds,
        }
    }

    pub fn service(&self) -> ServiceLabel {
        self.service
    }

    pub fn kind(&self) -> SloKind {
        self.kind
    }

    pub fn target_basis_points(&self) -> u16 {
        self.target_basis_points
    }

    pub fn window_seconds(&self) -> u32 {
        self.window_seconds
    }

    /// Error budget as a share of all events, in basis points.
    pub fn allowed_error_basis_points(&self) -> u16 {
        BASIS_POINTS_SCALE
            .saturating_sub(u32::from(self.target_basis_points))
            .try_into()
            .unwrap_or(u16::MAX)
    }

    /// Bounded label set: service and kind, both from closed enums.
    pub fn labels(&self) -> [(&'static str, &'static str); 2] {
        [
            ("slo_service", self.service.label()),
            ("slo_kind", self.kind.label()),
        ]
    }
}

/// The documented default objective set: availability and latency for every
/// service. These are starting points, not approved production SLOs.
pub fn default_objectives() -> impl Iterator<Item = SloObjective> {
    ServiceLabel::ALL.into_iter().flat_map(|service| {
        [
            SloObjective::availability(service),
            SloObjective::latency(service),
        ]
    })
}
