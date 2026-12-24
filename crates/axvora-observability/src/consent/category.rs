//! Closed consent vocabulary: categories, scopes, and status.

use std::fmt;

use axvora_tenancy::TenantId;

use crate::ObservabilityError;

/// Maximum UTF-8 byte length of a consent subject identifier.
pub const MAX_SUBJECT_ID_BYTES: usize = 128;

/// Why a telemetry signal is collected.
///
/// The set is closed: adding a variant is the only way to introduce a new
/// category, and every variant has a stable bounded label.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConsentCategory {
    /// Security, audit, and basic availability signals. Always collected;
    /// consent cannot suppress them.
    Essential,
    /// Reliability and capacity signals such as latency, request counts, and
    /// saturation.
    Operational,
    /// Behavioural analysis such as anomaly profiling.
    Analytics,
}

impl ConsentCategory {
    /// Every category, for cardinality checks and exhaustive iteration.
    pub const ALL: [Self; 3] = [Self::Essential, Self::Operational, Self::Analytics];

    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Essential => "essential",
            Self::Operational => "operational",
            Self::Analytics => "analytics",
        }
    }

    /// Essential telemetry is required for security and basic operation and is
    /// never gated by consent.
    pub fn is_essential(self) -> bool {
        matches!(self, Self::Essential)
    }

    /// Whether this category is suppressed without an active grant.
    pub fn requires_consent(self) -> bool {
        !self.is_essential()
    }
}

/// A bounded, opaque subject identifier (for example an account or principal
/// reference).
///
/// The value is consent evidence only. It is never rendered in a telemetry
/// label, and [`ConsentScope`] redacts it from `Debug` output.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SubjectId(String);

impl SubjectId {
    /// Validates a subject identifier: 1 to [`MAX_SUBJECT_ID_BYTES`] bytes with
    /// no control characters.
    ///
    /// Errors never echo the rejected value: an identifier is personal data and
    /// must not reach a log or error message.
    pub fn new(value: impl Into<String>) -> Result<Self, ObservabilityError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_SUBJECT_ID_BYTES {
            return Err(ObservabilityError::InvalidResource(
                "subject id must be 1 to 128 bytes".to_owned(),
            ));
        }
        if value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(ObservabilityError::InvalidResource(
                "subject id must not contain control characters".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SubjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SubjectId([REDACTED])")
    }
}

/// Who a consent record applies to: a tenant, a subject, or both.
///
/// At least one identifier is always present. The scope is part of the consent
/// key, so a grant for one tenant does not authorize another.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConsentScope {
    tenant: Option<TenantId>,
    subject: Option<SubjectId>,
}

impl ConsentScope {
    /// Scope for one tenant.
    pub fn tenant(tenant: TenantId) -> Self {
        Self {
            tenant: Some(tenant),
            subject: None,
        }
    }

    /// Scope for one subject.
    pub fn subject(subject: SubjectId) -> Self {
        Self {
            tenant: None,
            subject: Some(subject),
        }
    }

    /// Scope for a subject inside a tenant.
    pub fn tenant_subject(tenant: TenantId, subject: SubjectId) -> Self {
        Self {
            tenant: Some(tenant),
            subject: Some(subject),
        }
    }

    /// Builds a scope from optional parts, rejecting an empty scope.
    pub fn new(
        tenant: Option<TenantId>,
        subject: Option<SubjectId>,
    ) -> Result<Self, ObservabilityError> {
        if tenant.is_none() && subject.is_none() {
            return Err(ObservabilityError::InvalidResource(
                "a consent scope needs a tenant or a subject".to_owned(),
            ));
        }
        Ok(Self { tenant, subject })
    }

    pub fn tenant_id(&self) -> Option<&TenantId> {
        self.tenant.as_ref()
    }

    pub fn subject_id(&self) -> Option<&SubjectId> {
        self.subject.as_ref()
    }
}

impl fmt::Debug for ConsentScope {
    /// Identifiers are personal data, so they never appear in debug output.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConsentScope([REDACTED])")
    }
}

/// Latest state of a consent grant.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConsentStatus {
    Granted,
    Withdrawn,
}

impl ConsentStatus {
    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }
}
