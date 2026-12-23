//! Immutable snapshot of the latest consent state for one scope and category.

use std::time::SystemTime;

use super::{ConsentCategory, ConsentScope, ConsentStatus};

/// Latest consent state for one `(scope, category)` pair.
///
/// A record is evidence, not a label source: its scope identifiers are
/// redacted from `Debug` output and it is never attached to telemetry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsentRecord {
    scope: ConsentScope,
    category: ConsentCategory,
    status: ConsentStatus,
    granted_at: Option<SystemTime>,
    withdrawn_at: Option<SystemTime>,
    updated_at: SystemTime,
    version: u64,
}

impl ConsentRecord {
    pub(super) fn new(
        scope: ConsentScope,
        category: ConsentCategory,
        status: ConsentStatus,
        granted_at: Option<SystemTime>,
        withdrawn_at: Option<SystemTime>,
        updated_at: SystemTime,
        version: u64,
    ) -> Self {
        Self {
            scope,
            category,
            status,
            granted_at,
            withdrawn_at,
            updated_at,
            version,
        }
    }

    /// Scope the grant applies to.
    pub fn scope(&self) -> &ConsentScope {
        &self.scope
    }

    pub fn category(&self) -> ConsentCategory {
        self.category
    }

    /// Most recent state: granted or withdrawn.
    pub fn status(&self) -> ConsentStatus {
        self.status
    }

    /// When consent was last granted, if it ever was.
    pub fn granted_at(&self) -> Option<SystemTime> {
        self.granted_at
    }

    /// When consent was last withdrawn, if it ever was.
    pub fn withdrawn_at(&self) -> Option<SystemTime> {
        self.withdrawn_at
    }

    /// When this record was last updated.
    pub fn updated_at(&self) -> SystemTime {
        self.updated_at
    }

    /// Monotonically increasing registry version of this transition.
    pub fn version(&self) -> u64 {
        self.version
    }
}
