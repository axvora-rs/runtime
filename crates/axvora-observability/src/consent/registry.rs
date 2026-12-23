//! Thread-safe consent registry and the fail-closed decision.

use std::{collections::BTreeMap, sync::Mutex, time::SystemTime};

use crate::ObservabilityError;

use super::{ConsentCategory, ConsentRecord, ConsentScope, ConsentStatus};

/// Outcome of a consent check.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConsentDecision {
    /// Telemetry in this category may be emitted.
    Allowed,
    /// Telemetry in this category must be suppressed.
    Denied,
}

impl ConsentDecision {
    /// Stable, bounded label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }

    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

#[derive(Debug)]
struct RegistryState {
    records: BTreeMap<(ConsentScope, ConsentCategory), ConsentRecord>,
    version: u64,
}

/// Records consent grants and withdrawals and answers fail-closed queries.
///
/// Share one registry across the process; creating a new one loses evidence.
/// Queries never panic: a poisoned lock denies non-essential telemetry instead
/// of recovering the inner state.
#[derive(Debug)]
pub struct ConsentRegistry {
    inner: Mutex<RegistryState>,
}

impl Default for ConsentRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsentRegistry {
    /// Empty registry. No grant exists yet, so every non-essential category is
    /// denied.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RegistryState {
                records: BTreeMap::new(),
                version: 0,
            }),
        }
    }

    /// Records a grant for `scope` and `category`.
    ///
    /// The returned record carries the transition timestamp and the new
    /// monotonic version.
    pub fn grant(
        &self,
        scope: ConsentScope,
        category: ConsentCategory,
    ) -> Result<ConsentRecord, ObservabilityError> {
        self.update(scope, category, ConsentStatus::Granted)
    }

    /// Records a withdrawal for `scope` and `category`.
    ///
    /// The earlier grant timestamp is preserved as evidence; the withdrawal
    /// timestamp and version are updated.
    pub fn withdraw(
        &self,
        scope: ConsentScope,
        category: ConsentCategory,
    ) -> Result<ConsentRecord, ObservabilityError> {
        self.update(scope, category, ConsentStatus::Withdrawn)
    }

    fn update(
        &self,
        scope: ConsentScope,
        category: ConsentCategory,
        status: ConsentStatus,
    ) -> Result<ConsentRecord, ObservabilityError> {
        let now = SystemTime::now();
        let mut state = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        state.version = state
            .version
            .checked_add(1)
            .ok_or(ObservabilityError::ConsentVersionOverflow)?;
        let version = state.version;
        let key = (scope.clone(), category);
        let (granted_at, withdrawn_at) = match status {
            ConsentStatus::Granted => (Some(now), None),
            ConsentStatus::Withdrawn => (
                state
                    .records
                    .get(&key)
                    .and_then(|record| record.granted_at()),
                Some(now),
            ),
        };
        let record = ConsentRecord::new(
            scope,
            category,
            status,
            granted_at,
            withdrawn_at,
            now,
            version,
        );
        state.records.insert(key, record.clone());
        Ok(record)
    }

    /// Decides whether telemetry in `category` may be emitted for `scope`.
    ///
    /// Fail-closed: essential telemetry is always allowed; everything else is
    /// denied unless a live grant exists. A poisoned lock denies.
    pub fn decision(&self, scope: &ConsentScope, category: ConsentCategory) -> ConsentDecision {
        if category.is_essential() {
            return ConsentDecision::Allowed;
        }
        let Ok(state) = self.inner.lock() else {
            return ConsentDecision::Denied;
        };
        match state.records.get(&(scope.clone(), category)) {
            Some(record) if record.status().is_granted() => ConsentDecision::Allowed,
            _ => ConsentDecision::Denied,
        }
    }

    /// Current record for `scope` and `category`, if any.
    ///
    /// A poisoned lock yields `None`, matching the fail-closed decision.
    pub fn record(&self, scope: &ConsentScope, category: ConsentCategory) -> Option<ConsentRecord> {
        let state = self.inner.lock().ok()?;
        state.records.get(&(scope.clone(), category)).cloned()
    }

    /// Number of recorded `(scope, category)` pairs.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|state| state.records.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Latest registry version, or `0` when nothing was recorded.
    pub fn version(&self) -> u64 {
        self.inner.lock().map(|state| state.version).unwrap_or(0)
    }

    /// Poisons the internal lock so failure-path tests can prove the decision
    /// stays closed instead of recovering.
    #[cfg(test)]
    pub(super) fn poison_lock(&self) {
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            panic!("intentional poison for the consent fail-closed test");
        }));
        assert!(poisoned.is_err(), "the lock must have been poisoned");
    }
}
