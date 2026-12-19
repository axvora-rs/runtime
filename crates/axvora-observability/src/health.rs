use std::{
    collections::BTreeMap,
    sync::{
        RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::ObservabilityError;

/// Health of one component.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Whether a component affects readiness, liveness, or both.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HealthScope {
    pub readiness: bool,
    pub liveness: bool,
}

impl HealthScope {
    pub const READINESS: Self = Self {
        readiness: true,
        liveness: false,
    };
    pub const LIVENESS: Self = Self {
        readiness: false,
        liveness: true,
    };
    pub const BOTH: Self = Self {
        readiness: true,
        liveness: true,
    };
}

#[derive(Clone, Debug)]
struct Component {
    status: HealthStatus,
    detail: Option<String>,
    scope: HealthScope,
}

/// Aggregated health snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub components: BTreeMap<String, (HealthStatus, Option<String>)>,
}

impl HealthReport {
    /// HTTP status: 200 healthy, 200 degraded (still serving), 503 unhealthy.
    pub fn http_status(&self) -> u16 {
        match self.status {
            HealthStatus::Healthy | HealthStatus::Degraded => 200,
            HealthStatus::Unhealthy => 503,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.status != HealthStatus::Unhealthy
    }
}

/// Readiness and liveness aggregation for registered components.
#[derive(Debug, Default)]
pub struct HealthRegistry {
    components: RwLock<BTreeMap<String, Component>>,
    shutting_down: AtomicBool,
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates a component and its current status.
    pub fn report(
        &self,
        name: impl Into<String>,
        status: HealthStatus,
        detail: Option<String>,
        scope: HealthScope,
    ) -> Result<(), ObservabilityError> {
        let mut components = self
            .components
            .write()
            .map_err(|_| ObservabilityError::Poisoned)?;
        components.insert(
            name.into(),
            Component {
                status,
                detail,
                scope,
            },
        );
        Ok(())
    }

    /// Removes a component (for example after a service shuts down).
    pub fn remove(&self, name: &str) -> Result<(), ObservabilityError> {
        self.components
            .write()
            .map_err(|_| ObservabilityError::Poisoned)?
            .remove(name);
        Ok(())
    }

    /// Marks the host as shutting down, which immediately makes readiness
    /// unhealthy while leaving liveness governed by its registered checks.
    pub fn set_shutting_down(&self, shutting_down: bool) {
        self.shutting_down.store(shutting_down, Ordering::Release);
    }

    pub fn readiness(&self) -> Result<HealthReport, ObservabilityError> {
        let mut report = self.aggregate(|scope| scope.readiness)?;
        if self.shutting_down.load(Ordering::Acquire) {
            report.status = HealthStatus::Unhealthy;
        }
        Ok(report)
    }

    pub fn liveness(&self) -> Result<HealthReport, ObservabilityError> {
        self.aggregate(|scope| scope.liveness)
    }

    fn aggregate(
        &self,
        include: impl Fn(HealthScope) -> bool,
    ) -> Result<HealthReport, ObservabilityError> {
        let components = self
            .components
            .read()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let mut status = HealthStatus::Healthy;
        let mut included = BTreeMap::new();
        for (name, component) in components.iter() {
            if !include(component.scope) {
                continue;
            }
            status = status.max(component.status);
            included.insert(name.clone(), (component.status, component.detail.clone()));
        }
        Ok(HealthReport {
            status,
            components: included,
        })
    }
}
