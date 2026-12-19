//! Database readiness adapter for [`axvora_api::HealthRegistry`].
//!
//! Wraps an [`axvora_db::DatabaseHandle`] as an
//! [`axvora_api::HealthCheck`] so the host can register the primary database
//! with the liveness/readiness probes. Provider error text is deliberately
//! collapsed to a generic message: probe responses must never carry
//! connection strings or driver diagnostics, and the registry additionally
//! drops error detail from its reports.

use axvora_api::{HealthCheck, HealthCheckFuture};
use axvora_db::DatabaseHandle;

/// Readiness check backed by [`DatabaseHandle::engine`] health checks.
#[derive(Clone)]
pub struct DatabaseHealthCheck {
    handle: DatabaseHandle,
}

impl DatabaseHealthCheck {
    pub fn new(handle: DatabaseHandle) -> Self {
        Self { handle }
    }

    /// The handle this check queries.
    pub fn handle(&self) -> &DatabaseHandle {
        &self.handle
    }
}

impl HealthCheck for DatabaseHealthCheck {
    fn check(&self) -> HealthCheckFuture {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .engine()
                .health_check()
                .await
                .map_err(|_| "database unavailable".to_owned())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use async_trait::async_trait;
    use axvora_api::{HealthRegistry, HealthStatus};
    use axvora_db::{
        DatabaseCapabilities, DatabaseEngine, DatabaseError, DatabaseFamily, DatabaseHandle,
    };

    use super::DatabaseHealthCheck;

    struct FakeEngine {
        up: AtomicBool,
    }

    #[async_trait]
    impl DatabaseEngine for FakeEngine {
        fn provider_id(&self) -> &'static str {
            "fake"
        }

        fn capabilities(&self) -> DatabaseCapabilities {
            DatabaseCapabilities::new(DatabaseFamily::Relational)
        }

        fn native_handle(&self) -> &dyn Any {
            self
        }

        async fn health_check(&self) -> Result<(), DatabaseError> {
            if self.up.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(DatabaseError::InvalidConfig("secret connection detail"))
            }
        }

        async fn shutdown(&self) {}
    }

    fn handle(up: bool) -> DatabaseHandle {
        DatabaseHandle::new(Arc::new(FakeEngine {
            up: AtomicBool::new(up),
        }))
    }

    #[tokio::test]
    async fn up_engine_reports_ok_and_down_engine_reports_generic_error() {
        use axvora_api::HealthCheck as _;

        let up = DatabaseHealthCheck::new(handle(true));
        assert!(up.check().await.is_ok());

        let down = DatabaseHealthCheck::new(handle(false));
        match down.check().await {
            Err(error) => assert_eq!(error, "database unavailable"),
            Ok(()) => panic!("down engine must not report healthy"),
        }
    }

    #[tokio::test]
    async fn registers_with_health_registry_as_readiness_component() {
        let registry = HealthRegistry::new();
        registry
            .register("database", DatabaseHealthCheck::new(handle(true)))
            .unwrap_or_else(|error| panic!("{error}"));

        let report = registry.readiness().await;
        assert_eq!(report.status, HealthStatus::Up);
        assert_eq!(
            report
                .checks
                .get("database")
                .map(|component| component.status),
            Some(HealthStatus::Up)
        );
    }
}
