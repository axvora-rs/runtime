use std::{sync::Arc, time::Duration};

use axum::Router;
use axvora_core::ServiceDescriptor;
use axvora_db::{DatabaseEngine, DatabaseId};
use axvora_observability::HealthRegistry;
use tokio::time::Instant;

use crate::{builder::RegisteredService, error::HostError, shutdown::shutdown_resources};

pub struct RunningAxvora {
    pub(crate) services: Vec<RegisteredService>,
    pub(crate) descriptors: Vec<ServiceDescriptor>,
    pub(crate) started: Vec<usize>,
    pub(crate) cleanup_failures: Vec<String>,
    pub(crate) router: Router,
    pub(crate) databases: Vec<Arc<dyn DatabaseEngine>>,
    pub(crate) database_ids: Vec<DatabaseId>,
    pub(crate) health: Arc<HealthRegistry>,
    pub(crate) shutdown_timeout: Duration,
    #[cfg(feature = "openapi")]
    pub(crate) application_name: String,
}

impl RunningAxvora {
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// OpenAPI 3.1 document derived from the running host's route
    /// inventory (declared service routes plus host health routes).
    #[cfg(feature = "openapi")]
    pub fn openapi_document(&self) -> Result<crate::OpenApiDocument, HostError> {
        crate::openapi::openapi_document(&self.application_name, &self.descriptors)
    }

    /// OpenAPI 3.1 document with an explicit API version.
    #[cfg(feature = "openapi")]
    pub fn openapi_document_with_version(
        &self,
        version: &str,
    ) -> Result<crate::OpenApiDocument, HostError> {
        crate::openapi::openapi_document_with_version(
            &self.application_name,
            version,
            &self.descriptors,
        )
    }

    /// Stops services in reverse startup order and consumes the running host.
    ///
    /// Use [`Self::shutdown_borrowed`] when cancellation must retain remaining cleanup state.
    pub async fn shutdown(mut self) -> Result<(), HostError> {
        self.shutdown_borrowed().await
    }

    /// Stops services in reverse startup order while retaining cleanup state if cancelled.
    /// Call this again after cancellation. A completed failing hook is reported once and is not
    /// retried automatically.
    pub async fn shutdown_borrowed(&mut self) -> Result<(), HostError> {
        self.health.set_shutting_down(true);
        shutdown_resources(
            &mut self.services,
            &self.descriptors,
            &mut self.started,
            &mut self.cleanup_failures,
            &mut self.databases,
            Instant::now() + self.shutdown_timeout,
        )
        .await;
        for id in std::mem::take(&mut self.database_ids) {
            if let Err(error) = self.health.remove(id.as_str()) {
                self.cleanup_failures
                    .push(format!("database `{id}` health removal: {error}"));
            }
        }
        if self.cleanup_failures.is_empty() {
            Ok(())
        } else {
            Err(HostError::ShutdownFailures(
                std::mem::take(&mut self.cleanup_failures).join("; "),
            ))
        }
    }
}
