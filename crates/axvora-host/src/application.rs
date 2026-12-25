use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use axum::Router;
#[cfg(feature = "service-communication")]
use axvora_communication::{SERVICE_CLIENT_CAPABILITY, SERVICE_CLIENT_RESOURCE, ServiceClient};
use axvora_core::{ServiceContext, ServiceDescriptor};
use axvora_db::{DatabaseCatalog, DatabaseEngine, DatabaseHandle, DatabaseId, ProviderRegistry};
#[cfg(feature = "request-debug")]
use axvora_observability::RequestHistory;
use axvora_observability::{HealthRegistry, HealthScope, HealthStatus};
use tokio::time::{Instant, timeout_at};

use crate::{
    AxvoraBuilder,
    builder::RegisteredService,
    configuration::ConfigurationError,
    error::HostError,
    running::RunningAxvora,
    service_graph::referenced_database_ids,
    shutdown::{serve_with_graceful_shutdown, shutdown_resources, shutdown_signal},
};

pub struct Axvora {
    pub(crate) services: Vec<RegisteredService>,
    pub(crate) descriptors: Vec<ServiceDescriptor>,
    pub(crate) order: Vec<usize>,
    pub(crate) router: Router,
    pub(crate) health: Arc<HealthRegistry>,
    #[cfg(feature = "request-debug")]
    pub(crate) development: bool,
    #[cfg(feature = "request-debug")]
    pub(crate) request_history: Arc<RequestHistory>,
    pub(crate) application_name: String,
    pub(crate) database_catalog: DatabaseCatalog,
    pub(crate) database_providers: ProviderRegistry,
    pub(crate) shutdown_timeout: Duration,
    pub(crate) startup_timeout: Duration,
    pub(crate) startup_databases: Vec<Arc<dyn DatabaseEngine>>,
    pub(crate) startup_database_ids: Vec<DatabaseId>,
    pub(crate) started: Vec<usize>,
    pub(crate) cleanup_failures: Vec<String>,
    pub(crate) lifecycle: HostLifecycle,
    pub(crate) startup_operation: Option<String>,
    #[cfg(feature = "crypto")]
    pub(crate) crypto_policy: Option<axvora_crypto::CryptoPolicy>,
    #[cfg(feature = "service-communication")]
    pub(crate) service_client: Option<ServiceClient>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HostLifecycle {
    #[default]
    Ready,
    Starting,
    Started,
    Transferred,
    Shutdown,
}

impl Axvora {
    /// Starts a builder for a composed application.
    pub fn builder() -> AxvoraBuilder {
        AxvoraBuilder::new()
    }

    /// OpenAPI 3.1 document derived from this host's runtime route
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

    /// Extracts the composed router without invoking service lifecycle hooks.
    ///
    /// Use [`Self::start`] and [`RunningAxvora::router`] when services need lifecycle hooks.
    pub fn into_router(self) -> Router {
        self.router
    }

    /// Health registry used by the composed `/health` routes.
    pub fn health_registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.health)
    }

    /// Bounded redacted request-inspection history recorded by development
    /// loopback diagnostics. Empty unless the host runs in development
    /// with the `request-debug` feature.
    #[cfg(feature = "request-debug")]
    pub fn request_history(&self) -> Arc<RequestHistory> {
        Arc::clone(&self.request_history)
    }

    /// Starts services and listens on `AXVORA_LISTEN_ADDR` or `127.0.0.1:3000`.
    pub async fn run(mut self) -> Result<(), HostError> {
        self.run_borrowed().await
    }

    /// Runs the host while retaining lifecycle state if this future is cancelled.
    pub async fn run_borrowed(&mut self) -> Result<(), HostError> {
        let address = match std::env::var("AXVORA_LISTEN_ADDR") {
            Ok(value) => value.parse().map_err(|_| {
                HostError::Configuration(ConfigurationError::InvalidSetting {
                    setting: "AXVORA_LISTEN_ADDR".to_owned(),
                    reason: "must be a valid socket address".to_owned(),
                })
            })?,
            Err(std::env::VarError::NotPresent) => SocketAddr::from(([127, 0, 0, 1], 3000)),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(HostError::Configuration(
                    ConfigurationError::InvalidSetting {
                        setting: "AXVORA_LISTEN_ADDR".to_owned(),
                        reason: "must be a valid socket address".to_owned(),
                    },
                ));
            }
        };
        self.run_on_borrowed(address).await
    }

    /// Starts services and returns their router for hosting inside another Axum server.
    ///
    /// This consumes the host. Use [`Self::start_borrowed`] when cancellation must retain cleanup
    /// state in the caller.
    pub async fn start(mut self) -> Result<RunningAxvora, HostError> {
        self.start_borrowed().await
    }

    /// Starts services while retaining partial startup state if this future is cancelled.
    /// Call [`Self::shutdown`] after cancellation to await reverse-order cleanup and receive errors.
    pub async fn start_borrowed(&mut self) -> Result<RunningAxvora, HostError> {
        self.start_services_bounded().await?;
        self.lifecycle = HostLifecycle::Transferred;
        Ok(RunningAxvora {
            services: std::mem::take(&mut self.services),
            descriptors: std::mem::take(&mut self.descriptors),
            started: std::mem::take(&mut self.started),
            cleanup_failures: std::mem::take(&mut self.cleanup_failures),
            router: self.router.clone(),
            databases: std::mem::take(&mut self.startup_databases),
            database_ids: std::mem::take(&mut self.startup_database_ids),
            health: Arc::clone(&self.health),
            shutdown_timeout: self.shutdown_timeout,
            #[cfg(feature = "openapi")]
            application_name: self.application_name.clone(),
        })
    }

    async fn start_services(&mut self) -> Result<(), HostError> {
        match self.lifecycle {
            HostLifecycle::Ready => {}
            HostLifecycle::Starting => return Err(HostError::InterruptedStartup),
            HostLifecycle::Started | HostLifecycle::Transferred => {
                return Err(HostError::AlreadyStarted);
            }
            HostLifecycle::Shutdown => return Err(HostError::AlreadyShutdown),
        }
        let database_ids = referenced_database_ids(&self.descriptors, &self.database_catalog)?;
        self.lifecycle = HostLifecycle::Starting;
        let mut database_handles = BTreeMap::new();
        for id in database_ids {
            let Some(config) = self.database_catalog.get(&id) else {
                continue;
            };
            self.startup_operation = Some(format!("database `{id}` connection"));
            let connection = self.database_providers.connect(config).await;
            self.startup_operation = None;
            match connection {
                Ok(engine) => {
                    self.startup_databases.push(Arc::clone(&engine));
                    self.startup_database_ids.push(id.clone());
                    self.startup_operation = Some(format!("database `{id}` health check"));
                    let health = engine.health_check().await;
                    self.startup_operation = None;
                    if let Err(error) = health {
                        let health_report_error = self.health.report(
                            id.as_str(),
                            HealthStatus::Unhealthy,
                            Some("database unavailable".to_owned()),
                            HealthScope::READINESS,
                        );
                        if let Err(cleanup) = self.shutdown().await {
                            return Err(HostError::DatabaseStartupCleanup {
                                source: error,
                                cleanup: cleanup.to_string(),
                            });
                        }
                        if let Err(report_error) = health_report_error {
                            return Err(HostError::Health(report_error));
                        }
                        return Err(error.into());
                    }
                    if let Err(error) = self.health.report(
                        id.as_str(),
                        HealthStatus::Healthy,
                        None,
                        HealthScope::READINESS,
                    ) {
                        if let Err(cleanup) = self.shutdown().await {
                            return Err(HostError::ShutdownFailures(format!(
                                "health report failed: {error}; cleanup failed: {cleanup}"
                            )));
                        }
                        return Err(HostError::Health(error));
                    }
                    database_handles.insert(id, engine.clone());
                }
                Err(error) => {
                    if let Err(cleanup) = self.shutdown().await {
                        return Err(HostError::DatabaseStartupCleanup {
                            source: error,
                            cleanup: cleanup.to_string(),
                        });
                    }
                    return Err(error.into());
                }
            }
        }
        let contexts = self
            .descriptors
            .iter()
            .map(|descriptor| {
                let mut context = ServiceContext::new(self.application_name.clone());
                for dependency in &descriptor.databases {
                    if let Ok(id) = DatabaseId::new(dependency.database.clone())
                        && let Some(engine) = database_handles.get(&id)
                    {
                        context.insert_resource(id.as_str(), DatabaseHandle::new(engine.clone()));
                    }
                }
                #[cfg(feature = "crypto")]
                if descriptor
                    .required_capabilities
                    .iter()
                    .chain(&descriptor.optional_capabilities)
                    .any(|capability| capability == "crypto.policy")
                    && let Some(policy) = &self.crypto_policy
                {
                    context.insert_resource("crypto.policy", policy.clone());
                }
                #[cfg(feature = "service-communication")]
                if descriptor
                    .required_capabilities
                    .iter()
                    .chain(&descriptor.optional_capabilities)
                    .any(|capability| capability == SERVICE_CLIENT_CAPABILITY)
                    && let Some(client) = &self.service_client
                {
                    context.insert_resource(SERVICE_CLIENT_RESOURCE, client.clone());
                }
                context
            })
            .collect::<Vec<_>>();
        for index in &self.order {
            self.started.push(*index);
            let service_id = self.descriptors[*index].id.clone();
            self.startup_operation = Some(format!("service `{service_id}` start"));
            let start = self.services[*index].service.start(&contexts[*index]).await;
            self.startup_operation = None;
            if let Err(source) = start {
                if let Err(cleanup_error) = self.shutdown().await {
                    return Err(HostError::StartCleanup {
                        service: service_id,
                        source,
                        cleanup: cleanup_error.to_string(),
                    });
                }
                return Err(HostError::Start {
                    service: service_id,
                    source,
                });
            }
        }
        self.lifecycle = HostLifecycle::Started;
        Ok(())
    }

    async fn start_services_bounded(&mut self) -> Result<(), HostError> {
        let timeout = self.startup_timeout;
        match timeout_at(Instant::now() + timeout, self.start_services()).await {
            Ok(result) => result,
            Err(_) => {
                let operation = self
                    .startup_operation
                    .take()
                    .unwrap_or_else(|| "application startup".to_owned());
                let cleanup = match self.shutdown().await {
                    Ok(()) => "partial startup state cleaned up".to_owned(),
                    Err(error) => format!("partial startup cleanup failed: {error}"),
                };
                Err(HostError::StartupTimeout {
                    operation,
                    timeout,
                    cleanup,
                })
            }
        }
    }

    /// Awaits reverse-order cleanup of any resources retained by this host.
    ///
    /// Call this after cancelling [`Self::start`] or [`Self::run_on`]. Repeated calls are safe;
    /// shutdown failures are returned after all remaining services and databases are processed.
    /// A completed failing hook is reported once and is not retried automatically.
    pub async fn shutdown(&mut self) -> Result<(), HostError> {
        self.shutdown_until(Instant::now() + self.shutdown_timeout)
            .await
    }

    async fn shutdown_until(&mut self, deadline: Instant) -> Result<(), HostError> {
        self.health.set_shutting_down(true);
        if matches!(
            self.lifecycle,
            HostLifecycle::Ready | HostLifecycle::Transferred
        ) {
            if self.lifecycle == HostLifecycle::Ready {
                self.lifecycle = HostLifecycle::Shutdown;
            }
            return Ok(());
        }

        shutdown_resources(
            &mut self.services,
            &self.descriptors,
            &mut self.started,
            &mut self.cleanup_failures,
            &mut self.startup_databases,
            deadline,
        )
        .await;
        for id in std::mem::take(&mut self.startup_database_ids) {
            if let Err(error) = self.health.remove(id.as_str()) {
                self.cleanup_failures
                    .push(format!("database `{id}` health removal: {error}"));
            }
        }
        self.lifecycle = HostLifecycle::Shutdown;
        if self.cleanup_failures.is_empty() {
            Ok(())
        } else {
            Err(HostError::ShutdownFailures(
                std::mem::take(&mut self.cleanup_failures).join("; "),
            ))
        }
    }

    /// Starts all services, serves HTTP, then shuts services down in reverse startup order.
    ///
    /// This consumes the host. Use [`Self::run_on_borrowed`] when cancellation must retain cleanup
    /// state in the caller.
    pub async fn run_on(mut self, address: SocketAddr) -> Result<(), HostError> {
        self.run_on_borrowed(address).await
    }

    /// Runs the host while retaining cleanup state if this future is cancelled.
    /// Call [`Self::shutdown`] after cancellation to finish reverse-order cleanup.
    pub async fn run_on_borrowed(&mut self, address: SocketAddr) -> Result<(), HostError> {
        self.run_on_with_bind_hook(address, |_| {}).await
    }

    pub(crate) async fn run_on_with_bind_hook(
        &mut self,
        address: SocketAddr,
        on_bound: impl FnOnce(&tokio::net::TcpListener),
    ) -> Result<(), HostError> {
        self.start_services_bounded().await?;
        let (result, deadline) = match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => {
                on_bound(&listener);
                let router = self.router.clone();
                #[cfg(feature = "request-debug")]
                let router = if self.development {
                    crate::diagnostics::attach(router, address, Arc::clone(&self.request_history))
                } else {
                    router
                };
                let health = Arc::clone(&self.health);
                let signal = async move {
                    shutdown_signal().await;
                    health.set_shutting_down(true);
                };
                serve_with_graceful_shutdown(listener, router, signal, self.shutdown_timeout).await
            }
            Err(error) => (Err(HostError::Server(error)), None),
        };
        let stop_result = self
            .shutdown_until(deadline.unwrap_or_else(|| Instant::now() + self.shutdown_timeout))
            .await;
        match (result, stop_result) {
            (Err(server), Err(cleanup)) => Err(HostError::ServerCleanup {
                server: server.to_string(),
                cleanup: cleanup.to_string(),
            }),
            (Err(server), Ok(())) => Err(server),
            (Ok(()), Err(cleanup)) => Err(cleanup),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
}
