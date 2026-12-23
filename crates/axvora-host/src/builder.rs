use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use axum::Router;
#[cfg(feature = "service-http")]
use axvora_communication::{BearerToken, HttpServiceEndpoint, HttpServiceTransport};
#[cfg(feature = "service-communication")]
use axvora_communication::{
    InProcessServiceTransportBuilder, SERVICE_CLIENT_CAPABILITY, ServiceCall, ServiceClient,
};
use axvora_core::{Service, ServiceDatabaseDependency};
use axvora_db::{
    DatabaseCatalog, DatabaseConfig, DatabaseError, DatabaseId, DatabaseProvider, ProviderRegistry,
};
use axvora_observability::HealthRegistry;
#[cfg(feature = "request-debug")]
use axvora_observability::RequestHistory;
#[cfg(feature = "service-communication")]
use serde::{Serialize, de::DeserializeOwned};
#[cfg(feature = "service-communication")]
use std::future::Future;

#[cfg(feature = "security")]
use crate::SecurityLayer;
#[cfg(feature = "csrf")]
use crate::{CsrfConfig, csrf_middleware};
use crate::{
    HttpMetrics,
    application::{Axvora, HostLifecycle},
    configuration::{ApplicationConfig, ConfigurationError, ServiceSettings},
    error::HostError,
    http::compose_router,
    service_graph::{referenced_database_ids, validate, validate_database_dependencies},
};
#[cfg(feature = "session")]
use crate::{SessionManager, session_middleware};

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_STARTUP_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

pub trait HttpService: Service {
    fn router(&self) -> Router;
}

pub(crate) struct RegisteredService {
    pub(crate) service: Box<dyn Service>,
    pub(crate) router: Router,
}

#[derive(Default)]
pub struct AxvoraBuilder {
    services: Vec<RegisteredService>,
    capabilities: BTreeSet<String>,
    #[cfg(feature = "request-debug")]
    development: bool,
    #[cfg(feature = "request-debug")]
    request_history: Arc<RequestHistory>,
    application_name: String,
    databases: BTreeMap<DatabaseId, DatabaseConfig>,
    database_providers: ProviderRegistry,
    database_connection_budget: Option<u64>,
    shutdown_timeout: Option<Duration>,
    startup_timeout: Option<Duration>,
    configured_services: Option<BTreeMap<String, ServiceSettings>>,
    #[cfg(feature = "csrf")]
    csrf: Option<CsrfConfig>,
    #[cfg(feature = "session")]
    session: Option<Arc<SessionManager>>,
    #[cfg(feature = "security")]
    security: Option<Arc<SecurityLayer>>,
    health: Arc<HealthRegistry>,
    http_metrics: Option<Arc<HttpMetrics>>,
    #[cfg(feature = "crypto")]
    crypto_policy: Option<axvora_crypto::CryptoPolicy>,
    #[cfg(feature = "service-communication")]
    service_client: Option<ServiceClient>,
    #[cfg(feature = "service-communication")]
    in_process_operations: Option<InProcessServiceTransportBuilder>,
}

impl AxvoraBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn application_name(mut self, name: impl Into<String>) -> Self {
        self.application_name = name.into();
        self
    }

    /// Shared health registry. Services report components before serving;
    /// `/health/ready` and `/health/live` aggregate them.
    pub fn health_registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.health)
    }

    /// Records completed HTTP responses in the supplied metrics registry.
    /// Metrics are opt-in and include host routes and middleware rejections.
    pub fn http_metrics(mut self, metrics: Arc<HttpMetrics>) -> Self {
        self.http_metrics = Some(metrics);
        self
    }

    /// Shared bounded request-inspection history. Development loopback
    /// hosts record redacted request summaries here (see
    /// `axvora_observability::RequestHistory`); production hosts never
    /// attach the diagnostics layer, so the buffer stays empty.
    #[cfg(feature = "request-debug")]
    pub fn request_history(&self) -> Arc<RequestHistory> {
        Arc::clone(&self.request_history)
    }

    /// Enables double-submit CSRF protection on the composed router.
    #[cfg(feature = "csrf")]
    pub fn csrf(mut self, config: CsrfConfig) -> Self {
        self.csrf = Some(config);
        self
    }

    /// Enables cookie-session loading on the composed router. Handlers share
    /// the same manager to create, rotate, and destroy sessions.
    #[cfg(feature = "session")]
    pub fn sessions(mut self, manager: Arc<SessionManager>) -> Self {
        self.session = Some(manager);
        self
    }

    /// Requires authentication and authorization for every registered HTTP
    /// service route. Health endpoints remain public for platform probes.
    ///
    /// When omitted, service routes retain their own authentication behavior.
    #[cfg(feature = "security")]
    pub fn security(mut self, layer: Arc<SecurityLayer>) -> Self {
        self.security = Some(layer);
        self
    }

    /// Applies application-level settings before registering services.
    ///
    /// The configuration is integrity-checked first: a configuration that was
    /// mutated after parsing is rejected before any of its settings are used.
    pub fn configuration(mut self, config: ApplicationConfig) -> Result<Self, HostError> {
        config.verify_integrity()?;
        if self.configured_services.is_some() {
            return Err(HostError::DuplicateApplicationConfiguration);
        }
        #[cfg(feature = "crypto")]
        if let Some(policy) = config.crypto {
            self = self.crypto_policy(policy)?;
        }
        #[cfg(feature = "request-debug")]
        {
            self.development = config.environment == "development";
        }
        self.application_name = config.name;
        self.configured_services = Some(config.services);
        for database in config.databases {
            self = self.register_database(database)?;
        }
        #[cfg(feature = "service-http")]
        if !config.remote_services.is_empty() {
            let mut transport = HttpServiceTransport::builder();
            for (service, settings) in config.remote_services {
                let service_name = service.to_string();
                let invalid = |field: &str, reason: String| {
                    HostError::Configuration(ConfigurationError::InvalidSetting {
                        setting: format!("remote_services.{service_name}.{field}"),
                        reason,
                    })
                };
                let token = BearerToken::new(settings.bearer_token())
                    .map_err(|error| invalid("token", error.to_string()))?;
                let endpoint = HttpServiceEndpoint::new(&settings.url, token)
                    .and_then(|endpoint| {
                        endpoint
                            .with_timeout(std::time::Duration::from_secs(settings.timeout_seconds))
                    })
                    .and_then(|endpoint| {
                        endpoint.with_body_limits(
                            settings.max_request_bytes,
                            settings.max_response_bytes,
                        )
                    })
                    .and_then(|endpoint| endpoint.with_max_in_flight(settings.max_in_flight))
                    .map_err(|error| invalid("url", error.to_string()))?;
                transport = transport
                    .endpoint(service, endpoint)
                    .map_err(|error| invalid("url", error.to_string()))?;
            }
            let transport = transport.build().map_err(|error| {
                HostError::Configuration(ConfigurationError::InvalidSetting {
                    setting: "remote_services".into(),
                    reason: error.to_string(),
                })
            })?;
            self = self.service_client(ServiceClient::new(transport));
        }
        #[cfg(not(feature = "service-http"))]
        if let Some(service) = config.remote_services.keys().next() {
            return Err(HostError::Configuration(
                ConfigurationError::InvalidSetting {
                    setting: format!("remote_services.{service}"),
                    reason: "enable the `service-http` feature to use configured HTTP endpoints"
                        .into(),
                },
            ));
        }
        Ok(self)
    }

    /// Validates and registers the application's crypto policy as a host capability.
    #[cfg(feature = "crypto")]
    pub fn crypto_policy(mut self, policy: axvora_crypto::CryptoPolicy) -> Result<Self, HostError> {
        policy.validate_now()?;
        self.capabilities.insert("crypto.policy".to_owned());
        self.crypto_policy = Some(policy);
        Ok(self)
    }

    pub fn provide(mut self, capability: impl Into<String>) -> Self {
        self.capabilities.insert(capability.into());
        self
    }

    /// Registers a typed service-call client for services declaring its capability.
    #[cfg(feature = "service-communication")]
    pub fn service_client(mut self, client: ServiceClient) -> Self {
        self.capabilities
            .insert(SERVICE_CLIENT_CAPABILITY.to_owned());
        self.service_client = Some(client);
        self
    }

    /// Registers a typed handler for a service call handled in this process.
    ///
    /// Local handlers take precedence over the configured `ServiceClient`;
    /// that client is used only when no local provider exists for the service.
    #[cfg(feature = "service-communication")]
    pub fn in_process_operation<C, H, F>(mut self, handler: H) -> Result<Self, HostError>
    where
        C: ServiceCall + DeserializeOwned + 'static,
        C::Response: Serialize,
        H: Fn(C) -> F + Send + Sync + 'static,
        F: Future<Output = C::Response> + Send + 'static,
    {
        let operations = self
            .in_process_operations
            .take()
            .unwrap_or_default()
            .operation::<C, H, F>(handler)?;
        self.in_process_operations = Some(operations);
        self.capabilities
            .insert(SERVICE_CLIENT_CAPABILITY.to_owned());
        Ok(self)
    }

    /// Registers one named database configuration. Duplicate names are rejected.
    pub fn register_database(mut self, config: DatabaseConfig) -> Result<Self, HostError> {
        config.validate()?;
        let id = config.id.clone();
        if self.databases.contains_key(&id) {
            return Err(DatabaseError::DuplicateDatabase(id).into());
        }
        self.databases.insert(id, config);
        Ok(self)
    }

    /// Registers an explicit provider at the application composition root.
    pub fn register_database_provider<P: DatabaseProvider + 'static>(
        mut self,
        provider: P,
    ) -> Result<Self, HostError> {
        self.database_providers.register(provider)?;
        Ok(self)
    }

    /// Sets the maximum total connections allowed across configured pools.
    pub fn database_connection_budget(mut self, maximum: u64) -> Self {
        self.database_connection_budget = Some(maximum);
        self
    }

    /// Sets the total graceful shutdown budget. The default is 30 seconds and values above
    /// 24 hours are capped at 24 hours.
    ///
    /// When [`Axvora::run_on`] receives an operating-system shutdown signal, at most half of
    /// this budget is spent draining HTTP requests; the remainder is reserved for cleanup.
    pub fn shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = Some(timeout.min(MAX_SHUTDOWN_TIMEOUT));
        self
    }

    /// Sets the total database and service startup budget. The default is 30 seconds; values above
    /// 24 hours are capped. After a timeout, the host uses its shutdown budget to clean up partial
    /// startup state.
    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = Some(timeout.min(MAX_STARTUP_TIMEOUT));
        self
    }

    pub fn register<S: Service + 'static>(mut self, service: S) -> Self {
        self.services.push(RegisteredService {
            service: Box::new(service),
            router: Router::new(),
        });
        self
    }

    pub fn register_http<S: HttpService + 'static>(mut self, service: S) -> Self {
        let router = service.router();
        self.services.push(RegisteredService {
            service: Box::new(service),
            router,
        });
        self
    }

    pub fn build(mut self) -> Result<Axvora, HostError> {
        #[cfg(feature = "csrf")]
        if let Some(config) = &self.csrf {
            config.validate().map_err(|reason| {
                HostError::Configuration(ConfigurationError::InvalidSetting {
                    setting: "csrf".to_owned(),
                    reason: reason.to_owned(),
                })
            })?;
        }
        #[cfg(feature = "service-communication")]
        if let Some(operations) = self.in_process_operations.take() {
            let local = operations.build()?;
            self.service_client = Some(match self.service_client.take() {
                Some(remote) => ServiceClient::with_fallback(local, remote),
                None => ServiceClient::new(local),
            });
        }
        let registered_ids = self
            .services
            .iter()
            .map(|service| service.service.descriptor().id.to_string())
            .collect::<BTreeSet<_>>();
        if let Some(services) = &self.configured_services
            && let Some(unknown) = services
                .keys()
                .find(|service| !registered_ids.contains(*service))
        {
            return Err(HostError::UnknownConfiguredService(unknown.clone()));
        }
        self.services.retain(|service| {
            self.configured_services
                .as_ref()
                .and_then(|configured| configured.get(service.service.descriptor().id.as_str()))
                .is_none_or(|settings| settings.enabled)
        });
        let mut descriptors = self
            .services
            .iter()
            .map(|service| service.service.descriptor())
            .collect::<Vec<_>>();
        if let Some(configured_services) = &self.configured_services {
            for descriptor in &mut descriptors {
                if let Some(settings) = configured_services.get(descriptor.id.as_str()) {
                    descriptor.databases.extend(
                        settings
                            .databases
                            .iter()
                            .cloned()
                            .map(ServiceDatabaseDependency::required),
                    );
                }
            }
        }
        let order = validate(&descriptors, &self.capabilities)?;
        #[cfg(feature = "service-communication")]
        if self.service_client.is_none()
            && let Some(service) = descriptors.iter().find(|descriptor| {
                descriptor
                    .required_capabilities
                    .iter()
                    .any(|capability| capability == SERVICE_CLIENT_CAPABILITY)
            })
        {
            return Err(HostError::MissingServiceClient {
                service: service.id.clone(),
            });
        }
        #[cfg(feature = "crypto")]
        if self.crypto_policy.is_none()
            && descriptors.iter().any(|descriptor| {
                descriptor
                    .required_capabilities
                    .iter()
                    .any(|capability| capability == "crypto.policy")
            })
        {
            return Err(HostError::MissingCryptoPolicy);
        }
        let database_catalog = DatabaseCatalog::new(self.databases.into_values())?;
        if let Some(maximum) = self.database_connection_budget {
            let referenced_databases = referenced_database_ids(&descriptors, &database_catalog)?;
            database_catalog.validate_connection_budget_for(&referenced_databases, maximum)?;
        }
        validate_database_dependencies(&descriptors, &database_catalog)?;
        let router = compose_router(
            &descriptors,
            &self.services,
            &order,
            Arc::clone(&self.health),
            #[cfg(feature = "security")]
            self.security.clone(),
        );
        #[cfg(feature = "session")]
        let router = match self.session {
            Some(manager) => router.layer(axum::middleware::from_fn_with_state(
                manager,
                session_middleware,
            )),
            None => router,
        };
        #[cfg(feature = "csrf")]
        let router = match self.csrf {
            Some(config) => router.layer(axum::middleware::from_fn_with_state(
                Arc::new(config),
                csrf_middleware,
            )),
            None => router,
        };
        let router = match self.http_metrics {
            Some(metrics) => router.layer(axum::middleware::from_fn_with_state(
                metrics,
                crate::http_metrics::record_http_metrics,
            )),
            None => router,
        };
        Ok(Axvora {
            health: self.health,
            services: self.services,
            descriptors,
            order,
            router,
            #[cfg(feature = "request-debug")]
            development: self.development,
            #[cfg(feature = "request-debug")]
            request_history: self.request_history,
            application_name: self.application_name,
            database_catalog,
            database_providers: self.database_providers,
            shutdown_timeout: self.shutdown_timeout.unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT),
            startup_timeout: self.startup_timeout.unwrap_or(DEFAULT_STARTUP_TIMEOUT),
            startup_databases: Vec::new(),
            startup_database_ids: Vec::new(),
            started: Vec::new(),
            cleanup_failures: Vec::new(),
            lifecycle: HostLifecycle::Ready,
            startup_operation: None,
            #[cfg(feature = "crypto")]
            crypto_policy: self.crypto_policy,
            #[cfg(feature = "service-communication")]
            service_client: self.service_client,
        })
    }
}
