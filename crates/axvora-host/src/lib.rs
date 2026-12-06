//! Application composition, dependency validation, and service lifecycle management.

#[cfg(feature = "service-communication")]
use std::future::Future;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};

use axum::{Router, routing::get};
#[cfg(feature = "service-http")]
use axvora_communication::{BearerToken, HttpServiceEndpoint, HttpServiceTransport};
#[cfg(feature = "service-communication")]
use axvora_communication::{
    InProcessRegistrationError, InProcessServiceTransportBuilder, SERVICE_CLIENT_CAPABILITY,
    SERVICE_CLIENT_RESOURCE, ServiceCall, ServiceClient,
};
use axvora_core::{
    Service, ServiceContext, ServiceDatabaseDependency, ServiceDescriptor, ServiceId,
};
use axvora_db::{
    DatabaseCatalog, DatabaseConfig, DatabaseEngine, DatabaseError, DatabaseHandle, DatabaseId,
    DatabaseProvider, ProviderRegistry,
};
use axvora_observability::{HealthRegistry, HealthReport};
#[cfg(feature = "service-communication")]
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

#[cfg(feature = "ai-config")]
pub mod ai_config;
mod configuration;
#[cfg(any(feature = "csrf", feature = "session"))]
mod cookies;
#[cfg(feature = "csrf")]
mod csrf;
#[cfg(feature = "session")]
mod session;
#[cfg(feature = "csrf")]
pub use csrf::{CsrfConfig, SameSite, csrf_middleware};
#[cfg(feature = "session")]
pub use session::{
    CurrentSession, Session, SessionConfig, SessionManager, SessionSameSite, require_session,
    session_middleware, with_cookie,
};
#[cfg(feature = "security")]
pub mod security;

#[cfg(feature = "ai-config")]
pub use ai_config::{
    AiAgentSettings, AiBudgets, AiMcpSettings, AiMcpTransport, AiMemorySettings, AiModelSettings,
    AiPrivacySettings, AiProviderKind, AiProviderSettings, AiRetrievalSettings, AiRoutingSettings,
    AiSettings,
};
pub use configuration::{
    ApplicationConfig, ConfigurationError, ServiceEndpointSettings, ServiceSettings,
};
#[cfg(feature = "security")]
pub use security::{
    RequestAuthorizer, RequestContext, RequestInfo, SecurityError, SecurityLayer,
    security_middleware,
};

type HookError = Box<dyn std::error::Error + Send + Sync>;

/// Adds HTTP routes to a service without coupling the core service contract to Axum.
pub trait HttpService: Service {
    fn router(&self) -> Router;
}

struct RegisteredService {
    service: Box<dyn Service>,
    router: Router,
}

#[derive(Debug, Error)]
pub enum HostError {
    #[error("duplicate service identifier `{0}`")]
    DuplicateService(ServiceId),
    #[error("service `{service}` requires missing service `{dependency}`")]
    MissingService {
        service: ServiceId,
        dependency: ServiceId,
    },
    #[error("service `{service}` requires unavailable capability `{capability}`")]
    MissingCapability {
        service: ServiceId,
        capability: String,
    },
    #[cfg(feature = "service-communication")]
    #[error("service `{service}` requires a service-call client that was not configured")]
    MissingServiceClient { service: ServiceId },
    #[cfg(feature = "service-communication")]
    #[error(transparent)]
    InProcessRegistration(#[from] InProcessRegistrationError),
    #[error("service `{service}` requires missing database `{database}`")]
    MissingDatabase {
        service: ServiceId,
        database: String,
    },
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error(transparent)]
    Configuration(#[from] ConfigurationError),
    #[cfg(feature = "crypto")]
    #[error(transparent)]
    CryptoPolicy(#[from] axvora_crypto::PolicyError),
    #[cfg(feature = "crypto")]
    #[error(
        "a service requires `crypto.policy`, but the application did not configure a crypto policy"
    )]
    MissingCryptoPolicy,
    #[error("configuration references service `{0}`, but it was not registered")]
    UnknownConfiguredService(String),
    #[error("application configuration can only be applied once")]
    DuplicateApplicationConfiguration,
    #[error("startup dependency cycle: {0}")]
    DependencyCycle(String),
    #[error("HTTP route conflict for {method} {path}: `{first}` and `{second}`")]
    RouteConflict {
        method: String,
        path: String,
        first: ServiceId,
        second: ServiceId,
    },
    #[error("service `{service}` failed to start: {source}")]
    Start {
        service: ServiceId,
        #[source]
        source: HookError,
    },
    #[error("service `{service}` failed to start: {source}; cleanup also failed: {cleanup}")]
    StartCleanup {
        service: ServiceId,
        #[source]
        source: HookError,
        cleanup: String,
    },
    #[error("one or more services failed to shut down: {0}")]
    ShutdownFailures(String),
    #[error("HTTP serving failed: {server}; service shutdown also failed: {cleanup}")]
    ServerCleanup { server: String, cleanup: String },
    #[error("server failed: {0}")]
    Server(#[from] std::io::Error),
    #[error("session configuration is invalid: {0}")]
    Session(String),
}

#[derive(Default)]
pub struct AxvoraBuilder {
    services: Vec<RegisteredService>,
    capabilities: BTreeSet<String>,
    application_name: String,
    databases: BTreeMap<DatabaseId, DatabaseConfig>,
    database_providers: ProviderRegistry,
    database_connection_budget: Option<u64>,
    configured_services: Option<BTreeMap<String, ServiceSettings>>,
    #[cfg(feature = "csrf")]
    csrf: Option<CsrfConfig>,
    #[cfg(feature = "session")]
    session: Option<Arc<SessionManager>>,
    health: Arc<HealthRegistry>,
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

    /// Applies application-level settings before registering services.
    pub fn configuration(mut self, config: ApplicationConfig) -> Result<Self, HostError> {
        if self.configured_services.is_some() {
            return Err(HostError::DuplicateApplicationConfiguration);
        }
        #[cfg(feature = "crypto")]
        if let Some(policy) = config.crypto {
            self = self.crypto_policy(policy)?;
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
        Ok(Axvora {
            health: self.health,
            services: self.services,
            descriptors,
            order,
            router,
            application_name: self.application_name,
            database_catalog,
            database_providers: self.database_providers,
            #[cfg(feature = "crypto")]
            crypto_policy: self.crypto_policy,
            #[cfg(feature = "service-communication")]
            service_client: self.service_client,
        })
    }
}

pub struct Axvora {
    services: Vec<RegisteredService>,
    descriptors: Vec<ServiceDescriptor>,
    order: Vec<usize>,
    router: Router,
    health: Arc<HealthRegistry>,
    application_name: String,
    database_catalog: DatabaseCatalog,
    database_providers: ProviderRegistry,
    #[cfg(feature = "crypto")]
    crypto_policy: Option<axvora_crypto::CryptoPolicy>,
    #[cfg(feature = "service-communication")]
    service_client: Option<ServiceClient>,
}

impl Axvora {
    /// Starts a builder for a composed application.
    pub fn builder() -> AxvoraBuilder {
        AxvoraBuilder::new()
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

    /// Starts services and listens on `AXVORA_LISTEN_ADDR` or `127.0.0.1:3000`.
    pub async fn run(self) -> Result<(), HostError> {
        let address = std::env::var("AXVORA_LISTEN_ADDR")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 3000)));
        self.run_on(address).await
    }

    /// Starts services and returns their router for hosting inside another Axum server.
    pub async fn start(mut self) -> Result<RunningAxvora, HostError> {
        let mut databases = Vec::new();
        let database_ids = referenced_database_ids(&self.descriptors, &self.database_catalog)?;
        let mut database_handles = BTreeMap::new();
        for id in database_ids {
            let Some(config) = self.database_catalog.get(&id) else {
                continue;
            };
            match self.database_providers.connect(config).await {
                Ok(engine) => {
                    if let Err(error) = engine.health_check().await {
                        engine.shutdown().await;
                        shutdown_databases(&databases).await;
                        return Err(error.into());
                    }
                    database_handles.insert(id, engine.clone());
                    databases.push(engine);
                }
                Err(error) => {
                    shutdown_databases(&databases).await;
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
        let mut started = Vec::new();
        for index in &self.order {
            let service_id = self.descriptors[*index].id.clone();
            if let Err(source) = self.services[*index].service.start(&contexts[*index]).await {
                let mut attempted = started.clone();
                attempted.push(*index);
                if let Err(cleanup) = self.stop_started(&attempted).await {
                    shutdown_databases(&databases).await;
                    return Err(HostError::StartCleanup {
                        service: service_id,
                        source,
                        cleanup: cleanup.to_string(),
                    });
                }
                shutdown_databases(&databases).await;
                return Err(HostError::Start {
                    service: service_id,
                    source,
                });
            }
            started.push(*index);
        }
        Ok(RunningAxvora {
            services: self.services,
            descriptors: self.descriptors,
            started,
            router: self.router,
            databases,
        })
    }

    /// Starts all services, serves HTTP, then shuts services down in reverse startup order.
    pub async fn run_on(self, address: SocketAddr) -> Result<(), HostError> {
        let running = self.start().await?;
        let result = async {
            let listener = tokio::net::TcpListener::bind(address).await?;
            axum::serve(listener, running.router.clone())
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(HostError::Server)
        }
        .await;
        let stop_result = running.shutdown().await;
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

    async fn stop_started(&mut self, started: &[usize]) -> Result<(), HostError> {
        stop_services(&mut self.services, &self.descriptors, started).await
    }
}

/// A started host ready to be served by an embedded Axum application.
pub struct RunningAxvora {
    services: Vec<RegisteredService>,
    descriptors: Vec<ServiceDescriptor>,
    started: Vec<usize>,
    router: Router,
    databases: Vec<Arc<dyn DatabaseEngine>>,
}

impl RunningAxvora {
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Stops services in reverse startup order.
    pub async fn shutdown(self) -> Result<(), HostError> {
        let mut services = self.services;
        let service_result = stop_services(&mut services, &self.descriptors, &self.started).await;
        shutdown_databases(&self.databases).await;
        service_result
    }
}

async fn shutdown_databases(databases: &[Arc<dyn DatabaseEngine>]) {
    for database in databases.iter().rev() {
        database.shutdown().await;
    }
}

fn validate_database_dependencies(
    descriptors: &[ServiceDescriptor],
    catalog: &DatabaseCatalog,
) -> Result<(), HostError> {
    for descriptor in descriptors {
        for dependency in &descriptor.databases {
            let id = DatabaseId::new(dependency.database.clone())?;
            if catalog.get(&id).is_none() && !dependency.optional {
                return Err(HostError::MissingDatabase {
                    service: descriptor.id.clone(),
                    database: dependency.database.clone(),
                });
            }
        }
    }
    Ok(())
}

fn referenced_database_ids(
    descriptors: &[ServiceDescriptor],
    catalog: &DatabaseCatalog,
) -> Result<BTreeSet<DatabaseId>, HostError> {
    descriptors
        .iter()
        .flat_map(|descriptor| {
            descriptor
                .databases
                .iter()
                .map(move |dependency| (descriptor, dependency))
        })
        .filter_map(
            |(descriptor, dependency)| match DatabaseId::new(dependency.database.clone()) {
                Ok(id) if catalog.get(&id).is_some() => Some(Ok(id)),
                Ok(_) if dependency.optional => None,
                Ok(_) => Some(Err(HostError::MissingDatabase {
                    service: descriptor.id.clone(),
                    database: dependency.database.clone(),
                })),
                Err(error) => Some(Err(error.into())),
            },
        )
        .collect()
}

async fn stop_services(
    services: &mut [RegisteredService],
    descriptors: &[ServiceDescriptor],
    started: &[usize],
) -> Result<(), HostError> {
    let mut failures = Vec::new();
    for index in started.iter().rev() {
        if let Err(error) = services[*index].service.shutdown().await {
            failures.push(format!("{}: {error}", descriptors[*index].id));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(HostError::ShutdownFailures(failures.join("; ")))
    }
}

fn validate(
    descriptors: &[ServiceDescriptor],
    capabilities: &BTreeSet<String>,
) -> Result<Vec<usize>, HostError> {
    let mut by_id = BTreeMap::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        if by_id.insert(descriptor.id.clone(), index).is_some() {
            return Err(HostError::DuplicateService(descriptor.id.clone()));
        }
    }
    for descriptor in descriptors {
        for capability in &descriptor.required_capabilities {
            if !capabilities.contains(capability) {
                return Err(HostError::MissingCapability {
                    service: descriptor.id.clone(),
                    capability: capability.clone(),
                });
            }
        }
        for dependency in &descriptor.dependencies {
            if !by_id.contains_key(&dependency.service) && !dependency.optional {
                return Err(HostError::MissingService {
                    service: descriptor.id.clone(),
                    dependency: dependency.service.clone(),
                });
            }
        }
    }
    validate_routes(descriptors)?;

    let mut remaining = descriptors
        .iter()
        .map(|d| {
            d.dependencies
                .iter()
                .filter(|dep| by_id.contains_key(&dep.service))
                .count()
        })
        .collect::<Vec<_>>();
    let mut dependents = vec![Vec::new(); descriptors.len()];
    for (index, descriptor) in descriptors.iter().enumerate() {
        for dependency in &descriptor.dependencies {
            if let Some(dep_index) = by_id.get(&dependency.service) {
                dependents[*dep_index].push(index);
            }
        }
    }
    let mut ready = (0..descriptors.len())
        .filter(|index| remaining[*index] == 0)
        .collect::<BTreeSet<_>>();
    let mut order = Vec::with_capacity(descriptors.len());
    while let Some(index) = ready.pop_first() {
        order.push(index);
        for dependent in &dependents[index] {
            remaining[*dependent] -= 1;
            if remaining[*dependent] == 0 {
                ready.insert(*dependent);
            }
        }
    }
    if order.len() != descriptors.len() {
        let cycle = find_cycle_path(&remaining, &dependents)
            .map(|path| {
                path.into_iter()
                    .map(|index| descriptors[index].id.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            })
            .unwrap_or_else(|| "cycle path unavailable".to_owned());
        return Err(HostError::DependencyCycle(cycle));
    }
    Ok(order)
}

fn find_cycle_path(remaining: &[usize], dependents: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut states = vec![0_u8; remaining.len()];
    let mut path = Vec::new();
    let mut stack = Vec::<(usize, usize)>::new();

    for start in 0..remaining.len() {
        if remaining[start] == 0 || states[start] != 0 {
            continue;
        }
        states[start] = 1;
        path.push(start);
        stack.push((start, 0));

        while let Some((node, next_neighbor)) = stack.last_mut() {
            let node = *node;
            while *next_neighbor < dependents[node].len()
                && remaining[dependents[node][*next_neighbor]] == 0
            {
                *next_neighbor += 1;
            }
            if *next_neighbor == dependents[node].len() {
                states[node] = 2;
                stack.pop();
                path.pop();
                continue;
            }

            let neighbor = dependents[node][*next_neighbor];
            *next_neighbor += 1;
            match states[neighbor] {
                0 => {
                    states[neighbor] = 1;
                    path.push(neighbor);
                    stack.push((neighbor, 0));
                }
                1 => {
                    let position = path.iter().position(|index| *index == neighbor)?;
                    let mut cycle = path[position..].to_vec();
                    cycle.push(neighbor);
                    return Some(cycle);
                }
                _ => {}
            }
        }
    }
    None
}

/// Validates service metadata and returns identifiers in dependency startup order.
pub fn validate_service_graph(
    descriptors: &[ServiceDescriptor],
    capabilities: &BTreeSet<String>,
) -> Result<Vec<ServiceId>, HostError> {
    validate(descriptors, capabilities).map(|indices| {
        indices
            .into_iter()
            .map(|index| descriptors[index].id.clone())
            .collect()
    })
}

fn validate_routes(descriptors: &[ServiceDescriptor]) -> Result<(), HostError> {
    let mut routes = BTreeMap::<(String, String), ServiceId>::new();
    for descriptor in descriptors {
        for route in &descriptor.routes {
            let key = (route.method.to_ascii_uppercase(), route.path.clone());
            if let Some(first) = routes.get(&key) {
                return Err(HostError::RouteConflict {
                    method: key.0,
                    path: key.1,
                    first: first.clone(),
                    second: descriptor.id.clone(),
                });
            }
            routes.insert(key, descriptor.id.clone());
        }
    }
    Ok(())
}

fn compose_router(
    _descriptors: &[ServiceDescriptor],
    services: &[RegisteredService],
    order: &[usize],
    health: Arc<HealthRegistry>,
) -> Router {
    let mut router = health_router(health);
    for index in order {
        router = router.merge(services[*index].router.clone());
    }
    router
}

/// Liveness and readiness endpoints backed by the shared registry.
///
/// Readiness returns 503 when a required component is unhealthy, so a load
/// balancer stops sending traffic. Liveness stays 200 unless a component that
/// is explicitly scoped to liveness fails, which avoids restart loops caused by
/// unavailable optional dependencies.
fn health_router(health: Arc<HealthRegistry>) -> Router {
    let live = Arc::clone(&health);
    let ready = Arc::clone(&health);
    Router::new()
        .route(
            "/health/live",
            get(move || {
                let health = Arc::clone(&live);
                async move { render_health(health.liveness(), "liveness") }
            }),
        )
        .route(
            "/health/ready",
            get(move || {
                let health = Arc::clone(&ready);
                async move { render_health(health.readiness(), "readiness") }
            }),
        )
}

fn render_health(
    report: Result<HealthReport, axvora_observability::ObservabilityError>,
    kind: &str,
) -> (axum::http::StatusCode, String) {
    match report {
        Ok(report) => {
            let mut body = format!("{kind}: {:?}\n", report.status);
            for (name, (status, detail)) in &report.components {
                body.push_str(&format!("{name}: {status:?}"));
                if let Some(detail) = detail {
                    body.push_str(&format!(" ({detail})"));
                }
                body.push('\n');
            }
            (
                axum::http::StatusCode::from_u16(report.http_status())
                    .unwrap_or(axum::http::StatusCode::SERVICE_UNAVAILABLE),
                body,
            )
        }
        Err(_) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            format!("{kind}: unavailable\n"),
        ),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::{http::StatusCode, routing::get};
    use axvora_core::{RouteContract, ServiceDatabaseDependency, ServiceDependency};
    use axvora_db::{
        DatabaseCapabilities, DatabaseConfig, DatabaseEngine, DatabaseError, DatabaseFamily,
        DatabaseId, DatabaseProvider,
    };
    #[cfg(feature = "service-communication")]
    use serde::{Deserialize, Serialize};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    struct TestService {
        descriptor: ServiceDescriptor,
    }

    #[async_trait]
    impl Service for TestService {
        fn descriptor(&self) -> ServiceDescriptor {
            self.descriptor.clone()
        }
    }

    impl HttpService for TestService {
        fn router(&self) -> Router {
            let path = format!("/test/{}", self.descriptor.id);
            Router::new().route(&path, get(|| async { StatusCode::OK }))
        }
    }

    struct MockEngine {
        shutdowns: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl DatabaseEngine for MockEngine {
        fn provider_id(&self) -> &'static str {
            "mock"
        }

        fn capabilities(&self) -> DatabaseCapabilities {
            DatabaseCapabilities::new(DatabaseFamily::KeyValue)
        }

        fn native_handle(&self) -> &dyn std::any::Any {
            self
        }

        async fn health_check(&self) -> Result<(), DatabaseError> {
            Ok(())
        }

        async fn shutdown(&self) {
            self.shutdowns.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct MockProvider {
        connects: Arc<AtomicUsize>,
        shutdowns: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl DatabaseProvider for MockProvider {
        fn id(&self) -> &'static str {
            "mock"
        }

        fn capabilities(&self) -> DatabaseCapabilities {
            DatabaseCapabilities::new(DatabaseFamily::KeyValue)
        }

        async fn connect(
            &self,
            _config: &DatabaseConfig,
        ) -> Result<Arc<dyn DatabaseEngine>, DatabaseError> {
            self.connects.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(MockEngine {
                shutdowns: self.shutdowns.clone(),
            }))
        }
    }

    struct DatabaseAwareService {
        descriptor: ServiceDescriptor,
        received_database: Arc<AtomicBool>,
    }

    #[cfg(feature = "service-communication")]
    struct CommunicationAwareService {
        descriptor: ServiceDescriptor,
        received_client: Arc<AtomicBool>,
    }

    #[cfg(feature = "service-communication")]
    struct MockServiceTransport;

    #[cfg(feature = "service-communication")]
    #[derive(Deserialize, Serialize)]
    struct LocalEchoCall {
        value: String,
    }

    #[cfg(feature = "service-communication")]
    impl axvora_communication::ServiceCall for LocalEchoCall {
        type Response = String;

        const SERVICE_ID: &'static str = "local-echo";
        const PATH: &'static str = "v1/echo";
    }

    #[cfg(feature = "service-communication")]
    #[derive(Deserialize, Serialize)]
    struct RemoteEchoCall;

    #[cfg(feature = "service-communication")]
    impl axvora_communication::ServiceCall for RemoteEchoCall {
        type Response = String;

        const SERVICE_ID: &'static str = "remote-echo";
        const PATH: &'static str = "v1/echo";
    }

    #[cfg(feature = "service-communication")]
    #[derive(Deserialize, Serialize)]
    struct MissingLocalOperation {
        value: String,
    }

    #[cfg(feature = "service-communication")]
    impl axvora_communication::ServiceCall for MissingLocalOperation {
        type Response = String;

        const SERVICE_ID: &'static str = "local-echo";
        const PATH: &'static str = "v1/missing";
    }

    #[cfg(feature = "service-communication")]
    struct RemoteFallbackTransport(Arc<AtomicUsize>);

    #[cfg(feature = "service-communication")]
    #[async_trait]
    impl axvora_communication::ServiceTransport for RemoteFallbackTransport {
        async fn send(
            &self,
            service: &ServiceId,
            path: &str,
            _request: Vec<u8>,
        ) -> Result<Vec<u8>, axvora_communication::TransportError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            if service.as_str() != "remote-echo" || path != "v1/echo" {
                return Err(axvora_communication::TransportError::Unavailable {
                    service: service.clone(),
                });
            }
            Ok(br#""remote""#.to_vec())
        }
    }

    #[cfg(feature = "service-communication")]
    #[async_trait]
    impl axvora_communication::ServiceTransport for MockServiceTransport {
        async fn send(
            &self,
            _service: &ServiceId,
            _path: &str,
            _request: Vec<u8>,
        ) -> Result<Vec<u8>, axvora_communication::TransportError> {
            Ok(b"{}".to_vec())
        }
    }

    #[cfg(feature = "service-communication")]
    #[async_trait]
    impl Service for CommunicationAwareService {
        fn descriptor(&self) -> ServiceDescriptor {
            self.descriptor.clone()
        }

        async fn start(
            &mut self,
            context: &ServiceContext,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let client = context
                .resource::<axvora_communication::ServiceClient>(
                    axvora_communication::SERVICE_CLIENT_RESOURCE,
                )
                .ok_or("service client was not injected")?;
            let _ = client;
            self.received_client.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[cfg(feature = "crypto")]
    struct CryptoAwareService {
        descriptor: ServiceDescriptor,
        received_policy: Arc<AtomicBool>,
    }

    #[cfg(feature = "crypto")]
    #[async_trait]
    impl Service for CryptoAwareService {
        fn descriptor(&self) -> ServiceDescriptor {
            self.descriptor.clone()
        }

        async fn start(
            &mut self,
            context: &ServiceContext,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let policy = context
                .resource::<axvora_crypto::CryptoPolicy>("crypto.policy")
                .ok_or("crypto policy was not injected")?;
            if policy.version.as_str() != "test-policy" {
                return Err("unexpected crypto policy version".into());
            }
            self.received_policy.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[async_trait]
    impl Service for DatabaseAwareService {
        fn descriptor(&self) -> ServiceDescriptor {
            self.descriptor.clone()
        }

        async fn start(
            &mut self,
            context: &ServiceContext,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let handle = context
                .resource::<axvora_db::DatabaseHandle>("users")
                .ok_or("users database was not injected")?;
            if handle.engine().provider_id() != "mock" {
                return Err("unexpected database provider".into());
            }
            if context
                .resource::<axvora_db::DatabaseHandle>("orders")
                .is_some()
            {
                return Err("undeclared database leaked into service context".into());
            }
            self.received_database.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    struct HookService {
        descriptor: ServiceDescriptor,
        events: Arc<Mutex<Vec<String>>>,
        fail_start: bool,
        fail_shutdown: bool,
    }

    #[async_trait]
    impl Service for HookService {
        fn descriptor(&self) -> ServiceDescriptor {
            self.descriptor.clone()
        }

        async fn start(
            &mut self,
            _context: &ServiceContext,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.events
                .lock()
                .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
                .push(format!("start:{}", self.descriptor.id));
            if self.fail_start {
                return Err(std::io::Error::other("expected test start error").into());
            }
            Ok(())
        }

        async fn shutdown(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.events
                .lock()
                .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
                .push(format!("stop:{}", self.descriptor.id));
            if self.fail_shutdown {
                return Err(std::io::Error::other("expected test shutdown error").into());
            }
            Ok(())
        }
    }

    fn service(id: &str) -> TestService {
        TestService {
            descriptor: ServiceDescriptor::new(valid_id(id), "0.1.0"),
        }
    }

    #[cfg(feature = "crypto")]
    fn test_crypto_policy() -> axvora_crypto::CryptoPolicy {
        use axvora_crypto::{
            AuthenticationPolicy, CryptoPolicy, KeyExchangeGroup, PolicyVersion, SecurityProfile,
            SignaturePolicy, StoragePolicy, TlsVersion, TransportPolicy,
        };

        CryptoPolicy {
            version: PolicyVersion::new("test-policy")
                .unwrap_or_else(|error| panic!("valid test policy version: {error}")),
            profile: SecurityProfile::PostQuantumRequired,
            transport: TransportPolicy {
                minimum_version: TlsVersion::Tls13,
                allowed_key_exchange_groups: BTreeSet::from([KeyExchangeGroup::X25519MlKem768]),
                require_hybrid_key_exchange: true,
                allow_session_resumption: false,
                allow_early_data: false,
            },
            authentication: AuthenticationPolicy::default(),
            signatures: SignaturePolicy::default(),
            storage: StoragePolicy::default(),
            exceptions: Vec::new(),
        }
    }

    #[cfg(feature = "crypto")]
    #[tokio::test]
    async fn crypto_policy_is_validated_and_injected_only_for_declared_services() {
        let received_policy = Arc::new(AtomicBool::new(false));
        let mut descriptor = ServiceDescriptor::new(valid_id("secure-service"), "0.1.0");
        descriptor
            .required_capabilities
            .push("crypto.policy".to_owned());
        let service = CryptoAwareService {
            descriptor,
            received_policy: received_policy.clone(),
        };
        let app = AxvoraBuilder::new()
            .crypto_policy(test_crypto_policy())
            .unwrap_or_else(|error| panic!("valid crypto policy should register: {error}"))
            .register(service)
            .build()
            .unwrap_or_else(|error| panic!("declared crypto policy should compose: {error}"));
        let running = app
            .start()
            .await
            .unwrap_or_else(|error| panic!("service with crypto policy should start: {error}"));

        assert!(received_policy.load(Ordering::Relaxed));
        running
            .shutdown()
            .await
            .unwrap_or_else(|error| panic!("service should stop: {error}"));
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn required_crypto_policy_cannot_be_faked_by_a_capability_name() {
        let mut descriptor = ServiceDescriptor::new(valid_id("secure-service"), "0.1.0");
        descriptor
            .required_capabilities
            .push("crypto.policy".to_owned());
        let result = AxvoraBuilder::new()
            .provide("crypto.policy")
            .register(CryptoAwareService {
                descriptor,
                received_policy: Arc::new(AtomicBool::new(false)),
            })
            .build();

        assert!(matches!(result, Err(HostError::MissingCryptoPolicy)));
    }

    fn valid_id(value: &str) -> ServiceId {
        ServiceId::new(value)
            .unwrap_or_else(|error| panic!("test service id must be valid: {error}"))
    }

    #[test]
    fn starts_dependencies_before_dependents() {
        let mut dependent = service("orders");
        dependent
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let app = AxvoraBuilder::new()
            .register_http(dependent)
            .register_http(service("users"))
            .build()
            .unwrap_or_else(|error| panic!("test services should compose: {error}"));
        assert_eq!(app.order, [1, 0]);
    }

    #[test]
    fn reports_missing_required_services() {
        let mut dependent = service("orders");
        dependent
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let result = AxvoraBuilder::new().register_http(dependent).build();
        assert!(matches!(result, Err(HostError::MissingService { .. })));
    }

    #[test]
    fn reports_duplicate_service_identifiers() {
        let result = AxvoraBuilder::new()
            .register(service("users"))
            .register(service("users"))
            .build();
        assert!(matches!(result, Err(HostError::DuplicateService(_))));
    }

    #[test]
    fn reports_missing_required_capabilities() {
        let mut dependent = service("orders");
        dependent
            .descriptor
            .required_capabilities
            .push("payments.provider".to_owned());
        let result = AxvoraBuilder::new().register(dependent).build();
        assert!(matches!(result, Err(HostError::MissingCapability { .. })));
    }

    #[cfg(feature = "service-communication")]
    #[test]
    fn required_service_client_capability_requires_a_configured_provider() {
        let mut service = service("orders");
        service
            .descriptor
            .required_capabilities
            .push(SERVICE_CLIENT_CAPABILITY.to_owned());
        assert!(matches!(
            AxvoraBuilder::new()
                .provide(SERVICE_CLIENT_CAPABILITY)
                .register(service)
                .build(),
            Err(HostError::MissingServiceClient { .. })
        ));
    }

    #[cfg(feature = "service-communication")]
    #[tokio::test]
    async fn injects_service_client_only_for_declared_capability() {
        let received_client = Arc::new(AtomicBool::new(false));
        let mut descriptor = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
        descriptor
            .required_capabilities
            .push(SERVICE_CLIENT_CAPABILITY.to_owned());
        let service = CommunicationAwareService {
            descriptor,
            received_client: received_client.clone(),
        };
        let app = AxvoraBuilder::new()
            .service_client(axvora_communication::ServiceClient::new(
                MockServiceTransport,
            ))
            .register(service)
            .build()
            .unwrap_or_else(|error| panic!("service client should compose: {error}"));
        app.start()
            .await
            .unwrap_or_else(|error| panic!("service client should inject: {error}"))
            .shutdown()
            .await
            .unwrap_or_else(|error| panic!("service shutdown succeeds: {error}"));
        assert!(received_client.load(Ordering::Relaxed));
    }

    #[cfg(feature = "service-communication")]
    #[tokio::test]
    async fn dispatches_host_registered_in_process_operations() {
        let app = AxvoraBuilder::new()
            .in_process_operation::<LocalEchoCall, _, _>(|call| async move { call.value })
            .and_then(|builder| builder.build())
            .unwrap_or_else(|error| panic!("local operation should configure: {error}"));

        let response = app
            .service_client
            .as_ref()
            .unwrap_or_else(|| panic!("local operations provide the service client capability"))
            .call(&LocalEchoCall {
                value: "round-trip".into(),
            })
            .await
            .unwrap_or_else(|error| panic!("local operation should dispatch: {error}"));

        assert_eq!(response, "round-trip");
    }

    #[cfg(feature = "service-communication")]
    #[tokio::test]
    async fn composes_local_handlers_with_remote_fallback_without_hiding_local_errors() {
        let remote_calls = Arc::new(AtomicUsize::new(0));
        let app = AxvoraBuilder::new()
            .service_client(axvora_communication::ServiceClient::new(
                RemoteFallbackTransport(remote_calls.clone()),
            ))
            .in_process_operation::<LocalEchoCall, _, _>(|call| async move { call.value })
            .and_then(|builder| builder.build())
            .unwrap_or_else(|error| panic!("hybrid transports should compose: {error}"));
        let client = app
            .service_client
            .as_ref()
            .unwrap_or_else(|| panic!("hybrid transports provide the client"));

        let local = client
            .call(&LocalEchoCall {
                value: "local".into(),
            })
            .await
            .unwrap_or_else(|error| panic!("local handler should be selected: {error}"));
        assert_eq!(local, "local");

        let remote = client
            .call(&RemoteEchoCall)
            .await
            .unwrap_or_else(|error| panic!("remote fallback should be selected: {error}"));
        assert_eq!(remote, "remote");

        assert!(matches!(
            client
                .call(&MissingLocalOperation {
                    value: "must not fall through".into(),
                })
                .await,
            Err(axvora_communication::ServiceCallError::Transport(
                axvora_communication::TransportError::UnknownOperation { .. }
            ))
        ));
        assert_eq!(remote_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn reports_dependency_cycles() {
        let mut users = service("users");
        users
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("orders")));
        let mut orders = service("orders");
        orders
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let mut reports = service("reports");
        reports
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let result = AxvoraBuilder::new()
            .register_http(users)
            .register_http(orders)
            .register_http(reports)
            .build();
        let Err(HostError::DependencyCycle(cycle)) = result else {
            panic!("expected a dependency-cycle error");
        };
        let cycle_services = cycle.split(" -> ").collect::<Vec<_>>();
        assert_eq!(cycle_services.first(), cycle_services.last());
        assert!(!cycle_services.contains(&"reports"));
    }

    #[test]
    fn application_configuration_controls_active_services() {
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'commerce'\n[services.notifications]\nenabled = false\n[services.users]\ndatabases = ['users-db']\n[databases.users-db]\nurl = 'sqlite::memory:'\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid test configuration: {error}"));
        let app = AxvoraBuilder::new()
            .configuration(config)
            .unwrap_or_else(|error| panic!("configuration should apply: {error}"))
            .register(service("notifications"))
            .register(service("users"))
            .build()
            .unwrap_or_else(|error| panic!("configured services should compose: {error}"));

        assert_eq!(app.application_name, "commerce");
        assert_eq!(app.descriptors.len(), 1);
        assert_eq!(app.descriptors[0].id.as_str(), "users");
        assert_eq!(app.descriptors[0].databases.len(), 1);
        assert_eq!(app.descriptors[0].databases[0].database, "users-db");
    }

    #[test]
    fn application_configuration_rejects_unregistered_services() {
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'commerce'\n[services.orders]\nenabled = true\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid test configuration: {error}"));
        let result = AxvoraBuilder::new()
            .configuration(config)
            .and_then(|builder| builder.register(service("users")).build().map(|_| ()));

        assert!(
            matches!(result, Err(HostError::UnknownConfiguredService(name)) if name == "orders")
        );
    }

    #[test]
    fn application_configuration_cannot_be_applied_twice() {
        let parse_config = || {
            ApplicationConfig::parse_with_environment(
                "[application]\nname = 'commerce'\n",
                &BTreeMap::new(),
            )
            .unwrap_or_else(|error| panic!("valid test configuration: {error}"))
        };
        let result = AxvoraBuilder::new()
            .configuration(parse_config())
            .and_then(|builder| builder.configuration(parse_config()));

        assert!(matches!(
            result,
            Err(HostError::DuplicateApplicationConfiguration)
        ));
    }

    #[cfg(feature = "service-http")]
    #[test]
    fn application_configuration_builds_the_http_service_client() {
        let environment = BTreeMap::from([("ORDERS_TOKEN".into(), "test-token".into())]);
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'http://127.0.0.1:3001/'\ntoken = '${ORDERS_TOKEN}'\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid endpoint configuration: {error}"));
        let builder = AxvoraBuilder::new()
            .configuration(config)
            .unwrap_or_else(|error| panic!("HTTP service client should configure: {error}"));
        assert!(builder.service_client.is_some());
        assert!(builder.capabilities.contains(SERVICE_CLIENT_CAPABILITY));
    }

    #[cfg(not(feature = "service-http"))]
    #[test]
    fn remote_service_configuration_requires_the_http_feature() {
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = 'test-token'\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid endpoint configuration: {error}"));
        assert!(matches!(
            AxvoraBuilder::new().configuration(config),
            Err(HostError::Configuration(ConfigurationError::InvalidSetting { setting, .. })) if setting == "remote_services.orders"
        ));
    }

    #[test]
    fn reports_route_conflicts() {
        let mut users = service("users");
        users.descriptor.routes.push(RouteContract {
            method: "GET".into(),
            path: "/items".into(),
        });
        let mut orders = service("orders");
        orders.descriptor.routes.push(RouteContract {
            method: "get".into(),
            path: "/items".into(),
        });
        let result = AxvoraBuilder::new()
            .register_http(users)
            .register_http(orders)
            .build();
        assert!(matches!(
            result,
            Err(HostError::RouteConflict {
                method,
                path,
                first,
                second,
            }) if method == "GET"
                && path == "/items"
                && first.as_str() == "users"
                && second.as_str() == "orders"
        ));
    }

    #[tokio::test]
    async fn opens_only_referenced_databases_injects_scoped_handles_and_closes_them() {
        let connects = Arc::new(AtomicUsize::new(0));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let received_database = Arc::new(AtomicBool::new(false));
        let mut descriptor = ServiceDescriptor::new(valid_id("users-service"), "0.1.0");
        descriptor
            .databases
            .push(ServiceDatabaseDependency::required("users"));
        descriptor
            .databases
            .push(ServiceDatabaseDependency::optional("missing"));
        let mut users = DatabaseConfig::new(
            DatabaseId::new("users").unwrap_or_else(|error| panic!("valid test id: {error}")),
            "mock://users",
        )
        .unwrap_or_else(|error| panic!("valid test config: {error}"));
        users.driver = Some("mock".to_owned());
        let mut unused = DatabaseConfig::new(
            DatabaseId::new("orders").unwrap_or_else(|error| panic!("valid test id: {error}")),
            "mock://orders",
        )
        .unwrap_or_else(|error| panic!("valid test config: {error}"));
        unused.driver = Some("mock".to_owned());

        let app = AxvoraBuilder::new()
            .register_database_provider(MockProvider {
                connects: connects.clone(),
                shutdowns: shutdowns.clone(),
            })
            .unwrap_or_else(|error| panic!("provider should register: {error}"))
            .register_database(users)
            .unwrap_or_else(|error| panic!("database should register: {error}"))
            .register_database(unused)
            .unwrap_or_else(|error| panic!("database should register: {error}"))
            .register(DatabaseAwareService {
                descriptor,
                received_database: received_database.clone(),
            })
            .build()
            .unwrap_or_else(|error| panic!("application should build: {error}"));

        let running = app
            .start()
            .await
            .unwrap_or_else(|error| panic!("application should start: {error}"));
        assert!(received_database.load(Ordering::Relaxed));
        assert_eq!(connects.load(Ordering::Relaxed), 1);
        running
            .shutdown()
            .await
            .unwrap_or_else(|error| panic!("shutdown should succeed: {error}"));
        assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn allows_optional_dependencies_to_be_absent() {
        let mut orders = service("orders");
        orders
            .descriptor
            .dependencies
            .push(ServiceDependency::optional(valid_id("billing")));
        orders
            .descriptor
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let app = AxvoraBuilder::new()
            .register_http(orders)
            .register_http(service("users"))
            .build()
            .unwrap_or_else(|error| {
                panic!("optional absence must preserve required deps: {error}")
            });
        assert_eq!(app.order, [1, 0]);
    }

    #[tokio::test]
    async fn starts_and_stops_services_in_dependency_order() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
        orders
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let host = AxvoraBuilder::new()
            .register(HookService {
                descriptor: orders,
                events: events.clone(),
                fail_start: false,
                fail_shutdown: false,
            })
            .register(HookService {
                descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
                events: events.clone(),
                fail_start: false,
                fail_shutdown: false,
            })
            .build()
            .unwrap_or_else(|error| panic!("test services should compose: {error}"));

        let running = host
            .start()
            .await
            .unwrap_or_else(|error| panic!("test services should start: {error}"));
        running
            .shutdown()
            .await
            .unwrap_or_else(|error| panic!("test services should stop: {error}"));

        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
            ["start:users", "start:orders", "stop:orders", "stop:users"]
        );
    }

    #[tokio::test]
    async fn shutdown_continues_after_a_service_hook_fails() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
        orders
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let host = AxvoraBuilder::new()
            .register(HookService {
                descriptor: orders,
                events: events.clone(),
                fail_start: false,
                fail_shutdown: false,
            })
            .register(HookService {
                descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
                events: events.clone(),
                fail_start: false,
                fail_shutdown: true,
            })
            .build()
            .unwrap_or_else(|error| panic!("test services should compose: {error}"));
        let running = host
            .start()
            .await
            .unwrap_or_else(|error| panic!("test services should start: {error}"));

        let result = running.shutdown().await;

        assert!(matches!(result, Err(HostError::ShutdownFailures(_))));
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
            ["start:users", "start:orders", "stop:orders", "stop:users"]
        );
    }

    #[tokio::test]
    async fn failed_start_shuts_down_the_partial_service_and_prior_dependencies() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
        orders
            .dependencies
            .push(ServiceDependency::required(valid_id("users")));
        let host = AxvoraBuilder::new()
            .register(HookService {
                descriptor: orders,
                events: events.clone(),
                fail_start: true,
                fail_shutdown: false,
            })
            .register(HookService {
                descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
                events: events.clone(),
                fail_start: false,
                fail_shutdown: false,
            })
            .build()
            .unwrap_or_else(|error| panic!("test services should compose: {error}"));

        assert!(matches!(host.start().await, Err(HostError::Start { .. })));
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
            ["start:users", "start:orders", "stop:orders", "stop:users"]
        );
    }

    #[tokio::test]
    async fn health_endpoints_reflect_the_shared_registry() {
        use axum::body::Body;
        use axum::http::Request;
        use axvora_observability::{HealthScope, HealthStatus};
        use tower::ServiceExt as _;

        let builder = Axvora::builder();
        let health = builder.health_registry();
        let router = builder
            .build()
            .unwrap_or_else(|error| panic!("{error}"))
            .into_router();

        let live = router
            .clone()
            .oneshot(
                Request::get("/health/live")
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(live.status(), StatusCode::OK);

        let ready = router
            .clone()
            .oneshot(
                Request::get("/health/ready")
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(ready.status(), StatusCode::OK);

        health
            .report(
                "database",
                HealthStatus::Unhealthy,
                Some("connection refused".to_owned()),
                HealthScope::READINESS,
            )
            .unwrap_or_else(|error| panic!("{error}"));

        let ready = router
            .clone()
            .oneshot(
                Request::get("/health/ready")
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

        let live = router
            .oneshot(
                Request::get("/health/live")
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            live.status(),
            StatusCode::OK,
            "a readiness-only failure must not fail liveness"
        );
    }

    #[cfg(feature = "csrf")]
    #[tokio::test]
    async fn csrf_requires_a_matching_double_submit_token() {
        use axum::body::Body;
        use axum::http::Request;
        use axum::routing::post;
        use tower::ServiceExt as _;

        struct SubmitService;

        #[async_trait]
        impl Service for SubmitService {
            fn descriptor(&self) -> ServiceDescriptor {
                ServiceDescriptor::new(
                    ServiceId::new("submit").unwrap_or_else(|error| panic!("{error}")),
                    "0.1.0",
                )
            }
        }

        impl HttpService for SubmitService {
            fn router(&self) -> Router {
                Router::new().route("/submit", post(|| async { StatusCode::OK }))
            }
        }

        let config = CsrfConfig {
            secure: false,
            ..CsrfConfig::default()
        };
        let router = AxvoraBuilder::new()
            .register_http(SubmitService)
            .csrf(config)
            .build()
            .unwrap_or_else(|error| panic!("{error}"))
            .into_router();

        let request = |method: &str, token: Option<&str>, cookie: Option<&str>| {
            let mut builder = Request::builder().method(method).uri("/submit");
            if let Some(token) = token {
                builder = builder.header("x-csrf-token", token);
            }
            if let Some(cookie) = cookie {
                builder = builder.header("cookie", cookie);
            }
            builder
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}"))
        };

        // A safe request issues the cookie.
        let response = router
            .clone()
            .oneshot(
                Request::get("/health/live")
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let set_cookie = response
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| panic!("missing CSRF cookie"))
            .to_owned();
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Path=/"));
        let token = set_cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value.to_owned())
            .unwrap_or_else(|| panic!("missing token"));
        let cookie = format!("__Host-axvora-csrf={token}");

        // Missing header, wrong header, and missing cookie are all rejected.
        assert_eq!(
            router
                .clone()
                .oneshot(request("POST", None, Some(&cookie)))
                .await
                .unwrap_or_else(|error| panic!("{error}"))
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            router
                .clone()
                .oneshot(request("POST", Some("wrong"), Some(&cookie)))
                .await
                .unwrap_or_else(|error| panic!("{error}"))
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            router
                .clone()
                .oneshot(request("POST", Some(&token), None))
                .await
                .unwrap_or_else(|error| panic!("{error}"))
                .status(),
            StatusCode::FORBIDDEN
        );

        // A matching double-submit pair passes.
        assert_eq!(
            router
                .clone()
                .oneshot(request("POST", Some(&token), Some(&cookie)))
                .await
                .unwrap_or_else(|error| panic!("{error}"))
                .status(),
            StatusCode::OK
        );

        // An existing cookie is not replaced.
        let response = router
            .clone()
            .oneshot(
                Request::get("/health/live")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap_or_else(|error| panic!("{error}")),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(response.headers().get("set-cookie").is_none());

        // Explicitly exempt paths bypass validation.
        let exempt = AxvoraBuilder::new()
            .register_http(SubmitService)
            .csrf(
                CsrfConfig {
                    secure: false,
                    ..CsrfConfig::default()
                }
                .with_exempt_paths(["/submit"]),
            )
            .build()
            .unwrap_or_else(|error| panic!("{error}"))
            .into_router();
        assert_eq!(
            exempt
                .oneshot(request("POST", None, None))
                .await
                .unwrap_or_else(|error| panic!("{error}"))
                .status(),
            StatusCode::OK
        );
    }
}
