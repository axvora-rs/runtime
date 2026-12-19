use std::time::Duration;

use axvora_core::ServiceId;
use axvora_db::DatabaseError;
use thiserror::Error;

use crate::configuration::ConfigurationError;
#[cfg(feature = "service-communication")]
use axvora_communication::InProcessRegistrationError;

pub(crate) type HookError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Error)]
pub enum HostError {
    #[error("health registry operation failed: {0}")]
    Health(#[from] axvora_observability::ObservabilityError),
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
    #[error("startup operation `{operation}` exceeded {timeout:?}; cleanup: {cleanup}")]
    StartupTimeout {
        operation: String,
        timeout: Duration,
        cleanup: String,
    },
    #[error("database startup failed: {source}; cleanup also failed: {cleanup}")]
    DatabaseStartupCleanup {
        #[source]
        source: DatabaseError,
        cleanup: String,
    },
    #[error("startup was interrupted; call `shutdown` before retrying")]
    InterruptedStartup,
    #[error("services have already been started")]
    AlreadyStarted,
    #[error("host has already been shut down")]
    AlreadyShutdown,
    #[error("HTTP serving failed: {server}; service shutdown also failed: {cleanup}")]
    ServerCleanup { server: String, cleanup: String },
    #[error("server failed: {0}")]
    Server(#[from] std::io::Error),
    #[error("session operation failed: {0}")]
    Session(String),
    #[error("service `{0}` declares an invalid route contract: {1}")]
    InvalidRouteContract(String, String),
}
