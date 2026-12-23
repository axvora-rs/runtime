use std::{collections::BTreeMap, fmt};

#[cfg(feature = "ai-config")]
use crate::ai_config::AiSettings;
use axvora_db::{DatabaseConfig, DatabaseTlsMode};
use serde::Deserialize;

#[allow(unused_imports)]
use super::defaults::*;
use super::integrity::ConfigIntegrity;

pub struct ApplicationConfig {
    pub name: String,
    pub environment: String,
    pub services: BTreeMap<String, ServiceSettings>,
    /// Validated endpoint settings for remote services, keyed by service ID.
    pub remote_services: BTreeMap<axvora_core::ServiceId, ServiceEndpointSettings>,
    pub databases: Vec<DatabaseConfig>,
    /// Strictly validated, non-secret AI activation settings.
    #[cfg(feature = "ai-config")]
    pub ai: AiSettings,
    #[cfg(feature = "crypto")]
    pub crypto: Option<axvora_crypto::CryptoPolicy>,
    /// Digest of the security-relevant fields, taken at load time.
    ///
    /// Kept private so it cannot be replaced after validation; verify with
    /// [`ApplicationConfig::verify_integrity`].
    pub(super) integrity: ConfigIntegrity,
}

/// A remote service endpoint resolved from application configuration.
pub struct ServiceEndpointSettings {
    /// HTTP or HTTPS base URL for this service.
    pub url: String,
    pub(super) bearer_token: String,
    /// Whole-call deadline, including time waiting for an in-flight slot.
    pub timeout_seconds: u64,
    /// Maximum serialized request size.
    pub max_request_bytes: usize,
    /// Maximum response size.
    pub max_response_bytes: usize,
    /// Maximum concurrent calls to this endpoint.
    pub max_in_flight: usize,
}

impl ServiceEndpointSettings {
    /// Returns the resolved credential for configuring an authenticated provider.
    pub fn bearer_token(&self) -> &str {
        &self.bearer_token
    }
}

impl fmt::Debug for ServiceEndpointSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceEndpointSettings")
            .field("url", &"[REDACTED]")
            .field("bearer_token", &"[redacted]")
            .field("timeout_seconds", &self.timeout_seconds)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_in_flight", &self.max_in_flight)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default)]
    pub databases: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawApplicationConfig {
    #[serde(default)]
    pub(super) application: ApplicationSettings,
    #[serde(default)]
    pub(super) services: BTreeMap<String, ServiceSettings>,
    #[serde(default)]
    pub(super) databases: BTreeMap<String, RawDatabaseConfig>,
    #[serde(default)]
    pub(super) remote_services: BTreeMap<String, RawServiceEndpointConfig>,
    #[cfg(feature = "crypto")]
    #[serde(default)]
    pub(super) crypto: Option<axvora_crypto::CryptoPolicy>,
    #[cfg(feature = "ai-config")]
    #[serde(default)]
    pub(super) ai: Option<AiSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawServiceEndpointConfig {
    pub(super) url: String,
    pub(super) token: String,
    #[serde(default = "default_service_timeout_seconds")]
    pub(super) timeout_seconds: u64,
    #[serde(default = "default_service_request_bytes")]
    pub(super) max_request_bytes: usize,
    #[serde(default = "default_service_response_bytes")]
    pub(super) max_response_bytes: usize,
    #[serde(default = "default_service_max_in_flight")]
    pub(super) max_in_flight: usize,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApplicationSettings {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default = "default_environment")]
    pub(super) environment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDatabaseConfig {
    pub(super) driver: Option<String>,
    pub(super) url: String,
    #[serde(default)]
    pub(super) tls_mode: DatabaseTlsMode,
    #[serde(default = "default_max_connections")]
    pub(super) max_connections: u32,
    #[serde(default = "default_acquire_timeout_seconds")]
    pub(super) acquire_timeout_seconds: u64,
}
