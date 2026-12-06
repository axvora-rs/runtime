//! Application configuration loaded at the composition root.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[cfg(feature = "ai-config")]
use crate::ai_config::AiSettings;
use axvora_db::{DatabaseConfig, DatabaseId, DatabaseTlsMode};
use serde::Deserialize;

/// A parsed application configuration. Database URLs support `${NAME}`
/// references, resolved from the process environment while loading.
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
}

/// A remote service endpoint resolved from application configuration.
pub struct ServiceEndpointSettings {
    /// HTTP or HTTPS base URL for this service.
    pub url: String,
    bearer_token: String,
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
            .field("url", &self.url)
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
struct RawApplicationConfig {
    #[serde(default)]
    application: ApplicationSettings,
    #[serde(default)]
    services: BTreeMap<String, ServiceSettings>,
    #[serde(default)]
    databases: BTreeMap<String, RawDatabaseConfig>,
    #[serde(default)]
    remote_services: BTreeMap<String, RawServiceEndpointConfig>,
    #[cfg(feature = "crypto")]
    #[serde(default)]
    crypto: Option<axvora_crypto::CryptoPolicy>,
    #[cfg(feature = "ai-config")]
    #[serde(default)]
    ai: Option<AiSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServiceEndpointConfig {
    url: String,
    token: String,
    #[serde(default = "default_service_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default = "default_service_request_bytes")]
    max_request_bytes: usize,
    #[serde(default = "default_service_response_bytes")]
    max_response_bytes: usize,
    #[serde(default = "default_service_max_in_flight")]
    max_in_flight: usize,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationSettings {
    #[serde(default)]
    name: String,
    #[serde(default = "default_environment")]
    environment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDatabaseConfig {
    driver: Option<String>,
    url: String,
    #[serde(default)]
    tls_mode: DatabaseTlsMode,
    #[serde(default = "default_max_connections")]
    max_connections: u32,
    #[serde(default = "default_acquire_timeout_seconds")]
    acquire_timeout_seconds: u64,
}

impl ApplicationConfig {
    /// Parses TOML and resolves `${NAME}` references using the current process environment.
    pub fn parse(source: &str) -> Result<Self, ConfigurationError> {
        Self::parse_for_profile(source, None)
    }

    /// Parses TOML using the selected profile, or the configured environment when omitted.
    pub fn parse_for_profile(
        source: &str,
        profile: Option<&str>,
    ) -> Result<Self, ConfigurationError> {
        let environment = std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        Self::parse_with_environment_and_profile(source, &environment, profile)
    }

    /// Parses and validates only AI settings for a selected profile without resolving
    /// credentials or environment references from unrelated application sections.
    #[cfg(feature = "ai-config")]
    pub fn parse_ai_for_profile(
        source: &str,
        profile: Option<&str>,
    ) -> Result<AiSettings, ConfigurationError> {
        let environment = std::env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        Self::parse_ai_with_environment_and_profile(source, &environment, profile)
    }

    /// Parses AI settings against an explicit environment without resolving
    /// unrelated database or remote-service secrets.
    #[cfg(feature = "ai-config")]
    pub fn parse_ai_with_environment_and_profile(
        source: &str,
        environment: &BTreeMap<String, String>,
        profile: Option<&str>,
    ) -> Result<AiSettings, ConfigurationError> {
        let mut base: toml::Value = toml::from_str(source)
            .map_err(|error: toml::de::Error| invalid_toml(source, &error))?;
        let configured_environment = base
            .get("application")
            .and_then(|application| application.get("environment"))
            .and_then(toml::Value::as_str)
            .unwrap_or("development")
            .to_owned();
        let profiles = base
            .as_table_mut()
            .and_then(|root| root.remove("profiles"))
            .unwrap_or_else(|| toml::Value::Table(toml::map::Map::new()));
        let profiles = profiles
            .as_table()
            .ok_or_else(|| ConfigurationError::InvalidSetting {
                setting: "profiles".into(),
                reason: "must be a table of named profile overlays".into(),
            })?;
        let selected_profile = profile.unwrap_or(&configured_environment);
        if profile.is_some() && !profiles.contains_key(selected_profile) {
            return Err(ConfigurationError::MissingProfile {
                profile: selected_profile.to_owned(),
            });
        }

        for (name, overlay) in profiles {
            if name.trim().is_empty() {
                return Err(ConfigurationError::InvalidSetting {
                    setting: "profiles".into(),
                    reason: "profile names must not be empty".into(),
                });
            }
            let overlay_table =
                overlay
                    .as_table()
                    .ok_or_else(|| ConfigurationError::InvalidSetting {
                        setting: format!("profiles.{name}"),
                        reason: "must be a table".into(),
                    })?;
            if let Some(key) = overlay_table
                .keys()
                .find(|key| !profile_overlay_key_allowed(key))
            {
                return Err(ConfigurationError::InvalidSetting {
                    setting: format!("profiles.{name}.{key}"),
                    reason: "profile contains an unsupported overlay section".into(),
                });
            }
            let mut candidate = base.clone();
            merge_tables(&mut candidate, overlay.clone());
            let _: RawApplicationConfig =
                candidate
                    .try_into()
                    .map_err(|_| ConfigurationError::InvalidSetting {
                        setting: format!("profiles.{name}"),
                        reason: "contains invalid or unknown configuration fields".into(),
                    })?;
        }

        if let Some(overlay) = profiles.get(selected_profile) {
            merge_tables(&mut base, overlay.clone());
        }
        set_environment(&mut base, selected_profile)?;
        let raw: RawApplicationConfig =
            base.try_into()
                .map_err(|_| ConfigurationError::InvalidSetting {
                    setting: format!("profiles.{selected_profile}"),
                    reason: "contains invalid or unknown configuration fields".into(),
                })?;
        raw.ai.unwrap_or_default().validate(environment)
    }

    /// Parses TOML with an explicit environment map, useful for deterministic tools and tests.
    pub fn parse_with_environment(
        source: &str,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, ConfigurationError> {
        Self::parse_with_environment_and_profile(source, environment, None)
    }

    /// Parses TOML with an explicit environment map and optional profile override.
    pub fn parse_with_environment_and_profile(
        source: &str,
        environment: &BTreeMap<String, String>,
        profile: Option<&str>,
    ) -> Result<Self, ConfigurationError> {
        let parsed: toml::Value = toml::from_str(source)
            .map_err(|error: toml::de::Error| invalid_toml(source, &error))?;
        let mut base = parsed;
        let configured_environment = base
            .get("application")
            .and_then(|application| application.get("environment"))
            .and_then(toml::Value::as_str)
            .unwrap_or("development")
            .to_owned();
        let profiles = base
            .as_table_mut()
            .and_then(|root| root.remove("profiles"))
            .unwrap_or_else(|| toml::Value::Table(toml::map::Map::new()));
        let profiles = profiles
            .as_table()
            .ok_or_else(|| ConfigurationError::InvalidSetting {
                setting: "profiles".into(),
                reason: "must be a table of named profile overlays".into(),
            })?;
        let selected_profile = profile.unwrap_or(&configured_environment);
        if profile.is_some() && !profiles.contains_key(selected_profile) {
            return Err(ConfigurationError::MissingProfile {
                profile: selected_profile.to_owned(),
            });
        }

        for (name, overlay) in profiles {
            if name.trim().is_empty() {
                return Err(ConfigurationError::InvalidSetting {
                    setting: "profiles".into(),
                    reason: "profile names must not be empty".into(),
                });
            }
            let overlay_table =
                overlay
                    .as_table()
                    .ok_or_else(|| ConfigurationError::InvalidSetting {
                        setting: format!("profiles.{name}"),
                        reason: "must be a table".into(),
                    })?;
            if let Some(key) = overlay_table
                .keys()
                .find(|key| !profile_overlay_key_allowed(key))
            {
                return Err(ConfigurationError::InvalidSetting {
                    setting: format!("profiles.{name}.{key}"),
                        reason: "profile overlays may only configure services, databases, remote_services, and crypto"
                        .into(),
                });
            }
            let mut candidate = base.clone();
            merge_tables(&mut candidate, overlay.clone());
            let _: RawApplicationConfig =
                candidate
                    .try_into()
                    .map_err(|_| ConfigurationError::InvalidSetting {
                        setting: format!("profiles.{name}"),
                        reason: "contains invalid or unknown configuration fields".into(),
                    })?;
        }

        if let Some(overlay) = profiles.get(selected_profile) {
            merge_tables(&mut base, overlay.clone());
        }
        set_environment(&mut base, selected_profile)?;
        let raw: RawApplicationConfig =
            base.try_into()
                .map_err(|_| ConfigurationError::InvalidSetting {
                    setting: format!("profiles.{selected_profile}"),
                    reason: "contains invalid or unknown configuration fields".into(),
                })?;
        let name = raw.application.name;
        if name.trim().is_empty() {
            return Err(ConfigurationError::InvalidSetting {
                setting: "application.name".into(),
                reason: "must not be empty".into(),
            });
        }
        let environment_name = raw.application.environment;
        if environment_name.trim().is_empty() {
            return Err(ConfigurationError::InvalidSetting {
                setting: "application.environment".into(),
                reason: "must not be empty".into(),
            });
        }
        for service in raw.services.keys() {
            axvora_core::ServiceId::new(service.clone()).map_err(|error| {
                ConfigurationError::InvalidSetting {
                    setting: format!("services.{service}"),
                    reason: error.to_string(),
                }
            })?;
        }

        let mut remote_services = BTreeMap::new();
        for (name, raw_endpoint) in raw.remote_services {
            let id = axvora_core::ServiceId::new(name.clone()).map_err(|error| {
                ConfigurationError::InvalidSetting {
                    setting: format!("remote_services.{name}"),
                    reason: error.to_string(),
                }
            })?;
            if raw_endpoint.timeout_seconds == 0
                || raw_endpoint.max_request_bytes == 0
                || raw_endpoint.max_response_bytes == 0
                || raw_endpoint.max_in_flight == 0
            {
                return Err(ConfigurationError::InvalidSetting {
                    setting: format!("remote_services.{name}"),
                    reason: "timeout, body limits, and max_in_flight must be greater than zero"
                        .into(),
                });
            }
            let url = resolve_environment(
                &format!("remote_services.{name}.url"),
                &raw_endpoint.url,
                environment,
            )?;
            let bearer_token = resolve_environment(
                &format!("remote_services.{name}.token"),
                &raw_endpoint.token,
                environment,
            )?;
            if bearer_token.is_empty() {
                return Err(ConfigurationError::InvalidSetting {
                    setting: format!("remote_services.{name}.token"),
                    reason: "must resolve to a non-empty bearer token".into(),
                });
            }
            remote_services.insert(
                id,
                ServiceEndpointSettings {
                    url,
                    bearer_token,
                    timeout_seconds: raw_endpoint.timeout_seconds,
                    max_request_bytes: raw_endpoint.max_request_bytes,
                    max_response_bytes: raw_endpoint.max_response_bytes,
                    max_in_flight: raw_endpoint.max_in_flight,
                },
            );
        }

        let mut databases = Vec::with_capacity(raw.databases.len());
        let configured_database_ids = raw.databases.keys().cloned().collect::<BTreeSet<_>>();
        for (name, raw_database) in raw.databases {
            let setting = format!("databases.{name}.url");
            let url = resolve_environment(&setting, &raw_database.url, environment)?;
            let id = DatabaseId::new(name.clone()).map_err(|error| {
                ConfigurationError::InvalidSetting {
                    setting: format!("databases.{name}"),
                    reason: error.to_string(),
                }
            })?;
            let mut config = DatabaseConfig::new(id, url).map_err(|error| {
                ConfigurationError::InvalidSetting {
                    setting: setting.clone(),
                    reason: error.to_string(),
                }
            })?;
            config.driver = raw_database.driver;
            config.tls_mode = raw_database.tls_mode;
            config.max_connections = raw_database.max_connections;
            config.acquire_timeout_seconds = raw_database.acquire_timeout_seconds;
            config
                .validate()
                .map_err(|error| ConfigurationError::InvalidSetting {
                    setting: format!("databases.{name}"),
                    reason: error.to_string(),
                })?;
            databases.push(config);
        }

        for (service, settings) in &raw.services {
            let mut configured_references = BTreeSet::new();
            for database in &settings.databases {
                DatabaseId::new(database.clone()).map_err(|error| {
                    ConfigurationError::InvalidSetting {
                        setting: format!("services.{service}.databases"),
                        reason: error.to_string(),
                    }
                })?;
                if !configured_references.insert(database) {
                    return Err(ConfigurationError::InvalidSetting {
                        setting: format!("services.{service}.databases"),
                        reason: format!("database `{database}` is listed more than once"),
                    });
                }
                if settings.enabled && !configured_database_ids.contains(database) {
                    return Err(ConfigurationError::InvalidSetting {
                        setting: format!("services.{service}.databases"),
                        reason: format!("references unconfigured database `{database}`"),
                    });
                }
            }
        }

        #[cfg(feature = "crypto")]
        if let Some(policy) = &raw.crypto {
            policy
                .validate_now()
                .map_err(|error| ConfigurationError::InvalidSetting {
                    setting: "crypto".into(),
                    reason: error.to_string(),
                })?;
        }

        #[cfg(feature = "ai-config")]
        let ai = raw.ai.unwrap_or_default().validate(environment)?;

        Ok(Self {
            name,
            environment: environment_name,
            services: raw.services,
            remote_services,
            databases,
            #[cfg(feature = "ai-config")]
            ai,
            #[cfg(feature = "crypto")]
            crypto: raw.crypto,
        })
    }
}

fn profile_overlay_key_allowed(key: &str) -> bool {
    matches!(key, "services" | "databases" | "remote_services" | "crypto")
        || (cfg!(feature = "ai-config") && key == "ai")
}

fn invalid_toml(source: &str, error: &toml::de::Error) -> ConfigurationError {
    let offset = error
        .span()
        .map(|span| span.start.min(source.len()))
        .unwrap_or(0);
    let prefix = &source[..offset];
    ConfigurationError::InvalidToml {
        line: prefix.bytes().filter(|byte| *byte == b'\n').count() + 1,
        column: prefix.rsplit('\n').next().map_or(1, |line| line.len() + 1),
    }
}

fn set_environment(config: &mut toml::Value, environment: &str) -> Result<(), ConfigurationError> {
    let root = config
        .as_table_mut()
        .ok_or_else(|| ConfigurationError::InvalidSetting {
            setting: "application".into(),
            reason: "must be a table".into(),
        })?;
    let application = root
        .entry("application")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let application =
        application
            .as_table_mut()
            .ok_or_else(|| ConfigurationError::InvalidSetting {
                setting: "application".into(),
                reason: "must be a table".into(),
            })?;
    application.insert(
        "environment".into(),
        toml::Value::String(environment.to_owned()),
    );
    Ok(())
}

fn merge_tables(target: &mut toml::Value, overlay: toml::Value) {
    let (Some(target), Some(overlay)) = (target.as_table_mut(), overlay.as_table()) else {
        *target = overlay;
        return;
    };
    for (key, value) in overlay {
        match target.get_mut(key) {
            Some(existing) if existing.is_table() && value.is_table() => {
                merge_tables(existing, value.clone());
            }
            _ => {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigurationError {
    #[error("invalid application TOML near line {line}, column {column}")]
    InvalidToml { line: usize, column: usize },
    #[error("invalid setting `{setting}`: {reason}")]
    InvalidSetting { setting: String, reason: String },
    #[error("setting `{setting}` references missing environment variable `{variable}`")]
    MissingEnvironmentVariable { setting: String, variable: String },
    #[error("setting `{setting}` contains an unterminated environment reference")]
    UnterminatedEnvironmentReference { setting: String },
    #[error("configuration profile `{profile}` is not defined")]
    MissingProfile { profile: String },
}

pub(super) fn resolve_environment(
    setting: &str,
    value: &str,
    environment: &BTreeMap<String, String>,
) -> Result<String, ConfigurationError> {
    let mut resolved = String::with_capacity(value.len());
    let mut remaining = value;
    while let Some(start) = remaining.find("${") {
        resolved.push_str(&remaining[..start]);
        let reference = &remaining[start + 2..];
        let Some(end) = reference.find('}') else {
            return Err(ConfigurationError::UnterminatedEnvironmentReference {
                setting: setting.into(),
            });
        };
        let variable = &reference[..end];
        if variable.is_empty()
            || !variable
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(ConfigurationError::InvalidSetting {
                setting: setting.into(),
                reason: format!("invalid environment variable reference `${{{variable}}}`"),
            });
        }
        let replacement = environment.get(variable).ok_or_else(|| {
            ConfigurationError::MissingEnvironmentVariable {
                setting: setting.into(),
                variable: variable.into(),
            }
        })?;
        resolved.push_str(replacement);
        remaining = &reference[end + 1..];
    }
    resolved.push_str(remaining);
    Ok(resolved)
}

fn enabled_by_default() -> bool {
    true
}

fn default_environment() -> String {
    "development".into()
}

fn default_max_connections() -> u32 {
    10
}

fn default_acquire_timeout_seconds() -> u64 {
    30
}

fn default_service_timeout_seconds() -> u64 {
    10
}

fn default_service_request_bytes() -> usize {
    1024 * 1024
}

fn default_service_response_bytes() -> usize {
    1024 * 1024
}

fn default_service_max_in_flight() -> usize {
    64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_database_secrets_without_exposing_them_in_errors() {
        let environment = BTreeMap::from([("USERS_DB_URL".into(), "sqlite::memory:".into())]);
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[databases.users]\nurl = '${USERS_DB_URL}'\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid application configuration: {error}"));

        assert_eq!(config.name, "shop");
        assert_eq!(config.environment, "development");
        assert_eq!(config.databases.len(), 1);
    }

    #[test]
    fn reports_the_setting_and_missing_environment_variable() {
        let result = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[databases.users]\nurl = '${USERS_DB_URL}'\n",
            &BTreeMap::new(),
        );
        let Err(error) = result else {
            panic!("missing variables must fail early");
        };

        assert_eq!(
            error.to_string(),
            "setting `databases.users.url` references missing environment variable `USERS_DB_URL`"
        );
    }

    #[test]
    fn resolves_remote_service_urls_and_tokens_without_debug_leaks() {
        let environment = BTreeMap::from([
            (
                "ORDERS_SERVICE_URL".into(),
                "https://orders.internal/".into(),
            ),
            ("ORDERS_SERVICE_TOKEN".into(), "secret-orders-token".into()),
        ]);
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = '${ORDERS_SERVICE_URL}'\ntoken = '${ORDERS_SERVICE_TOKEN}'\nmax_in_flight = 12\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid remote service settings: {error}"));
        let id = axvora_core::ServiceId::new("orders")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        let settings = &config.remote_services[&id];
        assert_eq!(settings.url, "https://orders.internal/");
        assert_eq!(settings.bearer_token(), "secret-orders-token");
        assert_eq!(settings.timeout_seconds, 10);
        assert_eq!(settings.max_in_flight, 12);
        assert!(!format!("{settings:?}").contains("secret-orders-token"));
        assert!(format!("{settings:?}").contains("[redacted]"));
    }

    #[test]
    fn remote_service_profiles_deep_merge_endpoint_settings() {
        let environment =
            BTreeMap::from([("ORDERS_SERVICE_TOKEN".into(), "secret-orders-token".into())]);
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\nenvironment = 'production'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = '${ORDERS_SERVICE_TOKEN}'\nmax_in_flight = 8\n[profiles.production.remote_services.orders]\nmax_in_flight = 24\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid remote service profile: {error}"));
        let id = axvora_core::ServiceId::new("orders")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        assert_eq!(config.remote_services[&id].max_in_flight, 24);
        assert_eq!(
            config.remote_services[&id].bearer_token(),
            "secret-orders-token"
        );
    }

    #[test]
    fn remote_service_settings_reject_zero_resource_budgets() {
        let result = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = 'token'\nmax_response_bytes = 0\n",
            &BTreeMap::new(),
        );
        assert!(matches!(
            result,
            Err(ConfigurationError::InvalidSetting { setting, .. }) if setting == "remote_services.orders"
        ));
    }

    #[test]
    fn defaults_services_to_enabled_and_rejects_unknown_service_fields() {
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[services.users]\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid service configuration: {error}"));
        assert!(config.services["users"].enabled);

        let error = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[services.users]\nenabeld = false\n",
            &BTreeMap::new(),
        );
        assert!(error.is_err());
    }

    #[test]
    fn applies_selected_profile_as_a_deep_overlay() {
        let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\nenvironment = 'production'\n[services.orders]\ndatabases = ['orders']\n[databases.orders]\nurl = 'sqlite::memory:'\nmax_connections = 5\n[profiles.production.services.orders]\nenabled = false\n[profiles.production.databases.orders]\nmax_connections = 20\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid production profile: {error}"));

        assert_eq!(config.environment, "production");
        assert!(!config.services["orders"].enabled);
        assert_eq!(config.services["orders"].databases, ["orders"]);
        assert_eq!(config.databases[0].max_connections, 20);
    }

    #[test]
    fn explicit_profile_overrides_environment_and_unknown_profiles_fail() {
        let source = "[application]\nname = 'shop'\nenvironment = 'production'\n[services.api]\nenabled = true\n[profiles.production.services.api]\nenabled = false\n[profiles.development.services.api]\nenabled = true\n";
        let config = ApplicationConfig::parse_with_environment_and_profile(
            source,
            &BTreeMap::new(),
            Some("development"),
        )
        .unwrap_or_else(|error| panic!("valid profile override: {error}"));
        assert_eq!(config.environment, "development");
        assert!(config.services["api"].enabled);

        assert!(matches!(
            ApplicationConfig::parse_with_environment_and_profile(
                source,
                &BTreeMap::new(),
                Some("staging")
            ),
            Err(ConfigurationError::MissingProfile { profile }) if profile == "staging"
        ));
    }

    #[test]
    fn validates_unknown_fields_in_unselected_profiles() {
        let error = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[profiles.production.services.api]\nenabeld = false\n",
            &BTreeMap::new(),
        );
        assert!(matches!(
            error,
            Err(ConfigurationError::InvalidSetting { setting, .. })
                if setting == "profiles.production"
        ));
    }

    #[test]
    fn validates_service_database_references_and_redacts_parse_errors() {
        let valid = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[services.orders]\ndatabases = ['orders']\n[databases.orders]\nurl = 'sqlite::memory:'\n",
            &BTreeMap::new(),
        );
        assert!(valid.is_ok());

        let missing = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[services.orders]\ndatabases = ['missing']\n",
            &BTreeMap::new(),
        );
        assert!(matches!(
            missing,
            Err(ConfigurationError::InvalidSetting { setting, .. })
                if setting == "services.orders.databases"
        ));

        let secret = "postgres://user:db-secret@example.test/orders";
        let malformed = format!(
            "[application]\nname = 'shop'\n[databases.orders]\nurl = '{secret}'\nmax_connections = '{secret}'\n"
        );
        let error = match ApplicationConfig::parse_with_environment(&malformed, &BTreeMap::new()) {
            Err(error) => error,
            Ok(_) => panic!("wrong config types should fail"),
        };
        assert!(!error.to_string().contains(secret));
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn loads_versioned_crypto_policy_and_rejects_expired_exceptions() {
        let valid = "[application]\nname = 'shop'\n[crypto]\nversion = 'v1'\nprofile = 'standard'\nexceptions = []\n[crypto.transport]\nminimum_version = 'tls13'\nallowed_key_exchange_groups = ['X25519']\nrequire_hybrid_key_exchange = false\nallow_session_resumption = true\nallow_early_data = false\n[crypto.authentication]\nrequire_peer_certificate = false\naccepted_trust_domains = []\n[crypto.signatures]\nallowed_algorithms = ['EdDSA']\ndeprecated_after_unix_seconds = {}\n[crypto.storage]\nallowed_algorithms = ['AES-256-GCM']\ndeprecated_after_unix_seconds = {}\n";
        let config = ApplicationConfig::parse_with_environment(valid, &BTreeMap::new())
            .unwrap_or_else(|error| panic!("valid crypto configuration: {error}"));
        assert!(config.crypto.is_some());

        let expired = valid.replace(
            "exceptions = []",
            "exceptions = [{ id = 'legacy', owner = 'security', rationale = 'migration', expires_at_unix_seconds = 1 }]",
        );
        assert!(matches!(
            ApplicationConfig::parse_with_environment(&expired, &BTreeMap::new()),
            Err(ConfigurationError::InvalidSetting { setting, .. }) if setting == "crypto"
        ));
    }
}
