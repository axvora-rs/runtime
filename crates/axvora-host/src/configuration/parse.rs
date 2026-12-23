use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "ai-config")]
use crate::ai_config::AiSettings;
use axvora_db::{DatabaseConfig, DatabaseId};

use super::error::{ConfigurationError, resolve_environment};
use super::integrity::ConfigIntegrity;
use super::overlay::{invalid_toml, merge_tables, profile_overlay_key_allowed, set_environment};
use super::types::*;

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
            integrity: ConfigIntegrity::unverified(),
        })
        .map(|mut config| {
            // Seal the validated configuration. Any later mutation of a
            // security-relevant field is detected by `verify_integrity`.
            config.integrity = ConfigIntegrity::compute(&config);
            config
        })
    }
}
