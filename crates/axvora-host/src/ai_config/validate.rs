use std::collections::{BTreeMap, BTreeSet};

use url::{Host, Url};

use crate::configuration::{ConfigurationError, resolve_environment};

use super::types::*;

impl AiSettings {
    pub(crate) fn validate(
        mut self,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, ConfigurationError> {
        apply_environment_overrides(&mut self, environment)?;
        if self.providers.len() > MAX_PROVIDERS || self.models.len() > MAX_MODELS {
            return invalid("ai", "provider or model count exceeds the configured limit");
        }

        for (id, provider) in &mut self.providers {
            validate_id("ai.providers", id)?;
            if let Some(endpoint) = &provider.endpoint {
                let resolved = resolve_environment(
                    &format!("ai.providers.{id}.endpoint"),
                    endpoint,
                    environment,
                )?;
                validate_endpoint(id, provider, &resolved)?;
                provider.endpoint = Some(resolved);
            }
            if let Some(reference) = provider.credential_reference()
                && (reference.is_empty()
                    || reference.len() > 256
                    || reference
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()))
            {
                return invalid(
                    &format!("ai.providers.{id}.credential_ref"),
                    "must be a non-empty opaque secret reference",
                );
            }
            if provider.enabled && !provider.local && provider.credential_reference().is_none() {
                return invalid(
                    &format!("ai.providers.{id}.credential_ref"),
                    "enabled remote providers require a secret reference",
                );
            }
            if provider.enabled
                && !provider.local
                && provider.region.as_deref().is_none_or(str::is_empty)
            {
                return invalid(
                    &format!("ai.providers.{id}.region"),
                    "enabled remote providers require a region",
                );
            }
        }

        for (id, model) in &self.models {
            validate_id("ai.models", id)?;
            validate_id("ai.models.provider", &model.provider)?;
            if model.capabilities.is_empty()
                || model
                    .capabilities
                    .iter()
                    .any(|capability| !MODEL_CAPABILITIES.contains(&capability.as_str()))
                || has_duplicates(&model.capabilities)
            {
                return invalid(
                    &format!("ai.models.{id}.capabilities"),
                    "must contain unique supported capability names",
                );
            }
            if model.max_context_tokens == Some(0)
                || model.max_output_tokens == Some(0)
                || matches!((model.max_context_tokens, model.max_output_tokens), (Some(context), Some(output)) if output > context)
            {
                return invalid(
                    &format!("ai.models.{id}"),
                    "token limits must be positive and output cannot exceed context",
                );
            }
            if model.enabled
                && self
                    .providers
                    .get(&model.provider)
                    .is_none_or(|provider| !provider.enabled)
            {
                return invalid(
                    &format!("ai.models.{id}.provider"),
                    "enabled models must reference an enabled provider",
                );
            }
        }

        validate_unique_ids(
            "ai.routing.allowed_providers",
            &self.routing.allowed_providers,
        )?;
        validate_unique_ids("ai.routing.allowed_regions", &self.routing.allowed_regions)?;
        if self.routing.max_fallbacks > 3 {
            return invalid("ai.routing.max_fallbacks", "must not exceed three");
        }
        if self.enabled {
            if !self.providers.values().any(|provider| provider.enabled)
                || !self.models.values().any(|model| model.enabled)
                || self.routing.allowed_providers.is_empty()
            {
                return invalid(
                    "ai",
                    "enabled AI requires an enabled provider, model, and explicit provider allowlist",
                );
            }
            for provider in &self.routing.allowed_providers {
                if self
                    .providers
                    .get(provider)
                    .is_none_or(|provider| !provider.enabled)
                {
                    return invalid(
                        "ai.routing.allowed_providers",
                        "must reference only enabled configured providers",
                    );
                }
            }
        }

        if self.agents.enabled && !self.enabled {
            return invalid("ai.agents.enabled", "requires ai.enabled");
        }
        if self.agents.max_steps == 0
            || self.agents.max_steps > 100
            || self.agents.max_tool_calls > 1_000
            || self.agents.max_delegation_depth > 8
            || self.agents.timeout_seconds == 0
        {
            return invalid("ai.agents", "execution limits are outside supported bounds");
        }
        if self.mcp.enabled && self.mcp.transports.is_empty() {
            return invalid(
                "ai.mcp.transports",
                "enabled MCP requires an explicit transport",
            );
        }
        if self.mcp.transports.iter().collect::<BTreeSet<_>>().len() != self.mcp.transports.len()
            || self.mcp.exposed_tools.len() > MAX_TOOL_NAMES
            || self.mcp.exposed_tools.iter().any(|tool| !valid_id(tool))
            || has_duplicates(&self.mcp.exposed_tools)
        {
            return invalid(
                "ai.mcp",
                "transports and explicit tool IDs must be unique and valid",
            );
        }
        if self.retrieval.max_results == 0
            || self.retrieval.max_results > 100
            || self.retrieval.max_document_bytes == 0
            || self.retrieval.max_document_bytes > 16 * 1024 * 1024
            || !valid_id(&self.retrieval.provider)
        {
            return invalid("ai.retrieval", "provider and resource limits are invalid");
        }
        if !valid_id(&self.memory.provider) || self.memory.retention_seconds == Some(0) {
            return invalid("ai.memory", "provider or retention setting is invalid");
        }
        if self.budgets.max_model_calls == 0
            || self.budgets.max_model_calls > 1_000
            || self.budgets.max_tool_calls > 1_000
            || self.budgets.max_input_tokens == 0
            || self.budgets.max_output_tokens == 0
            || self.budgets.max_cost_microusd == 0
        {
            return invalid(
                "ai.budgets",
                "must use positive values within supported limits",
            );
        }
        Ok(self)
    }

    /// Effective local-only policy; privacy restrictions can only tighten routing.
    pub fn effective_local_only(&self) -> bool {
        self.routing.local_only || self.privacy.local_only || !self.privacy.allow_external_access
    }
}

pub(super) fn validate_endpoint(
    id: &str,
    provider: &AiProviderSettings,
    endpoint: &str,
) -> Result<(), ConfigurationError> {
    let url = Url::parse(endpoint).map_err(|_| {
        invalid_error(
            &format!("ai.providers.{id}.endpoint"),
            "must be a valid absolute URL",
        )
    })?;
    let loopback = match url.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    if !matches!(url.scheme(), "https" | "http")
        || (url.scheme() == "http" && !loopback)
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (provider.local && !loopback)
        || (!provider.local && loopback)
    {
        return invalid(
            &format!("ai.providers.{id}.endpoint"),
            "must use HTTPS remotely or loopback HTTP locally, without credentials, query, or fragment",
        );
    }
    Ok(())
}

fn apply_environment_overrides(
    settings: &mut AiSettings,
    environment: &BTreeMap<String, String>,
) -> Result<(), ConfigurationError> {
    const KNOWN: &[&str] = &[
        "AXVORA_AI_ENABLED",
        "AXVORA_AI_LOCAL_ONLY",
        "AXVORA_AI_MAX_MODEL_CALLS",
        "AXVORA_AI_MAX_TOOL_CALLS",
        "AXVORA_AI_MAX_INPUT_TOKENS",
        "AXVORA_AI_MAX_OUTPUT_TOKENS",
        "AXVORA_AI_MAX_COST_MICROUSD",
    ];
    if environment
        .keys()
        .any(|key| key.starts_with("AXVORA_AI_") && !KNOWN.contains(&key.as_str()))
    {
        return invalid("environment.AXVORA_AI", "contains an unknown AI override");
    }
    if let Some(value) = environment.get("AXVORA_AI_ENABLED") {
        settings.enabled = parse_bool("AXVORA_AI_ENABLED", value)?;
    }
    if let Some(value) = environment.get("AXVORA_AI_LOCAL_ONLY") {
        settings.routing.local_only = parse_bool("AXVORA_AI_LOCAL_ONLY", value)?;
    }
    macro_rules! override_integer {
        ($key:literal, $target:expr) => {
            if let Some(value) = environment.get($key) {
                $target = value
                    .parse()
                    .map_err(|_| invalid_error($key, "must be a valid unsigned integer"))?;
            }
        };
    }
    override_integer!(
        "AXVORA_AI_MAX_MODEL_CALLS",
        settings.budgets.max_model_calls
    );
    override_integer!("AXVORA_AI_MAX_TOOL_CALLS", settings.budgets.max_tool_calls);
    override_integer!(
        "AXVORA_AI_MAX_INPUT_TOKENS",
        settings.budgets.max_input_tokens
    );
    override_integer!(
        "AXVORA_AI_MAX_OUTPUT_TOKENS",
        settings.budgets.max_output_tokens
    );
    override_integer!(
        "AXVORA_AI_MAX_COST_MICROUSD",
        settings.budgets.max_cost_microusd
    );
    Ok(())
}

fn parse_bool(setting: &str, value: &str) -> Result<bool, ConfigurationError> {
    value
        .parse()
        .map_err(|_| invalid_error(setting, "must be `true` or `false`"))
}

fn validate_unique_ids(setting: &str, values: &[String]) -> Result<(), ConfigurationError> {
    if values.iter().any(|value| !valid_id(value)) || has_duplicates(values) {
        return invalid(setting, "must contain unique valid identifiers");
    }
    Ok(())
}

fn validate_id(setting: &str, value: &str) -> Result<(), ConfigurationError> {
    if valid_id(value) {
        Ok(())
    } else {
        invalid(setting, "must be a lowercase stable identifier")
    }
}

fn valid_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 128
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._:/-".contains(&byte)
        })
}

fn has_duplicates<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() != values.len()
}

fn invalid<T>(setting: &str, reason: &str) -> Result<T, ConfigurationError> {
    Err(invalid_error(setting, reason))
}

fn invalid_error(setting: &str, reason: &str) -> ConfigurationError {
    ConfigurationError::InvalidSetting {
        setting: setting.to_owned(),
        reason: reason.to_owned(),
    }
}
