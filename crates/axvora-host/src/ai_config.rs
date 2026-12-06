//! Optional, strict configuration contracts for AI provider and application capabilities.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use url::{Host, Url};

use crate::configuration::{ConfigurationError, resolve_environment};

const MAX_PROVIDERS: usize = 64;
const MAX_MODELS: usize = 128;
const MAX_TOOL_NAMES: usize = 256;
const MODEL_CAPABILITIES: &[&str] = &[
    "chat",
    "completion",
    "embeddings",
    "reranking",
    "vision",
    "audio_transcription",
    "speech_synthesis",
    "image_generation",
    "streaming",
    "structured_output",
    "tool_calling",
];

/// A provider adapter supported by the optional AI configuration surface.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    /// OpenAI Chat Completions or a compatible service.
    OpenaiCompatible,
    /// Ollama chat service.
    Ollama,
}

impl AiProviderKind {
    /// Stable machine-readable provider kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiCompatible => "openai_compatible",
            Self::Ollama => "ollama",
        }
    }
}

/// Validated provider configuration. Credentials are represented only by a reference.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiProviderSettings {
    /// Registered adapter kind.
    pub kind: AiProviderKind,
    /// Whether this provider may be used by a runtime composition.
    #[serde(default)]
    pub enabled: bool,
    /// Operator-declared provider locality.
    #[serde(default)]
    pub local: bool,
    /// Data-residency region for remote provider processing.
    #[serde(default)]
    pub region: Option<String>,
    /// Base endpoint. Environment references are resolved during config loading.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    credential_ref: Option<String>,
}

impl AiProviderSettings {
    /// Returns the opaque secret reference; no secret value is resolved here.
    pub fn credential_reference(&self) -> Option<&str> {
        self.credential_ref.as_deref()
    }
}

/// Application-declared model capabilities and limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiModelSettings {
    /// Provider ID in `[ai.providers]`.
    pub provider: String,
    /// Whether the model is eligible for runtime registration.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Explicit operations advertised by this model.
    pub capabilities: Vec<String>,
    /// Maximum model context, when known.
    #[serde(default)]
    pub max_context_tokens: Option<u32>,
    /// Maximum output tokens, when known.
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
}

/// Fail-closed model routing defaults and explicit allowlists.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiRoutingSettings {
    /// Provider IDs the router may select. Empty means deny all.
    #[serde(default)]
    pub allowed_providers: Vec<String>,
    /// Optional provider residency allowlist.
    #[serde(default)]
    pub allowed_regions: Vec<String>,
    /// Require locally operated models.
    #[serde(default = "enabled_by_default")]
    pub local_only: bool,
    /// Maximum ordered fallback count (the runtime contract caps this at three).
    #[serde(default)]
    pub max_fallbacks: usize,
}

impl Default for AiRoutingSettings {
    fn default() -> Self {
        Self {
            allowed_providers: Vec::new(),
            allowed_regions: Vec::new(),
            local_only: true,
            max_fallbacks: 0,
        }
    }
}

/// Agent execution limits. Agent execution remains separately opt-in.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAgentSettings {
    /// Whether an application registers an agent runtime.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum model decision steps per run.
    #[serde(default = "default_agent_steps")]
    pub max_steps: u32,
    /// Maximum tool operations per run.
    #[serde(default = "default_agent_tool_calls")]
    pub max_tool_calls: u32,
    /// Maximum nested delegation depth.
    #[serde(default = "default_agent_depth")]
    pub max_delegation_depth: u32,
    /// Whole-run deadline in seconds.
    #[serde(default = "default_agent_timeout")]
    pub timeout_seconds: u64,
}

impl Default for AiAgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_steps: default_agent_steps(),
            max_tool_calls: default_agent_tool_calls(),
            max_delegation_depth: default_agent_depth(),
            timeout_seconds: default_agent_timeout(),
        }
    }
}

/// Explicit MCP transport selection and service-owned tool exposure.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiMcpTransport {
    /// Child process over standard input/output.
    Stdio,
    /// MCP Streamable HTTP.
    StreamableHttp,
}

/// MCP activation and exposure settings.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiMcpSettings {
    /// Whether an application activates MCP integration.
    #[serde(default)]
    pub enabled: bool,
    /// Explicitly selected transports.
    #[serde(default)]
    pub transports: Vec<AiMcpTransport>,
    /// Explicit application use case IDs; no route/table discovery is performed.
    #[serde(default)]
    pub exposed_tools: Vec<String>,
}

/// Retrieval resource limits and adapter declaration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiRetrievalSettings {
    /// Whether retrieval is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Application-registered vector adapter identifier.
    #[serde(default = "default_memory_provider")]
    pub provider: String,
    /// Maximum retrieved chunks per authorized request.
    #[serde(default = "default_retrieval_results")]
    pub max_results: usize,
    /// Maximum indexed document bytes before chunking.
    #[serde(default = "default_document_bytes")]
    pub max_document_bytes: usize,
}

impl Default for AiRetrievalSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_memory_provider(),
            max_results: default_retrieval_results(),
            max_document_bytes: default_document_bytes(),
        }
    }
}

/// Long-term memory selection and retention controls.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiMemorySettings {
    /// Whether a memory provider is registered.
    #[serde(default)]
    pub enabled: bool,
    /// Application-registered memory adapter identifier.
    #[serde(default = "default_memory_provider")]
    pub provider: String,
    /// Optional retention duration; no value means the adapter policy decides.
    #[serde(default)]
    pub retention_seconds: Option<u64>,
    /// Explicitly permit storage of classified sensitive content.
    #[serde(default)]
    pub allow_sensitive_storage: bool,
}

impl Default for AiMemorySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_memory_provider(),
            retention_seconds: None,
            allow_sensitive_storage: false,
        }
    }
}

/// AI privacy defaults. Prompt logging and remote access are disabled by default.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiPrivacySettings {
    /// Require locally operated provider execution.
    #[serde(default = "enabled_by_default")]
    pub local_only: bool,
    /// Permit provider calls to remote external services.
    #[serde(default)]
    pub allow_external_access: bool,
    /// Permit prompt/completion payload logging; disabled by default.
    #[serde(default)]
    pub log_prompts: bool,
}

impl Default for AiPrivacySettings {
    fn default() -> Self {
        Self {
            local_only: true,
            allow_external_access: false,
            log_prompts: false,
        }
    }
}

/// Hard call, token, tool, and estimated-cost ceilings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiBudgets {
    /// Maximum model calls per request/workflow.
    #[serde(default = "default_model_calls")]
    pub max_model_calls: u32,
    /// Maximum tool calls per request/workflow.
    #[serde(default = "default_tool_calls")]
    pub max_tool_calls: u32,
    /// Maximum input tokens per call.
    #[serde(default = "default_input_tokens")]
    pub max_input_tokens: u32,
    /// Maximum output tokens per call.
    #[serde(default = "default_output_tokens")]
    pub max_output_tokens: u32,
    /// Maximum estimated cumulative cost in integer micro-US-dollars.
    #[serde(default = "default_cost_microusd")]
    pub max_cost_microusd: u64,
}

impl Default for AiBudgets {
    fn default() -> Self {
        Self {
            max_model_calls: default_model_calls(),
            max_tool_calls: default_tool_calls(),
            max_input_tokens: default_input_tokens(),
            max_output_tokens: default_output_tokens(),
            max_cost_microusd: default_cost_microusd(),
        }
    }
}

/// Effective AI settings; disabled when omitted from configuration.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSettings {
    /// Whether AI capability activation is requested.
    #[serde(default)]
    pub enabled: bool,
    /// Explicit provider adapters, keyed by stable provider ID.
    #[serde(default)]
    pub providers: BTreeMap<String, AiProviderSettings>,
    /// Explicit models and operations, keyed by stable model ID.
    #[serde(default)]
    pub models: BTreeMap<String, AiModelSettings>,
    /// Provider selection constraints.
    #[serde(default)]
    pub routing: AiRoutingSettings,
    /// Optional agent runtime budgets.
    #[serde(default)]
    pub agents: AiAgentSettings,
    /// Optional MCP integrations.
    #[serde(default)]
    pub mcp: AiMcpSettings,
    /// Optional retrieval configuration.
    #[serde(default)]
    pub retrieval: AiRetrievalSettings,
    /// Optional long-term memory configuration.
    #[serde(default)]
    pub memory: AiMemorySettings,
    /// Explicit data-handling rules.
    #[serde(default)]
    pub privacy: AiPrivacySettings,
    /// Resource ceilings.
    #[serde(default)]
    pub budgets: AiBudgets,
}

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
            if let Some(reference) = &provider.credential_ref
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
            if provider.enabled && !provider.local && provider.credential_ref.is_none() {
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

fn validate_endpoint(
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

impl Default for AiProviderSettings {
    fn default() -> Self {
        Self {
            kind: AiProviderKind::Ollama,
            enabled: false,
            local: true,
            region: None,
            endpoint: None,
            credential_ref: None,
        }
    }
}

fn enabled_by_default() -> bool {
    true
}
fn default_agent_steps() -> u32 {
    16
}
fn default_agent_tool_calls() -> u32 {
    12
}
fn default_agent_depth() -> u32 {
    1
}
fn default_agent_timeout() -> u64 {
    60
}
fn default_memory_provider() -> String {
    "memory".to_owned()
}
fn default_retrieval_results() -> usize {
    8
}
fn default_document_bytes() -> usize {
    1_048_576
}
fn default_model_calls() -> u32 {
    32
}
fn default_tool_calls() -> u32 {
    16
}
fn default_input_tokens() -> u32 {
    32_000
}
fn default_output_tokens() -> u32 {
    4_000
}
fn default_cost_microusd() -> u64 {
    1_000_000
}
