//! Optional, strict configuration contracts for AI provider and application capabilities.

use std::collections::BTreeMap;

use serde::Deserialize;

pub(super) const MAX_PROVIDERS: usize = 64;
pub(super) const MAX_MODELS: usize = 128;
pub(super) const MAX_TOOL_NAMES: usize = 256;
pub(super) const MODEL_CAPABILITIES: &[&str] = &[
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
    /// Unsloth OpenAI-compatible inference service.
    Unsloth,
}

impl AiProviderKind {
    /// Stable machine-readable provider kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiCompatible => "openai_compatible",
            Self::Ollama => "ollama",
            Self::Unsloth => "unsloth",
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
