use std::collections::BTreeMap;

use axvora_host::ApplicationConfig;

fn base_config(extra: &str) -> String {
    format!(
        r#"
[application]
name = "commerce"
environment = "production"

[ai]
enabled = true

[ai.providers.openai]
kind = "openai_compatible"
enabled = true
endpoint = "${{AI_ENDPOINT}}"
credential_ref = "env:OPENAI_API_KEY"
local = false
region = "us-east-1"

[ai.models.assistant]
provider = "openai"
capabilities = ["chat", "streaming"]
max_context_tokens = 8192
max_output_tokens = 2048

[ai.routing]
allowed_providers = ["openai"]
allowed_regions = ["us-east-1"]
local_only = false
max_fallbacks = 1

[ai.privacy]
local_only = false
allow_external_access = true
log_prompts = false

{extra}
"#
    )
}

#[test]
fn ai_configuration_resolves_endpoint_and_environment_overrides_without_resolving_secret_refs() {
    let environment = BTreeMap::from([
        (
            "AI_ENDPOINT".to_owned(),
            "https://api.example.test/v1".to_owned(),
        ),
        ("AXVORA_AI_MAX_MODEL_CALLS".to_owned(), "24".to_owned()),
    ]);
    let config = ApplicationConfig::parse_with_environment(&base_config(""), &environment)
        .unwrap_or_else(|error| panic!("valid AI config: {error}"));

    let ai = config.ai;
    assert!(ai.enabled);
    assert_eq!(
        ai.providers["openai"].endpoint.as_deref(),
        Some("https://api.example.test/v1")
    );
    assert_eq!(
        ai.providers["openai"].credential_reference(),
        Some("env:OPENAI_API_KEY")
    );
    assert_eq!(ai.budgets.max_model_calls, 24);
    assert!(ai.models.contains_key("assistant"));
}

#[test]
fn ai_configuration_rejects_unknown_secrets_and_unsafe_provider_endpoints() {
    let environment = BTreeMap::from([(
        "AI_ENDPOINT".to_owned(),
        "http://169.254.169.254/latest".to_owned(),
    )]);
    assert!(ApplicationConfig::parse_with_environment(&base_config(""), &environment).is_err());

    let unknown = base_config("api_key = \"inline-secret-must-be-rejected\"");
    let environment = BTreeMap::from([(
        "AI_ENDPOINT".to_owned(),
        "https://api.example.test/v1".to_owned(),
    )]);
    let error = match ApplicationConfig::parse_with_environment(&unknown, &environment) {
        Ok(_) => panic!("unknown inline credential fields must fail closed"),
        Err(error) => error,
    };
    assert!(!error.to_string().contains("inline-secret-must-be-rejected"));
}

#[test]
fn ai_environment_overrides_are_strict_and_routing_remains_fail_closed_by_default() {
    let mut environment =
        BTreeMap::from([("AXVORA_AI_LOCAL_ONLY".to_owned(), "sometimes".to_owned())]);
    assert!(
        ApplicationConfig::parse_with_environment(
            "[application]\nname='commerce'\n[ai]\nenabled=false\n",
            &environment
        )
        .is_err()
    );

    environment.insert("AXVORA_AI_LOCAL_ONLY".to_owned(), "true".to_owned());
    let config = ApplicationConfig::parse_with_environment(
        "[application]\nname='commerce'\n[ai]\nenabled=false\n",
        &environment,
    )
    .unwrap_or_else(|error| panic!("default AI config is valid: {error}"));
    assert!(config.ai.routing.local_only);
    assert!(config.ai.privacy.local_only);
    assert!(!config.ai.privacy.log_prompts);
}

#[test]
fn local_ai_endpoint_accepts_ipv4_and_ipv6_loopback_hosts() {
    let source = r#"
[application]
name = "local-ai"

[ai]
enabled = true

[ai.providers.local]
kind = "ollama"
enabled = true
endpoint = "http://[::1]:11434"
local = true

[ai.models.assistant]
provider = "local"
capabilities = ["chat"]

[ai.routing]
allowed_providers = ["local"]
local_only = true
"#;
    let config = ApplicationConfig::parse(source)
        .unwrap_or_else(|error| panic!("IPv6 loopback is a valid local endpoint: {error}"));
    assert_eq!(
        config.ai.providers["local"].endpoint.as_deref(),
        Some("http://[::1]:11434")
    );
}

#[test]
fn unsloth_provider_uses_loopback_endpoint_and_retains_opaque_credential_reference() {
    let source = r#"
[application]
name = "local-unsloth"

[ai]
enabled = true

[ai.providers.local]
kind = "unsloth"
enabled = true
endpoint = "http://127.0.0.1:30000/v1"
local = true
credential_ref = "env:UNSLOTH_API_KEY"

[ai.models.assistant]
provider = "local"
capabilities = ["chat", "streaming"]

[ai.routing]
allowed_providers = ["local"]
local_only = true
"#;
    let config = ApplicationConfig::parse(source)
        .unwrap_or_else(|error| panic!("valid local Unsloth settings: {error}"));
    assert_eq!(config.ai.providers["local"].kind.as_str(), "unsloth");
    assert_eq!(
        config.ai.providers["local"].credential_reference(),
        Some("env:UNSLOTH_API_KEY")
    );
}
