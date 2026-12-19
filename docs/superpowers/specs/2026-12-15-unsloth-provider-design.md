# Configurable Ollama and Unsloth providers

## Intent

Add Unsloth as a first-class local inference backend while retaining Ollama.
Applications select either backend through configuration and use the same
Axvora provider and harness APIs. Switching the configured backend should not
require caller code changes for supported shared operations.

## Goals

- Keep Ollama and add Unsloth as dynamically selectable, independently
  configurable backends, including base URL, model, authentication, timeouts,
  and backend-specific options where needed.
- Preserve a common capability surface for chat, streaming, tool calls,
  structured/typed decisions, text generation, embeddings, model listing and
  model metadata. Define the request/response mapping for each backend and
  operation; normalize results and errors at the adapter boundary.
- Preserve harness `choice`, `noul`, and `score` decisions through the common
  client API; implement them as validated structured chat output where there
  is no native equivalent.
- Keep backend-specific operations available only through explicitly typed
  extensions, without making callers depend on them for shared workflows.
- Let OpenCode select either backend through generated configuration, using a
  stable logical model alias mapped to the configured backend's actual model
  ID, endpoint and credential.
- Document both backends and provide config/examples/tests for switching
  without code changes.
- Preserve unrelated existing workflow edits and historical audit/release/test
  reports. Do not install or launch either server or download models.

## Non-goals and constraints

- Do not remove Ollama or rewrite historical evidence.
- Do not add a second inference service or runtime dependency.
- Do not claim identical model quality or latency; parity means the same
  application-level operations and normalized behavior when each backend and
  model supports them.
- Do not make live inference calls without an already configured local server.

## Design

- Retain the current provider abstraction and represent Ollama and Unsloth as
  distinct backend kinds. Keep backend selection in configuration rather than
  compile-time feature choice where the existing architecture permits it.
- Reuse the OpenAI-compatible adapter for Unsloth chat, streaming and tool
  calls, and add backend-specific mappings for its documented models and
  embeddings endpoints. Keep Ollama's native adapter for equivalent Ollama
  operations. Maintain an operation-by-backend matrix with concrete request,
  response, streaming, and error mappings; convert response shapes into
  existing Axvora types. Test every matrix cell as success or an explicit
  typed unsupported-capability error.
- Separate the configured logical model alias from the model ID sent to each
  server. OpenCode and the direct harness client must consume the same
  provider selection and mapping rather than hardcoding an Ollama scheme or
  endpoint.
- Make chat-backed operations (including typed harness decisions) provider
  agnostic. Validate response shape, type, range and token limits before
  returning a decision; malformed output is an explicit error. Mark confidence
  provenance in the normalized result because native Ollama values and a
  model-reported Unsloth estimate are not necessarily calibrated equivalently;
  never silently feed incomparable values into existing thresholds.
- Distinguish shared operations from optional backend capabilities in types
  and configuration validation. Unsupported optional capabilities return a
  clear typed error; never silently change semantics.
- Keep credentials in existing secret references/environment interpolation.
  Validate local-only policy at the normalized endpoint boundary and preserve
  timeouts and bounded response handling. Verify auth reaches both direct
  HTTP and OpenCode transports and never appears in generated config, logs, or
  errors.

## Implementation boundaries

- AI provider crate and Axvora facade: keep Ollama; add Unsloth configuration
  and adapter mapping, aligned with existing feature and protocol conventions.
- Runtime host configuration: represent both backends and their endpoint/auth
  settings while preserving local-only validation.
- Integration examples: show switching providers through configuration and
  verify the same contract against either backend using mock servers.
- Harness: preserve local inference and typed decision APIs; add a configured
  Unsloth backend and normalize chat, generation, embedding and model metadata
  operations. Verify embeddings are not silently truncated and response
  vectors remain paired with their input order. Model-running status uses
  explicit backend metadata only and is unsupported when the service cannot
  report it.
- Current docs/examples/tests: explain provider selection and capability
  behavior. Historical audit, release, and coverage records stay unchanged.

## Acceptance

- A caller can switch between Ollama and Unsloth by changing configuration
  alone for the documented shared operations, including OpenCode and direct
  harness requests; a logical model alias resolves to each backend's model ID.
- Both adapters pass the same contract tests for supported normalized
  behavior, including typed decisions; backend-specific unsupported features
  fail explicitly and confidence provenance is visible to threshold callers.
- Configuration rejects invalid/missing required settings and preserves
  endpoint locality and secret-handling rules.
- Focused offline tests, feature builds, format/lint checks for changed
  repositories, and an active-reference audit pass. Real inference remains
  unverified unless a server is already configured locally.
