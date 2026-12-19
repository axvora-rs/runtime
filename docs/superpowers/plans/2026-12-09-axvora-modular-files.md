# AXVORA Modular Files Implementation Plan

> **For agentic workers:** Implement each task only within its owned files. Preserve the existing uncommitted changes. A fresh reviewer must inspect each completed refactor.

**Goal:** Split the oversized logging and host source files into small responsibility-based modules without changing public APIs or runtime behavior.

**Architecture:** Keep `axvora-observability::logging` and `axvora-host` crate-root imports stable with private child modules and existing root re-exports. Move redaction, pretty formatting, host builder/lifecycle/validation/HTTP, and tests to cohesive files. Add no dependencies or dynamic plugin abstractions.

**Tech Stack:** Rust 2024, Cargo workspaces, `tracing-subscriber`, Axum, Tokio.

**Spec:** `docs/superpowers/specs/2026-12-09-axvora-modular-files-design.md`

## Global Constraints

- Preserve existing public crate-root paths, feature gates, and behavior.
- Preserve every pre-existing uncommitted change; do not reset, restore, or replace user work.
- Keep newly extracted implementation modules private unless the API is already public.
- Do not use Ollama or OpenCode.
- Do not add runtime dependencies or speculative extension abstractions.

## Review Focus

- `logging` redaction config remains active in JSON, Compact, and Pretty formats; existing tests `json_output_redacts_sensitive_fields`, `compact_output_redacts_sensitive_fields`, `pretty_output_redacts_sensitive_fields`, `oversized_json_records_are_bounded_and_fail_closed`, and custom-key tests remain in the moved test module.
- Pretty events still render fields and spans through the redacting visitor.
- Oversized or malformed JSON records remain bounded and fail closed.
- `axvora-host` default and all-feature builds retain all existing service, lifecycle, health, CSRF, session, and security behavior.
- Public symbols and feature-gated imports remain available from the same crate root.

---

### Task 1: Split logging configuration, redaction, formatting, and tests

**Files:**
- Modify: `crates/axvora-observability/src/logging.rs`
- Create: `crates/axvora-observability/src/logging/redaction.rs`
- Create: `crates/axvora-observability/src/logging/pretty.rs`
- Create: `crates/axvora-observability/src/logging/tests.rs`

**Interfaces:**
- Keep `LogLevel`, `LogFormat`, `LogConfig`, `subscriber_with_writer`, `subscriber`, and `init_logging` at the current module path.
- Keep `RedactingPretty`, `Redacting`, and `RedactingMakeWriter` private to `logging`.

- [ ] Move redaction visitors and the bounded JSON writer to `logging/redaction.rs`; keep their built-in and caller-supplied key matching intact.
- [ ] Move `RedactedPretty` to `logging/pretty.rs`; keep event and span fields formatted through the configured redacting field formatter.
- [ ] Move logging unit tests to `logging/tests.rs` without changing their assertions.
- [ ] Keep `logging.rs` limited to configuration and subscriber composition; declare the child modules privately.
- [ ] Run focused logging tests, strict Clippy, rustfmt, and docs from an isolated runtime workspace copy that excludes the ancestor `.cargo/config.toml` patches.

### Task 2: Split host API, lifecycle, graph validation, HTTP, and tests

**Files:**
- Modify: `crates/axvora-host/src/lib.rs`
- Create: `crates/axvora-host/src/error.rs`
- Create: `crates/axvora-host/src/builder.rs`
- Create: `crates/axvora-host/src/application.rs`
- Create: `crates/axvora-host/src/running.rs`
- Create: `crates/axvora-host/src/service_graph.rs`
- Create: `crates/axvora-host/src/http.rs`
- Create: `crates/axvora-host/src/tests/mod.rs` and focused test files/fixtures.

**Interfaces:**
- Re-export `AxvoraBuilder`, `Axvora`, `RunningAxvora`, `HostError`, `HttpService`, and `validate_service_graph` at the existing crate root.
- Keep internal state and helper visibility crate-private or parent-private.

- [ ] Move `HostError` to `error.rs` without changing variants or feature gates.
- [ ] Move the builder and registration path to `builder.rs`; keep provider and service extension points unchanged.
- [ ] Move application startup/shutdown and running-host operations to `application.rs` and `running.rs`.
- [ ] Move database/dependency/route graph validation to `service_graph.rs`.
- [ ] Move router composition, health routes, graceful server handling, and shutdown-signal handling to `http.rs` or a smaller cohesive child module if needed.
- [ ] Split existing unit tests into builder/graph, lifecycle, HTTP/security, and shared fixtures; preserve test behavior and private access.
- [ ] Reduce `lib.rs` to module declarations and stable public re-exports.
- [ ] Run default and all-feature host/runtime checks, tests, strict Clippy, rustfmt, and docs in an isolated runtime workspace copy.

### Task 3: Independent review and final verification

**Files:**
- Review: all files changed by Tasks 1–2.

- [ ] Verify `git diff --check` and confirm no unrelated changes were introduced.
- [ ] Confirm root-level public imports compile in the existing facade and integration examples.
- [ ] Have an independent Rust reviewer check module boundaries, feature gating, public compatibility, and accidental behavior changes.
- [ ] Fix review findings and repeat affected focused gates.
