# AXVORA modular files design

## Intent

Split oversized source files by responsibility while preserving AXVORA's public API, behavior, feature gates, and independently consumable crates. Add no plugin framework, runtime dependency, or speculative abstraction.

## Current evidence

- `axvora-host/src/lib.rs` is about 3,033 lines and combines builder/composition, lifecycle, graph validation, HTTP health/shutdown, and about 1,800 lines of tests.
- `axvora-observability/src/logging.rs` is about 867 lines after logging redaction work; it combines logging configuration, redaction implementation, pretty formatting, and tests.
- Other large files exist across crates, but size alone does not justify splitting a cohesive implementation.

## Approaches

1. **Split by responsibility (recommended):** give logging redaction and formatting their own private modules; reduce host `lib.rs` to module declarations and stable root re-exports, with separate error, builder, lifecycle, graph validation, HTTP/health, and focused test modules. This directly separates existing concerns and preserves callers.
2. **Move tests only:** shortens the files but leaves production responsibilities coupled. Rejected because the host library still mixes unrelated architecture.
3. **Introduce a dynamic plugin/factory layer:** adds new runtime and API machinery without a demonstrated extension point. Rejected as overengineering.

## Scope and design calls

- Start with the two evidenced files in `runtime`: logging and host composition.
- Keep `AxvoraBuilder`, `Axvora`, `RunningAxvora`, `HostError`, `validate_service_graph`, `LogConfig`, and logging entry points available through their existing crate-root paths.
- Keep new modules private unless an existing public module already defines that boundary.
- Split host tests into builder/graph, lifecycle, HTTP/security, and shared fixtures; preserve their current unit-test access to private internals.
- After this slice, inspect other large files and split only where multiple responsibilities are evidenced.
- Aim for a small facade and cohesive modules of a few hundred lines. Split a remaining large module again only when it contains separable responsibilities.

## Validation

- Run formatting, default and all-feature checks/tests, strict Clippy, and docs for the affected runtime workspace.
- Compare public exports and feature-gated builds before and after the move.
- Review the diff to confirm logic changes are limited to preserving behavior during extraction.
