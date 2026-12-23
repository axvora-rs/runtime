# AXVORA Runtime documentation

Documentation discovery entry point (L1) for the `runtime` repository:
application hosting, HTTP API primitives, service communication,
observability, resilience, and the operational guidance around them.

`README.md` remains the repository entry point; this file routes documentation.
Repository-local documentation is authoritative within its scope. Source code,
tests, and manifests remain authoritative for what the code actually does.

## Profile

| Field | Value |
|---|---|
| Profile | Advanced |
| Why | The repository provides an HTTP runtime, typed service communication, a security boundary, observability/SLO machinery, and operational guidance for deployed services. |
| Capability triggers | Network communication, concurrency, security boundary, deployment responsibility, public API, configuration and environment variables. |
| Status model | Implementation and verification are tracked separately in [implementation-status.md](implementation-status.md) (DA-K2). |
| Snapshot | 2026-12-23 |

The profile is derived from demonstrated capabilities, not repository size
(DA-P3). The assignment matches the documentation migration plan
(`docs/engineering/documentation-migration-plan.md` in the coordinator
checkout, section 3) entry for `runtime`: Advanced, with
`implementation-status.md` required.

## Authority

| Claim | Authority |
|---|---|
| Runtime behavior | Source code and tests under `crates/` |
| Declared contracts | Crate manifests (`Cargo.toml`) and public crate documentation |
| Operational guidance | Documents under [ops/](ops/index.md) |
| Security threats and residual risk | [security/threat-model.md](security/threat-model.md) |
| Implementation and verification state | [implementation-status.md](implementation-status.md) |
| Design intent for larger refactors | [superpowers/](superpowers/plans/2026-12-09-axvora-modular-files.md) plans and design records |

The coordinator documentation layer (ecosystem governance, cross-repository
policy) is not published as a repository; it is referenced by name and path,
never by an invented URL (DA-N9). The website presents documentation but is not
authoritative for repository knowledge (DA-O6).

## Routes

### Architecture

How the pieces are structured and how requests, calls, and lifecycles flow.

- [Architecture index](architecture/index.md) - section entry point.
- [Typed service communication](architecture/service-communication.md) - the
  `ServiceCall` contract, in-process and HTTP transports, budgets, and trust
  boundaries.

### Operations

Deployment, observability, alerting, authorization, and shutdown guidance.

- [Operations index](ops/index.md) - section entry point.
- [HTTP authorization and route inventory](ops/HTTP_AUTHORIZATION.md)
- [OTLP distributed trace propagation](ops/OTLP_PROPAGATION.md)
- [Shutdown contract](ops/SHUTDOWN_CONTRACT.md)
- [SLOs](ops/SLOS.md) with the machine-readable rules
  [`slo-alerts.prometheus.yml`](ops/slo-alerts.prometheus.yml) and
  [`slo-alerts.test.yml`](ops/slo-alerts.test.yml).

### Security

Threats, trust boundaries, implemented controls, and residual risk.

- [Security index](security/index.md) - section entry point.

### Status

- [Implementation status](implementation-status.md) - capability,
  implementation, verification, evidence, and source, as of 2026-12-23.

### Plans and design records

Retained under the legacy `superpowers/` section (DA-S2; no rename in this
wave). These are historical design records, not current behavior guarantees.

- [Modular files implementation plan](superpowers/plans/2026-12-09-axvora-modular-files.md)
- [Modular files design](superpowers/specs/2026-12-09-axvora-modular-files-design.md)
- [Configurable Ollama and Unsloth providers design](superpowers/specs/2026-12-15-unsloth-provider-design.md)

### Reference and API

The public API reference is the crate-level documentation of each package,
built with `cargo doc --workspace --no-deps`:

- `axvora-host` - application composition and lifecycle.
- `axvora-api` - RFC 9457 problems, validation, pagination, ETags, idempotency.
- `axvora-communication` - typed service calls, egress policy, discovery.
- `axvora-observability` - metrics, health, logging, consent, anomaly, SLO, OTLP.
- `axvora-resilience` - circuit breakers, rate limiting, concurrency, timeouts.

### Development and validation

- [README.md](../README.md) - package list, features, verification commands.
- [AGENTS.md](../AGENTS.md) - repository instructions for contributors and agents.
- [SECURITY.md](../SECURITY.md) - vulnerability reporting and the dependency
  exception register.
- [CHANGELOG.md](../CHANGELOG.md) - released changes.

## Related repositories

All links point at the `master` branch of an AXVORA checkout and are labelled
`unreleased`: no release tags exist yet. Repository existence and links were
verified on 2026-12-23.

| Repository | Relationship |
|---|---|
| [axvora (unreleased, `master`)](https://github.com/axvora-rs/axvora/tree/master) | Framework facade and CLI; [framework documentation (unreleased)](https://github.com/axvora-rs/axvora/blob/master/docs/index.md) and [implementation status (unreleased)](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md). |
| [foundation (unreleased, `master`)](https://github.com/axvora-rs/foundation/tree/master) | Core primitives (`axvora-core`) consumed by this workspace. |
| [identity (unreleased, `master`)](https://github.com/axvora-rs/identity/tree/master) | `axvora-auth`, `axvora-authz`, and `axvora-tenancy` used by the host security layer. |
| [data (unreleased, `master`)](https://github.com/axvora-rs/data/tree/master) | `axvora-db` database contracts and providers. |
| [crypto (unreleased, `master`)](https://github.com/axvora-rs/crypto/tree/master) | Cryptographic policy and key handling. |
| [integration (unreleased, `master`)](https://github.com/axvora-rs/integration/tree/master) | Cross-repository examples and deployment evidence. |
| [runtime (unreleased, `master`)](https://github.com/axvora-rs/runtime/tree/master) | This repository. |

## Implementation sources

```text
crates/axvora-host/          composition, lifecycle, configuration, HTTP, security, sessions, metrics
crates/axvora-api/           problems, validation, pagination, ETag, idempotency, health, trace context
crates/axvora-communication/ ServiceCall contract, in-process and HTTP transports, egress, discovery
crates/axvora-observability/ metrics, health, logging, consent, anomaly, SLO, OTLP
crates/axvora-resilience/    circuit breaker, rate limiter, concurrency limiter, timeout
```

## Verification sources

Unit and integration tests live beside the code (`src/**/tests.rs`,
`src/tests/`) and under `crates/*/tests/`. The repository gates listed in the
[README](../README.md) are:

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

Feature matrices are intentional: `axvora-host` gates `security`, `session`,
`csrf`, `oidc`, `health`, `crypto`, `service-communication`, `service-http`,
`ai-config`, and `request-debug`; `axvora-communication` gates `http`;
`axvora-observability` gates `logging`, `otlp-http`, and `request-debug`.
Live-conformance tests that need Docker are `#[ignore]`d and must be invoked
explicitly.

These commands were **not** executed for this documentation change; the
implementation-status table therefore records test evidence as
`partially verified`, never `verified`.

## Deviations and limitations

- No `docs.rs` links are used: at snapshot time no versioned docs.rs URL
  resolved, and the standard requires version-aware crate references
  (DA-N4) while only resolvable links are kept.
- The legacy `superpowers/` section keeps its path (DA-S2, DA-N2). Plans and
  design records are routed directly from this index.
- `docs/security/threat-model.md` links to the ecosystem-level threat model
  that lives outside this checkout; the relative link resolves only when the
  coordinator checkout is present.
- Section indexes exist only for sections with real content; there is no
  `concepts/`, `guides/`, or `adr/` section yet (DA-S1).

## Release

- [Version policy](version-policy.md) - declared release line and pinning guidance; ecosystem version sources are under reconciliation.
