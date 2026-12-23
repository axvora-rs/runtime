# Architecture

Structure, boundaries, execution model, and invariants of the `runtime`
workspace.

## Purpose and scope

This section explains how the runtime crates fit together and how requests,
service calls, and host lifecycles behave. It is authoritative for structural
and execution-model descriptions; it is not a replacement for the crate-level
API documentation or for the source.

## Documents

| Document | What it answers |
|---|---|
| [Typed service communication](service-communication.md) | How `axvora-communication` models a call, how the in-process and HTTP transports deliver it, what limits apply, and what the transports deliberately do not provide. |

Only one architecture document exists so far. This index routes rather than
reproduces it. Additional documents are added only when a real architectural
topic needs its own page (DA-S1).

## Recommended entry points

- New reader: [Typed service communication](service-communication.md), then the
  [operations index](../ops/index.md) for deployed behavior.
- Agent working on a transport: read the document, then the corresponding
  source and tests listed below.

## Related sections

- [Operations](../ops/index.md) - authorization, tracing, SLOs, shutdown.
- [Security](../security/index.md) - threats and trust boundaries.
- [Implementation status](../implementation-status.md) - what is implemented
  and how far it is verified.

## Implementation sources

| Area | Source |
|---|---|
| Service call contract and client | `crates/axvora-communication/src/lib.rs` |
| In-process transport | `crates/axvora-communication/src/in_process/` |
| HTTP transport | `crates/axvora-communication/src/http/` |
| Egress policy | `crates/axvora-communication/src/egress.rs` |
| Endpoint discovery | `crates/axvora-communication/src/discovery.rs` |
| Host composition and HTTP serving | `crates/axvora-host/src/builder.rs`, `application.rs`, `http.rs` |

## Verification sources

| Evidence | Location |
|---|---|
| Contract, fallback, path validation | `crates/axvora-communication/src/lib_tests.rs` |
| In-process dispatch and budgets | `crates/axvora-communication/src/in_process/tests.rs` |
| HTTP transport, TLS, egress, rotation | `crates/axvora-communication/src/http/tests.rs` |
| Egress and discovery policy | `crates/axvora-communication/src/egress.rs`, `discovery.rs` (inline tests) |
| Host dependency graph and lifecycle | `crates/axvora-host/src/tests/builder.rs`, `startup.rs` |

## Known limitations

- The workspace has no committed architecture overview beyond the
  service-communication document; the README and crate-level docs fill the gap.
- Transport limits quoted in the document are defaults that applications can
  override; the source and configuration reference remain authoritative.
