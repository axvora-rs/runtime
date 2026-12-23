# Operations

Operational guidance for deploying, securing, observing, and stopping AXVORA
services built on this workspace.

## Purpose and scope

This section is authoritative for repository-local operational guidance: the
HTTP surface and its authorization expectations, trace propagation evidence,
the shutdown contract, and SLO definitions. Deployment-specific values (real
endpoints, approved targets, scrape configuration) belong to the deployment,
not to this repository.

## Documents by reader need

### HTTP surface and authorization

- [HTTP authorization and route inventory](HTTP_AUTHORIZATION.md) - the
  framework-owned routes, how service policy is enabled, what the host layer
  does and does not cover, and how to test every method and path.

### Observability and tracing

- [OTLP distributed trace propagation](OTLP_PROPAGATION.md) - the W3C
  `traceparent`/`tracestate` contract, the cross-process evidence test, its
  assertions, environment requirements, and remaining gaps.

### Reliability targets and alerting

- [SLOs](SLOS.md) - service SLOs, required instrumentation, Prometheus series
  contracts, rule verification, in-process objectives and error budgets, and
  known producer gaps.

### Lifecycle

- [Shutdown contract](SHUTDOWN_CONTRACT.md) - the signal, intake, drain,
  cancellation, idempotency, health, and observability expectations for
  deployable services.

## Machine-readable artifacts

These files are **machine-owned**, not prose documentation. They are the
Prometheus alert rules and their rule tests, and they are consumed by
`promtool`; do not hand-edit them without running the checks.

| Artifact | Role | Owner |
|---|---|---|
| [`slo-alerts.prometheus.yml`](slo-alerts.prometheus.yml) | Prometheus alerting rules for the SLOs (`AxvoraHighErrorRatio`, `AxvoraHighLatencyP99`, `AxvoraJobQueueLag`, `AxvoraStorageErrors`). | Maintained in this repository; validated with `promtool`. |
| [`slo-alerts.test.yml`](slo-alerts.test.yml) | Synthetic rule tests (low traffic, no traffic, missing error series). | Maintained in this repository; validated with `promtool`. |

Verification commands, run from this directory:

```sh
promtool check rules slo-alerts.prometheus.yml
promtool test rules slo-alerts.test.yml
```

The 2026-12-16 `promtool` result is recorded in [SLOS.md](SLOS.md); it was not
re-executed for this documentation change.

## Recommended reading order

1. [Shutdown contract](SHUTDOWN_CONTRACT.md) for lifecycle expectations.
2. [HTTP authorization and route inventory](HTTP_AUTHORIZATION.md) before
   exposing a service.
3. [SLOs](SLOS.md) before enabling alert rules.
4. [OTLP distributed trace propagation](OTLP_PROPAGATION.md) when wiring
   tracing.

## Related sections

- [Architecture](../architecture/index.md) - service communication and
  execution model.
- [Security](../security/index.md) - threats behind these controls.
- [Implementation status](../implementation-status.md) - verification state.

## Implementation sources

| Area | Source |
|---|---|
| Router, health routes, graceful serving | `crates/axvora-host/src/http.rs` |
| Shutdown handling and budgets | `crates/axvora-host/src/shutdown.rs`, `running.rs` |
| HTTP metrics and SLO recording | `crates/axvora-host/src/http_metrics.rs` |
| SLO objectives and error budgets | `crates/axvora-observability/src/slo/` |
| OTLP export and trace context | `crates/axvora-observability/src/otlp/`, `crates/axvora-api/src/trace_context.rs` |
| Bounded metrics registry | `crates/axvora-observability/src/metrics.rs` |

## Verification sources

| Evidence | Location |
|---|---|
| Authorization, tenant header, redaction | `crates/axvora-host/src/security_tests.rs` |
| Shutdown drain and cancellation | `crates/axvora-host/src/tests/shutdown.rs` |
| HTTP metrics and SLO recording | `crates/axvora-host/tests/http_metrics.rs`, `crates/axvora-host/src/tests/slo.rs` |
| Cross-process OTLP (Docker, `#[ignore]`d) | `crates/axvora-observability/tests/otlp_cross_process.rs` |
| Alert rules | `slo-alerts.prometheus.yml`, `slo-alerts.test.yml` via `promtool` |

The host security tests can be run with
`cargo test -p axvora-host --features security` from the repository root.

## Known limitations

- The framework does not open a metrics scrape listener or expose a public
  metrics route; deployments must provide an internal listener.
- Queue-lag and storage-error metric producers are still missing, so those
  alerts can be silently inactive (see [SLOS.md](SLOS.md)).
- The cross-process OTLP test requires Docker and is excluded from the default
  test run.
- Approved production SLO targets do not exist yet; the documented values are
  starting points.
