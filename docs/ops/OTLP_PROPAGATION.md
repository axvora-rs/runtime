# V-COMP-07 distributed trace propagation evidence

Requirement: `V-COMP-07` "Distributed traces" (`note/vision/registry.json`), runtime repository.
Blocker addressed: "Cross-process propagation unverified".

## What was added

- `Span::traceparent()` injects this span's W3C Trace Context (`00-<trace-id>-<span-id>-01`).
- `Span::remote_child(name, traceparent)` extracts a remote context: it validates the
  exact 55-byte version-00 form (lowercase hex, non-zero ids) and starts a child span
  with the remote trace id and the remote span id as `parent_span_id`.
  Malformed or oversized input is rejected, never truncated, and errors are redacted.
- `crates/axvora-observability/tests/otlp_cross_process.rs` starts a stock
  `otel/opentelemetry-collector` container on loopback-only dynamic ports and runs two
  independent child processes from the test binary:
  - a client that starts `client.dispatch`, sends `traceparent`/`tracestate` over
    loopback HTTP for `/orders/123?token=secret`, and exports its span;
  - a service that receives the request, starts `service.handle` via
    `Span::remote_child`, and exports its span.
  Both processes export OTLP/JSON through `OtlpHttpExporter` (no vendor SDK). The
  collector writes received traces to a mounted file, which the test parses.

## Assertions

- The two exported spans share one `traceId`.
- The service span's `parentSpanId` equals the client span's `spanId`.
- The client's emitted `traceparent` matches the exported client ids.
- `tracestate` (`axvora=propagation-test`) crosses the process boundary intact.
- Bounded context: exactly two resource attributes (both `service.name`), exactly two
  spans, allowlisted span names, at most 16 attributes per span, string values at most
  256 bytes, no status messages, and no attribute key/value containing tenant ids,
  principals, user/email/token/secret/cookie/session data, URLs, query strings,
  payloads, SQL, or error text. The concrete request target and `token=secret` must not
  appear anywhere in the exported spans.

## Environment

- Docker daemon required (live test is `#[ignore]`d).
- `AXVORA_OTLP_COLLECTOR_IMAGE` overrides the collector image
  (default `otel/opentelemetry-collector:0.167.0`).
- Collector container is stopped in `Collector::stop` and in its `Drop` guard; the
  scratch directory is removed afterwards. Child processes are the same test binary,
  selected with `--exact <test> --nocapture` and `AXVORA_OTLP_CHILD_ROLE`.

## Commands and results (2026-12-22)

```sh
cargo fmt --all -- --check
# pass (exit 0)

cargo clippy -p axvora-observability --all-targets --all-features -- -D warnings
# pass (exit 0)

cargo test -p axvora-observability --all-features
# 44 lib tests passed; 3 metric_families passed; otlp_cross_process: 2 passed, 1 ignored

cargo test -p axvora-observability
# default features: 13 lib tests passed; 3 metric_families passed

cargo test -p axvora-observability --all-features \
  --test otlp_cross_process -- --ignored --nocapture
# ok, 1 passed; run 3 times consecutively, all passed (~0.3 s each)
```

## Remaining gaps

- `tracestate` is verified at the process boundary but is not represented on exported
  OTLP spans (the `Span` model carries no `traceState` field).
- The live test needs Docker and is therefore not part of the default test run; CI must
  invoke it explicitly like the other live-conformance tests.
- Wiring `OtlpHttpExporter`/`BatchSpanProcessor` into the host runtime is outside this
  requirement's evidence.
