# AXVORA SLOs (initial)

These SLOs are starting points; tune thresholds per deployment.

## Service SLOs

| SLO | Target | Alert |
|---|---|---|
| HTTP availability (non-5xx) | 99.9% over 30d | `AxvoraHighErrorRatio` (>2% for 10m) |
| HTTP latency p99 | < 1s over 5m windows | `AxvoraHighLatencyP99` |
| Job queue lag | < 5m | `AxvoraJobQueueLag` |
| Storage operation success | error rate < 0.1/s sustained | `AxvoraStorageErrors` |

## Required instrumentation

These rules require producers and a Prometheus scrape endpoint. HTTP recording
is opt-in through `AxvoraBuilder::http_metrics` and `HttpMetrics`. Queue and
storage metrics still require application producers. The framework does not
open a scrape listener or expose a public metrics route. Missing series can
make alerts silently inactive. Verify the actual scrape output before enabling
the rules in a deployment.

Create an `Arc<axvora_observability::Metrics>` with sufficient series capacity,
wrap it in `Arc<axvora_host::HttpMetrics>`, and pass a clone to
`AxvoraBuilder::http_metrics`. Render the same registry with
`Metrics::render_prometheus` on an access-controlled internal listener. Reserve
one series per distinct HTTP status plus one histogram and space for other
metrics. Export or monitor `HttpMetrics::recording_errors()` separately so a
full registry cannot silently invalidate the SLOs.

The host records completed responses, including health, fallback and
middleware-rejected requests. Duration measures time until response headers
are available and excludes streamed response bodies. Cancelled requests that
never produce a response are not recorded. The only HTTP label is status.

| Prometheus series | Producer contract |
|---|---|
| `axvora_http_requests_total` | The opt-in host layer increments `axvora_http_requests` for every completed response. The bounded three-digit `status` label includes values such as `200` or `503`. |
| `axvora_http_request_duration_seconds_bucket` | The opt-in host layer observes elapsed seconds under `axvora_http_request_duration_seconds`. The registry adds `le` to histogram buckets, including `+Inf`. Retain the default 1s bucket for the latency rule. |
| `axvora_jobs_queue_lag_seconds` | Set a gauge to the age of the oldest ready job in seconds per bounded queue label. Set it to zero when the queue is empty. |
| `axvora_storage_operation_errors_total` | Increment `axvora_storage_operation_errors` for each failed operation, using bounded operation and provider labels. |

Use route templates and bounded labels if adding HTTP dimensions. Avoid URLs,
tenant identifiers, object keys and other unbounded or sensitive values. Bind
`/health` and `/metrics` to an internal listener. The HTTP error ratio uses the
actual request rate, including below one request per second. With no traffic,
the ratio does not trigger an alert.

## Rule verification

Run `promtool check rules slo-alerts.prometheus.yml` and
`promtool test rules slo-alerts.test.yml` from this directory. The test data is
synthetic and covers low traffic, no traffic and a missing error series.
See the [Prometheus rule-testing guide](https://prometheus.io/docs/prometheus/latest/configuration/unit_testing_rules/).

On 2026-12-16, `promtool` 3.17.0 checked all four rules and passed the three
synthetic cases. The low-traffic case failed when the previous denominator
clamp was restored in an isolated copy. The checks used a network-disabled
container from `prom/prometheus@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c`.
These checks do not verify application instrumentation or scraping.

## In-process objectives and error budgets

`axvora_observability` provides the typed form of the objectives above:

- `SloObjective` combines a `ServiceLabel` (closed set: host, query, storage,
  jobs, ai), a `SloKind` (availability, or latency with a millisecond
  threshold), a target in basis points, and a window in seconds. Targets must
  be `1..=10_000` bp, windows `60s..=90d`, and latency thresholds
  `1ms..=1h`; anything else is rejected with `InvalidSloConfig`.
- `default_objectives()` yields the documented starting points: availability
  at 99.90% and latency at 99.00% within 1s, both over 30 days, for every
  service. **These defaults are starting points, not approved production
  SLOs.** Tune them per deployment and record the agreed targets before
  relying on them.
- `ErrorBudgetTracker` records `Good`/`Bad` events on a monotonic timestamp and
  derives, over the rolling window: allowed bad events
  (`total * (1 - target)`), remaining budget, error ratio, and burn rate
  (fixed point, 1000 = exactly on budget). Its state is `healthy`,
  `exhausted` (budget exactly consumed), or `breached`.
- Retained events are bounded by the window and by
  `MAX_SLO_WINDOW_EVENTS` (4096) or a smaller explicit capacity. Arithmetic
  saturates and a poisoned lock is recovered, so recording cannot panic.
- Labels are `slo_service`, `slo_kind`, and `slo_state`, all from closed enums.
  No tenant, principal, route, object key, or other free-form or sensitive
  value can enter a label. `ErrorBudgetTracker::publish` exports
  `axvora_slo_error_budget_remaining_permille` and
  `axvora_slo_burn_rate_milli` gauges (at most two series per objective).

The host HTTP middleware now feeds real traffic when SLO tracking is enabled:
`HttpMetrics::with_slo(service)` registers the default availability and
latency objectives, and `HttpMetrics::with_slo_objectives` accepts validated
custom objectives (at most `MAX_HTTP_SLO_OBJECTIVES`). Every completed request
records one event per objective - availability counts a `5xx` as bad, latency
counts a `5xx` or a request slower than the threshold as bad - and republishes
the gauges through the same registry as the HTTP counters. Recording is
best-effort: it never changes the response, a poisoned tracker lock is
recovered, and metric write failures are counted in
`HttpMetrics::recording_errors`. SLO bookkeeping is
`ConsentCategory::Operational`, so a withdrawn consent suppresses it.

Remaining producer work: export the registry's rendered output, and add
application producers for queue lag and storage errors. The tracker does not
scrape, ship, or open a listener.
