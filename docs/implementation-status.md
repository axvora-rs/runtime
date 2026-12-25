# Implementation status

| Field | Value |
|---|---|
| Scope | The `runtime` workspace: `axvora-api`, `axvora-communication`, `axvora-host`, `axvora-observability`, `axvora-resilience` |
| Snapshot date | 2026-12-23 |
| Version sources | workspace `0.2.1` (`Cargo.toml`); crates.io max `0.2.0`; git tags `v0.0.1`; release-policy line `0.2.1` authoritative (maintainer decision 2026-12-23) |
| Profile | Advanced |
| Authority | Source code, tests, and manifests are authoritative. This table is a dated snapshot; if it disagrees with the source, the source wins and the discrepancy is reported (DA-K3, DA-K4). |

Status vocabulary (DA-K2): implementation is one of `planned`, `partial`,
`implemented`, `deprecated`, `removed`; verification is one of `unverified`,
`partially verified`, `verified`.

**No row is `verified`.** DA-V4 reserves `verified` for tests actually executed
for the change that makes the claim. No `cargo` command was run for this
documentation-only snapshot, so rows with cited tests are `partially verified`
at most. `unverified` means no test evidence was identified or executed.

## Capabilities

| Capability | Implementation | Verification | Evidence | Source |
|---|---|---|---|---|
| HTTP problem responses, validation, pagination, request IDs | implemented | partially verified | `crates/axvora-api/src/lib.rs` tests `problem_uses_status_and_canonical_title`, `validation_errors_are_actionable`, `pagination_defaults_and_rejects_oversized_limits`, `request_id_is_bounded` | `crates/axvora-api/src/lib.rs` |
| ETag and conditional requests | implemented | partially verified | `crates/axvora-api/src/etag.rs` tests `if_match_uses_strong_comparison`, `precondition_statuses_map_to_http` | `crates/axvora-api/src/etag.rs` |
| Idempotency middleware and bounded memory store | implemented | partially verified | `crates/axvora-api/src/idempotency/tests.rs` `repeated_requests_replay_the_first_response`, `requests_with_keys_fail_closed_without_a_trusted_scope`; `store_tests.rs` `memory_store_rejects_new_entries_at_capacity_and_tombstones_large_responses` | `crates/axvora-api/src/idempotency/` |
| Health aggregation and readiness/liveness scopes | implemented | partially verified | `crates/axvora-api/src/health_tests.rs` `readiness_hides_component_error_detail_and_reports_down`, `shutdown_marks_readiness_down_without_failing_liveness`; `crates/axvora-observability/src/tests.rs` `readiness_and_liveness_use_distinct_scopes` | `crates/axvora-api/src/health.rs`, `crates/axvora-observability/src/health.rs` |
| Typed service call contract and in-process transport | implemented | partially verified | `crates/axvora-communication/src/lib_tests.rs` `client_round_trips_typed_contract_through_transport`, `operation_paths_reject_absolute_traversal_and_dynamic_queries`; `in_process/tests.rs` `dispatches_a_typed_call_to_its_registered_handler`, `concurrent_handlers_are_bounded_and_excess_calls_fail_fast` | `crates/axvora-communication/src/lib.rs`, `in_process/` |
| HTTP service transport (feature `http`) | implemented | partially verified | `crates/axvora-communication/src/http/tests.rs` `http_transport_sends_bearer_auth_and_round_trips_typed_json`, `trusted_root_accepts_a_valid_server_chain_and_ip_identity`, `per_service_concurrency_limit_is_enforced`, `endpoint_rejects_plain_http_outside_loopback_and_redacts_authentication` | `crates/axvora-communication/src/http/` |
| Egress policy and endpoint discovery | implemented | partially verified | `egress.rs` tests `internal_ranges_are_denied_by_default_unless_explicitly_allowed`, `rebinding_to_a_denied_network_is_rejected`; `discovery.rs` `dynamic_discovery_reflects_runtime_updates_and_is_bounded`, `health_gates_resolution_without_discarding_the_endpoint` | `crates/axvora-communication/src/egress.rs`, `discovery.rs` |
| Application composition and dependency-graph validation | implemented | partially verified | `crates/axvora-host/src/tests/builder.rs` `reports_dependency_cycles`, `starts_dependencies_before_dependents`, `required_service_client_capability_requires_a_configured_provider` | `crates/axvora-host/src/builder.rs`, `service_graph.rs` |
| Service lifecycle: startup ordering, bounded shutdown and drain | implemented | partially verified | `crates/axvora-host/src/tests/shutdown.rs` `graceful_server_drain_obeys_the_shutdown_budget`, `shutdown_timeout_reports_blocked_hook_and_continues_cleanup`; `startup.rs` `starts_and_stops_services_in_dependency_order`, `startup_timeout_cleans_up_a_partially_started_service` | `crates/axvora-host/src/application.rs`, `running.rs`, `shutdown.rs`, `http.rs`; contract in `docs/ops/SHUTDOWN_CONTRACT.md` |
| Configuration parsing, profiles, and integrity | implemented | partially verified | `crates/axvora-host/src/configuration/tests.rs` `applies_selected_profile_as_a_deep_overlay`, `tampered_digest_is_rejected`, `secrets_are_excluded_from_the_digest_and_error_output`, `reseal_accepts_intentional_test_isolation_mutations` | `crates/axvora-host/src/configuration/` |
| Host security layer: authentication, default-deny authorization, tenant header (feature `security`) | implemented | partially verified | `crates/axvora-host/src/security_tests.rs` `authorization_denies_by_default`, `missing_credentials_are_challenged`, `tenant_header_must_match_the_principal`, `route_authorization_table_covers_methods_paths_and_roles` | `crates/axvora-host/src/security.rs`; `docs/ops/HTTP_AUTHORIZATION.md`; `docs/security/threat-model.md` |
| Sessions, CSRF, and OIDC login (features `session`, `csrf`, `oidc`) | implemented | partially verified | `crates/axvora-host/tests/session_cookie.rs` `session_rotation_invalidates_previous_token`, `require_session_rejects_anonymous_requests`; `crates/axvora-host/src/oidc_login/tests.rs` `state_substitution_is_rejected_and_consumed`, `nonce_substitution_is_rejected` | `crates/axvora-host/src/session.rs`, `csrf.rs`, `oidc_login/` |
| HTTP metrics and SLO recording | implemented | partially verified | `crates/axvora-host/tests/http_metrics.rs` `records_status_and_duration_without_path_labels`, `full_registry_does_not_change_responses_and_reports_failed_writes`; `crates/axvora-host/src/tests/slo.rs` `server_errors_raise_burn_rate_and_exhaust_the_budget`, `slo_labels_are_bounded_and_capture_no_pii` | `crates/axvora-host/src/http_metrics.rs` |
| SLO objectives, error budgets, and alert rules | implemented | partially verified | `crates/axvora-observability/src/slo/tests.rs` `budget_exhaustion_is_reported_at_exactly_the_allowed_errors`, `labels_are_bounded_and_carry_no_free_form_data`, `poisoned_lock_is_recovered`; `docs/ops/SLOS.md` records a passing `promtool` run on 2026-12-16 (not re-run) | `crates/axvora-observability/src/slo/`, `docs/ops/slo-alerts.prometheus.yml`, `docs/ops/slo-alerts.test.yml` |
| Bounded metrics registry and Prometheus exposition | implemented | partially verified | `crates/axvora-observability/src/tests.rs` `renders_counters_gauges_and_histograms`, `rejects_invalid_names_and_bounds_series`; `crates/axvora-observability/tests/metric_families.rs` `collisions_match_rendered_sample_names_in_both_orders` | `crates/axvora-observability/src/metrics.rs` |
| Structured logging with redaction and DLP | implemented | partially verified | `crates/axvora-observability/src/logging/tests.rs` `json_output_redacts_sensitive_fields`, `pretty_output_redacts_sensitive_fields`, `dlp_policy_redacts_content_in_every_format`, `oversized_json_records_are_bounded_and_fail_closed` | `crates/axvora-observability/src/logging/` |
| Telemetry consent categories and suppression | implemented | partially verified | `crates/axvora-observability/src/consent/tests.rs` `non_essential_telemetry_is_suppressed_without_consent`, `categories_are_closed_and_labelled`; `crates/axvora-host/tests/consent.rs` `withdrawal_suppresses_non_essential_telemetry_and_keeps_essential` | `crates/axvora-observability/src/consent/`, `crates/axvora-host/src/http_metrics.rs` |
| Anomaly detection with bounded alerts | implemented | partially verified | `crates/axvora-observability/src/anomaly/tests.rs` `detects_anomalies_at_the_threshold`, `invalid_config_is_rejected_without_panicking`; `crates/axvora-host/src/tests/anomaly.rs` `live_http_path_raises_bounded_anomaly_alerts` | `crates/axvora-observability/src/anomaly.rs` |
| OTLP trace export and W3C trace context (feature `otlp-http`) | implemented | partially verified | `crates/axvora-observability/src/otlp/tests.rs` `remote_traceparent_links_a_child_span_across_processes`, `exporter_timeout_is_configurable_and_clamped`; the Docker cross-process test `crates/axvora-observability/tests/otlp_cross_process.rs` is `#[ignore]`d, recorded 2026-12-22 in `docs/ops/OTLP_PROPAGATION.md` | `crates/axvora-observability/src/otlp/`, `crates/axvora-api/src/trace_context.rs` |
| Resilience: circuit breaker, rate limiting, bounded concurrency, timeout | implemented | partially verified | `crates/axvora-resilience/src/tests.rs` `circuit_opens_after_threshold_and_recovers`, `rate_limiter_refills_and_rejects_over_budget`, `concurrency_limiter_rejects_when_queue_is_full`, `timeout_is_explicit` | `crates/axvora-resilience/src/` |
| AI provider configuration resolution (feature `ai-config`) | implemented | partially verified | `crates/axvora-host/tests/ai_configuration.rs` `ai_configuration_resolves_endpoint_and_environment_overrides_without_resolving_secret_refs`, `ai_configuration_rejects_unknown_secrets_and_unsafe_provider_endpoints`, `local_ai_endpoint_accepts_ipv4_and_ipv6_loopback_hosts` | `crates/axvora-host/src/ai_config/`; design in `docs/superpowers/specs/2026-12-15-unsloth-provider-design.md` |
| OpenAPI document of declared service routes (feature `openapi`, Utoipa-generated) | implemented | partially verified | `crates/axvora-host/src/openapi.rs` tests `validates_conflicts_and_invalid_contracts_without_openapi_feature`, `normalizes_legacy_param_segments`, and (feature `openapi`) `generates_deterministic_document_with_health_and_params`, `blank_title_falls_back_and_version_is_explicit`, `named_resource_v1_generates_schemas_and_responses`, `service_contract_document_omits_host_health_routes`, `named_resource_v1_rejects_shape_mismatch`; `docs/ops/HTTP_AUTHORIZATION.md` notes the document does not establish authorization coverage or expose an endpoint | `crates/axvora-host/src/openapi.rs` |
| Queue-lag and storage-error metric producers | planned | unverified | `docs/ops/SLOS.md` states these producers are still required and that missing series can make alerts silently inactive | `docs/ops/SLOS.md`, `docs/ops/slo-alerts.prometheus.yml` |
| Registry render/export endpoint for scraping | planned | unverified | `docs/ops/SLOS.md` lists exporting the registry output as remaining producer work; deployments must provide an internal listener | `docs/ops/SLOS.md` |

## Cross-cutting notes

- **Feature matrix.** `axvora-host` gates `security`, `session`, `csrf`,
  `oidc`, `health`, `crypto`, `service-communication`, `service-http`,
  `ai-config`, and `request-debug`; `axvora-communication` gates `http`;
  `axvora-observability` gates `logging`, `otlp-http`, and `request-debug`.
  Tests cited above require their feature to be enabled, so a default build does
  not exercise all rows.
- **Live tests.** Docker-backed tests are `#[ignore]`d and are not part of
  `cargo test`; the 2026-12-22 OTLP result is recorded evidence, not a re-run.
- **Alerting.** The `promtool` result is dated evidence (DA-K5). It verifies the
  rule expressions against synthetic series, not application instrumentation or
  scraping.
- **No SLO targets are approved.** The values in `docs/ops/SLOS.md` are
  starting points, not production commitments.
- **Docs-only change.** No source, manifest, or test file was modified for this
  snapshot.
