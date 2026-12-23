# Runtime threat model

**Component:** `runtime` (`axvora-host`, `axvora-api`, `axvora-communication`, `axvora-observability`, `axvora-resilience`)
**Parent model:** [../../../THREAT_MODEL.md](../../../THREAT_MODEL.md)

## Assets

- Authenticated request context: principal, tenant, roles.
- Session cookies and CSRF tokens.
- Service routes and their authorization policy.
- Structured logs, metrics and health output.
- Outbound connection targets and credentials.

## Trust boundaries

- Browser/API client -> HTTP host (TLS assumed at the edge, not terminated here).
- Host -> downstream services through `axvora-communication`.
- Host -> log/metric sinks (observability).
- Outbound HTTP -> external providers (egress policy is the boundary).

## Threats and controls

| STRIDE | Threat | Implemented control | Evidence |
|---|---|---|---|
| Spoofing | Unauthenticated request | Missing and invalid credentials get the same challenge | `missing_credentials_are_challenged`, `invalid_credentials_share_the_same_challenge` |
| Elevation of privilege | Route without authz | Authorization denies by default; route table covers methods/paths/roles | `authorization_denies_by_default`, `route_authorization_table_covers_methods_paths_and_roles` |
| Elevation of privilege | Security layer skipped | Layer guards all service routes, health stays public | `security_layer_guards_all_service_routes_but_keeps_health_public` |
| Spoofing | Tenant header forgery | Tenant header requires authenticated tenant claim and must match the principal; missing tenant is a client error | `tenant_header_requires_an_authenticated_tenant_claim`, `tenant_header_must_match_the_principal`, `missing_tenant_is_a_client_error` |
| Information disclosure | Secrets in logs | Structured redaction for sensitive fields in JSON/compact/pretty; DLP redacts content in every format; oversized records bounded and fail closed | `json_output_redacts_sensitive_fields`, `pretty_output_redacts_sensitive_fields`, `dlp_policy_redacts_content_in_every_format`, `oversized_json_records_are_bounded_and_fail_closed` |
| Information disclosure | Principal/tenant in Debug output | Request-context Debug redacts principal and tenant | `request_context_debug_output_redacts_principal_and_tenant` |
| Tampering | SSRF / egress to unintended host | Egress policy validates the actual connection target and rechecks dynamically resolved hosts; plain HTTP rejected outside loopback; auth redacted | `egress_network_policy_validates_the_actual_connection_target`, `egress_policy_rechecks_dynamically_resolved_hosts`, `endpoint_rejects_plain_http_outside_loopback_and_redacts_authentication` |
| Tampering | Path traversal in operation paths | Absolute, traversal and dynamic-query paths rejected | `operation_paths_reject_absolute_traversal_and_dynamic_queries` |
| Denial of service | Resource exhaustion | Request/response body limits, per-service concurrency limit, circuit breaker, rate limiter, timeouts | `request_body_limit_is_enforced_before_network_io`, `per_service_concurrency_limit_is_enforced`, `circuit_opens_after_threshold_and_recovers`, `rate_limiter_refills_and_rejects_over_budget`, `concurrency_limiter_rejects_when_queue_is_full` |

## Residual risks / gaps

- `/health`, `/health/live`, `/health/ready` and `/metrics` are unauthenticated;
  they must stay on an internal interface (accepted in the root model, I4).
- The security layer is opt-in; per-route policy coverage is not proven by an
  inventory test (root model E1).
- Redaction of structured fields does not inspect secrets embedded in free-form
  message text (root model I1).
- Library-level resilience controls exist; adoption by each deployed service is
  not verified.

**Reviewed:** 2026-12-22
