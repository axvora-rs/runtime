# HTTP authorization and route inventory

## Framework-owned routes

The host composes the following routes in `axvora-host/src/http.rs`.

| Route | Policy |
|---|---|
| `GET` and `HEAD /health/live` | Public liveness probe, including when host security is enabled. |
| `GET` and `HEAD /health/ready` | Public readiness probe, including when host security is enabled. |
| Registered `HttpService` routes | Application-owned policy by default. With the `security` feature and `AxvoraBuilder::security` configured, the host applies the supplied `SecurityLayer` to every registered service router. |

The probes return component names and health states. Provider diagnostic details
are omitted from their response bodies. Restrict network access to probes when
those names or states are sensitive. The host does not install a public metrics
or OpenAPI endpoint. OpenAPI generation is an explicit API/CLI action (`Axvora::openapi_document()` / `RunningAxvora::openapi_document()` behind the `openapi` feature, or `axvora api openapi`); no OpenAPI document or UI is served automatically. Any routes added after `Axvora::into_router` need their own authorization review.

## Enable and verify service policy

Enable `axvora-host`'s `security` feature and call `AxvoraBuilder::security` with
a `SecurityLayer` in each application that requires host-enforced protection.
Supply a token verifier and a `RequestAuthorizer` that explicitly denies every
unmatched method and path. Missing or invalid bearer credentials return 401.
Authenticated requests denied by the authorizer return 403. When a tenant
resolver is configured, its result must match the authenticated principal's
tenant claim. Domain operations still need their own authorization and tenant
checks at the use-case and persistence boundaries.

The configured host layer requires authentication before evaluating policy.
It does not support anonymous service routes within a guarded service router.
If an application needs public endpoints, review the composition explicitly
and protect all other routes; do not assume that a path-based allow decision
bypasses authentication. Non-HTTP entry points require their own checks.

Use `Axvora::openapi_document()` (or `RunningAxvora::openapi_document()`, `openapi` feature) to generate an OpenAPI 3.1 document from declared service route contracts plus host health probes. The same generation logic is used by `axvora api openapi` for manifest-exported service contracts (without host runtime health routes). The source is each service's declared route contract; Axum routers cannot be introspected by the host, so compare contracts against the actual registered routers and exercise the real composed router in application tests. Operations without declared request/response contracts are marked incomplete. The generated document does not establish authorization coverage and must not be treated as proof that a route is protected.

For every method and route, test the intended public or protected policy,
including `HEAD`, parameterized paths, and alternate methods. For protected
routes, cover missing and invalid credentials, a valid principal without
permission, and an authorized principal. For tenant-scoped routes, also test
missing and mismatched tenant claims. Verify the handler and storage layer
reject cross-tenant access. The host's own regression tests can be run with
`cargo test -p axvora-host --features security` from the runtime checkout.
