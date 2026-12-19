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
or OpenAPI endpoint. Any routes added after `Axvora::into_router` need their own
authorization review.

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

Use `Axvora::openapi_document()` to list declared service routes alongside the
host probes. Its source is each service's route contract. Axum routers cannot
be introspected by the host, so compare those contracts against the actual
registered routers and exercise the real composed router in application tests.
The generated document does not establish authorization coverage.

For every method and route, test the intended public or protected policy,
including `HEAD`, parameterized paths, and alternate methods. For protected
routes, cover missing and invalid credentials, a valid principal without
permission, and an authorized principal. For tenant-scoped routes, also test
missing and mismatched tenant claims. Verify the handler and storage layer
reject cross-tenant access. The host's own regression tests can be run with
`cargo test -p axvora-host --features security` from the runtime checkout.
