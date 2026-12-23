# Typed service communication

`axvora-communication` keeps request and response types in the application and
delegates delivery through a replaceable `ServiceTransport`. Its core contract
has no HTTP dependency. The optional `http` crate feature supplies the
`HttpServiceTransport`; the facade exposes it through `service-http`, while
`service-communication` enables only the contract and host injection.

Each call type declares a stable target service and a fixed relative operation
path:

```rust,ignore
use axvora::communication::ServiceCall;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
struct ReadOrder {
    id: String,
}

#[derive(Deserialize, Serialize)]
struct OrderResult {
    status: String,
}

impl ServiceCall for ReadOrder {
    type Response = OrderResult;
    const SERVICE_ID: &'static str = "orders";
    const PATH: &'static str = "v1/orders/read";
}
```

Operation paths are restricted to static relative ASCII segments. Calls use
JSON and do not retry automatically because the client cannot know whether a
timed-out write committed.

## In-process provider

`InProcessServiceTransportBuilder` maps each typed call contract to an async
handler. The request contract must also implement `Deserialize`; the handler
response must implement `Serialize`. Shared application state can be captured
by the handler closure:

```rust,ignore
let transport = InProcessServiceTransportBuilder::default()
    .operation::<ReadOrder, _, _>(move |request| async move {
        order_service.read(request.id).await
    })?
    .build()?;
let client = ServiceClient::new(transport);
```

At the application composition root, register handlers directly on
`AxvoraBuilder` instead of assembling the transport manually:

```rust,ignore
let application = AxvoraBuilder::new()
    .in_process_operation::<ReadOrder, _, _>(move |request| async move {
        order_service.read(request.id).await
    })?
    .configuration(config)?
    .register_http(OrdersService)
    .build()?;
```

The host injects the resulting client only into services that declare
`communication.service_client`. Local handlers take precedence. If the local
transport has no provider for a target service, calls fall through to the
configured client (for example, the static HTTP endpoint map); a missing local
operation or any other local error is returned without trying another
transport.

The provider defaults to 1 MiB request and response limits and 64 active
handlers. Applications can set each budget; over-limit responses and direct
transport requests are rejected, and calls beyond the concurrency limit fail
with `Overloaded` without waiting. Handler cancellation releases its slot.

## HTTP provider

Enable `service-http` on the `axvora` facade. Add endpoints to `axvora.toml`;
the host resolves profiles and `${ENV_VAR}` references, then builds the client
at the application composition root:

```rust,ignore
use axvora::{AxvoraBuilder, ApplicationConfig};

let config = ApplicationConfig::parse(&std::fs::read_to_string("axvora.toml")?)?;
let application = AxvoraBuilder::new()
    .configuration(config)?
    .register_http(OrdersService)
    .build()?;
```

Store credentials in the environment or a secret provider and never print
them. The endpoint rejects plain HTTP outside loopback, user info, queries, and
fragments. Redirects are disabled. The provider enforces a 10-second default
deadline, a 1 MiB request serialization limit, a 1 MiB response limit, and 64
in-flight calls per service unless overridden. The deadline includes waiting
for a concurrency slot. Non-success statuses are surfaced without response
bodies. Transport errors omit URLs and payloads.

Keep one credential per service. `HttpServiceTransport::rotate_bearer_token`
replaces a single service credential at runtime; in-flight requests keep the
credential they already read, and later requests use the new value. Rotation
never returns or logs the token. `DynamicServiceDiscovery` similarly allows
endpoint and health updates while requests are running: an `Unavailable`
service is rejected before a connection is attempted, and an updated endpoint
is used by the next request without rebuilding the transport.

For a private service CA, add its DER certificate with
`HttpServiceTransportBuilder::trusted_root_certificate_der`. AXVORA merges it
with the existing trust store; certificate-chain and server-name checks stay
enabled. The host's `remote_services` configuration currently uses the default
trust store, so applications needing a private CA must construct and inject a
custom `ServiceClient` at the composition root.

Services declaring `communication.service_client` as a required capability
receive a `ServiceClient` resource under
`axvora-communication::SERVICE_CLIENT_RESOURCE` during `Service::start`.
Optional capability declarations receive it when the application configured a
client. Services can clone and retain the handle for later use. Applications
may supply another `ServiceTransport` implementation through the same typed
client.

The HTTP provider uses an explicit endpoint map loaded at process startup and
caller-defined server routes. The in-process provider dispatches only
registered service/path pairs. The host can compose both providers with
service-level fallback as described above. Loopback TLS tests verify both a trusted chain
with a matching IP identity and rejection of a trusted certificate with the
wrong identity. It does not refresh credentials, create typed server routes,
translate dependencies during extraction, or provide dynamic service
discovery, mTLS, gRPC, or contract version negotiation. Those features must
preserve the same failure and authorization boundaries.
