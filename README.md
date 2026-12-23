<div align="center">

# AXVORA Runtime

**Application hosting, HTTP API primitives, service communication, observability and resilience.**

[![crates.io](https://img.shields.io/crates/v/axvora-host?style=flat-square)](https://crates.io/crates/axvora-host)
[![docs.rs](https://img.shields.io/docsrs/axvora-host?style=flat-square)](https://docs.rs/axvora-host)
[![License](https://img.shields.io/badge/License-Apache%202.0-2563eb?style=flat-square)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.94-d97706?style=flat-square)](Cargo.toml)

[Framework](https://github.com/axvora-rs/axvora) · [Examples](https://github.com/axvora-rs/integration) · [Implementation status](https://github.com/axvora-rs/axvora/blob/master/docs/implementation-status.md)

</div>

---

Application hosting, HTTP API primitives, service communication, observability and resilience for AXVORA.

## Install

```toml
[dependencies]
axvora-host = "0.2.1"            # application composition and lifecycle
axvora-api = "0.2.1"             # RFC 9457 problems, validation, pagination
axvora-communication = "0.2.1"   # typed service calls, optional HTTP transport
axvora-observability = "0.2.1"   # bounded metrics, health, Prometheus exposition
axvora-resilience = "0.2.1"      # circuit breakers, rate limiting, timeouts
```

Requires Rust 1.94 or newer. Pre-1.0: APIs may change between minor releases.

Notable features: `axvora-host` — `security`, `session`, `csrf`, `service-http`, `service-communication`, `request-debug`, `ai-config`, `crypto`, `health`, `oidc`; `axvora-communication` — `http`; `axvora-observability` — `logging`, `otlp-http`, `request-debug`. Provider features stay opt-in.

## Verification

Operational guidance includes [HTTP authorization and route inventory](docs/ops/HTTP_AUTHORIZATION.md)
and [SLO instrumentation](docs/ops/SLOS.md).

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

## Support & community

- Questions and ideas: [GitHub Discussions on axvora](https://github.com/axvora-rs/axvora/discussions)
- Bugs and docs fixes: reporting guidance in the [axvora repository](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md#reporting-bugs); please check the repository-local `AGENTS.md` and the [contribution guide](https://github.com/axvora-rs/axvora/blob/master/CONTRIBUTING.md) first.
- Security issues: follow the [security policy](https://github.com/axvora-rs/axvora/blob/master/SECURITY.md); do not open a public issue with exploit details.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Release notes

See [CHANGELOG.md](CHANGELOG.md) for version changes.
