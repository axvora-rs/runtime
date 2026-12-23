# Security

Threats, trust boundaries, implemented controls, and residual risk for the
`runtime` workspace.

## Purpose and scope

This section is authoritative for repository-local security documentation:
what the runtime protects, where its trust boundaries are, which controls exist,
and what remains accepted or unverified. It does not replace the coordinator's
cross-repository security policy or the framework-level guarantees in
`axvora/docs/`.

## Documents

| Document | What it answers |
|---|---|
| [Runtime threat model](threat-model.md) | Assets, trust boundaries, STRIDE threats with implemented controls and test evidence, and residual risks. Reviewed 2026-12-22. |

## Recommended entry points

- Start with [threat-model.md](threat-model.md) for the boundary map and the
  residual-risk list.
- Then read the matching controls in the [operations index](../ops/index.md),
  especially [HTTP authorization](../ops/HTTP_AUTHORIZATION.md).
- Check [implementation-status.md](../implementation-status.md) before treating
  any control as verified.

## Related standards and governance

| Source | Relationship |
|---|---|
| [SECURITY.md](../../SECURITY.md) | Vulnerability reporting process and the dependency exception register. |
| Coordinator documentation layer, `docs/security/` | Cross-repository security policy. It lives in the coordinator checkout and is not published as a repository; referenced by name and path only. |
| `ARCHITECTURE_STANDARDS.md` and `QUALITY_GATES.md` (ecosystem root) | Ecosystem-wide architecture and quality constraints, including tenancy, error handling, and no-`unsafe` rules. |
| `THREAT_MODEL.md` (ecosystem root) | Parent threat model referenced by the runtime threat model. Present only in the coordinator checkout. |
| [axvora framework documentation (unreleased)](https://github.com/axvora-rs/axvora/blob/master/docs/index.md) | Framework-level security guarantees and boundaries. |

## Implementation sources

| Area | Source |
|---|---|
| Host authentication, authorization, tenant header | `crates/axvora-host/src/security.rs` |
| Sessions, CSRF, OIDC login | `crates/axvora-host/src/session.rs`, `csrf.rs`, `oidc_login/` |
| Egress policy and endpoint validation | `crates/axvora-communication/src/egress.rs`, `http/mod.rs` |
| Log redaction and sensitive fields | `crates/axvora-observability/src/logging/`, `sensitive.rs` |
| Consent and telemetry categories | `crates/axvora-observability/src/consent/` |
| Request context | `crates/axvora-observability/src/request.rs` |

## Verification sources

| Evidence | Location |
|---|---|
| Authentication challenge, default-deny authorization, tenant header | `crates/axvora-host/src/security_tests.rs` |
| Session cookie and rotation | `crates/axvora-host/tests/session_cookie.rs` |
| OIDC state/nonce substitution | `crates/axvora-host/src/oidc_login/tests.rs` |
| Log redaction and DLP | `crates/axvora-observability/src/logging/tests.rs` |
| Consent suppression | `crates/axvora-observability/src/consent/tests.rs`, `crates/axvora-host/tests/consent.rs` |
| Egress and SSRF checks | `crates/axvora-communication/src/egress.rs`, `http/tests.rs` |
| Resilience controls | `crates/axvora-resilience/src/tests.rs` |

Applicable command (not executed for this documentation change):

```sh
cargo test -p axvora-host --features security
cargo test --workspace --all-features
```

## Known limitations

The threat model records these residual risks:

- Health and metrics routes are unauthenticated and must stay on an internal
  interface.
- The security layer is opt-in, and per-route policy coverage is not proven by
  an inventory test.
- Structured-field redaction does not inspect secrets embedded in free-form
  message text.
- Library-level resilience controls exist, but each deployed service's adoption
  is not verified.

Verification status in this section is evidence-based: test names are cited, but
no test was executed for this documentation change.
