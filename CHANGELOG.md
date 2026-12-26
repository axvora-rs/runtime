# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.3] - 2026-12-26

Engineering quality & release checkpoint. Patch-line candidate on top of published `0.2.2`.

### Fixed

- In-memory idempotency store now expires stuck in-flight claims after a
  bounded TTL (unreplayable tombstones, never `Proceed`), preventing
  capacity leaks and duplicate execution after unknown outcomes. OIDC login
  handling hardened.

### Known limitations

- `cargo semver-checks` vs published `0.2.2` flags `axvora-host` OpenAPI
  document types (`OpenApiDocument`, `OpenApiParameter`, `OpenApiOperation`,
  `OpenApiSchema`, `OpenApiResponse`) removed at HEAD `452e95d` in favor of
  the `axvora-core` `RouteContract` model. Recorded in the Session 7 ledger;
  publication requires a maintainer SemVer decision.

## [0.2.2] - 2026-12-24

Foundation Consolidation & Developer Adoption. Runtime host/API/observability packages version alignment.

### Changed

- Coordinated workspace version bump to `0.2.2`.

## [0.0.1] - 2026-12-19

### Added

- Initial `0.0.1` release.
- Packages: `axvora-api`, `axvora-communication`, `axvora-host`, `axvora-observability`, `axvora-resilience`.
- Initial commit (`221e9a1`).

### Changed

- Pin first-party dependencies to 0.0.1 commits (`bf5fa76`).
- Rename default branch from main to master (`e9867df`).
- Record first-party git sources in lockfiles (`1ccad34`).

## Published crates.io artifacts (no matching tag)

- `0.1.0` - published 2026-12-06.
- `0.2.0` - published 2026-12-16.

These artifacts predate the corrected version policy. No `v0.1.0` or `v0.2.0` tag exists in this repository, and they are preserved for transparency - never yanked or deleted without explicit maintainer authorization. Their archive `.cargo_vcs_info.json` commits do not exist in this history (see `release/historical-archives.json`).

[Unreleased]: https://github.com/axvora-rs/runtime/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/axvora-rs/runtime/releases/tag/v0.2.2
[0.0.1]: https://github.com/axvora-rs/runtime/releases/tag/v0.0.1
