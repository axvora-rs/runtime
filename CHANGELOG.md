# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Release target

- `0.2.1` - Stabilization & Hardening (supersedes the unpublished `0.0.2`).

### Added

- Service communication, discovery and egress (`dfe3f9f`)
- Host configuration and validation (`41ff62c`)
- Configuration tamper protection (`b4cc1ba`)
- Host lifecycle, sessions, health and shutdown (`241928c`)
- Host OIDC login and token revocation (`662c0cc`)
- Observability logging and redaction (`e9f3747`)
- OpenTelemetry OTLP propagation (`9e6565e`)
- SLOs and anomaly detection (`c256674`)
- Telemetry consent (`1e90a70`)
- Backpressure, retries and circuit breaking (`3001843`)

### Changed

- Workspace dependency lockfile refresh (`8c7f932`)
- Coordinated workspace version bump to `0.0.2` (superseded by the `0.2.1` stabilization release) (`270825e`)
- Version policy: `0.0.1 -> 0.0.2 -> 0.2.1` is authoritative; the crates.io `0.1.0`/`0.2.0` artifacts are premature and preserved, never yanked.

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

[Unreleased]: https://github.com/axvora-rs/runtime/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/axvora-rs/runtime/releases/tag/v0.0.1
