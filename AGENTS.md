# Runtime repository instructions

- Keep host lifecycle, cancellation and shutdown behavior explicit and bounded.
- Preserve fail-closed authorization and tenant checks at use-case and persistence boundaries.
- Bound queues, retries, payloads, and observability buffers.
- Keep unsafe code forbidden and test feature-minimal and combined builds.

## Graph-first discovery

- Query `graphify-out/graph.json` (`graphify explain|path` from the ecosystem root) and `.harness/context/` before broad grep/read scans; verify every hit against source.
- Before trusting a graph, check freshness at the ecosystem root: `just graph-status`; rebuild stale graphs with `just graph-sync` (code-only, no LLM).
- Use `rtk <cmd>` (e.g. `rtk cargo test`, `rtk git status`) for verbose command output; check savings with `rtk gain`.
- If the same command fails twice with the same error, stop retrying it unchanged: diagnose, change approach, or report the blocker.
