# Runtime repository instructions

- Keep host lifecycle, cancellation and shutdown behavior explicit and bounded.
- Preserve fail-closed authorization and tenant checks at use-case and persistence boundaries.
- Bound queues, retries, payloads, and observability buffers.
- Keep unsafe code forbidden and test feature-minimal and combined builds.
