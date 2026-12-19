# Shutdown Contract

Deployable AXVORA services must shut down predictably.

## Contract
- **Signal**: handle `SIGTERM`/`SIGINT` (platform stop) and initiate graceful shutdown.
- **Stop intake**: stop accepting new requests/jobs immediately after signal.
- **Drain deadline**: allow in-flight work to finish within a configured deadline (`shutdown_timeout`/deploy budget). Default must be bounded.
- **Cancellation**: after deadline, cancel remaining work and return/emit explicit cancellation errors (no hang).
- **Idempotency**: retriable operations must be idempotency-aware so drained/cancelled retries do not duplicate side effects.
- **Health**: readiness turns unhealthy before drain begins; liveness remains up until process exit unless fatally unhealthy.
- **Observability**: emit structured logs/metrics for shutdown start, drain duration, in-flight count, and forced cancellation.

## Verification
- Unit/integration test asserts shutdown signal stops workers and drains within deadline (see messaging jobs worker shutdown test).
- Duplicate-delivery/idempotency tests pass for retried operations.
