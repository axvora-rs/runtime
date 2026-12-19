//! Failure containment for AXVORA services.
//!
//! Three independent primitives are provided:
//!
//! - [`CircuitBreaker`] stops calling a failing dependency after a threshold
//!   and probes it again after a cooldown.
//! - [`KeyedRateLimiter`] bounds work per key (tenant, caller, route) with a
//!   token bucket and a bounded number of tracked keys.
//! - [`ConcurrencyLimiter`] applies backpressure with an explicit queue bound.
//!
//! None of them logs, retries, or hides errors. They return explicit decisions
//! so callers keep control of fallbacks and observability.

mod circuit_breaker;
mod concurrency;
mod error;
mod rate_limit;
#[cfg(test)]
mod tests;

pub use circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitPermit, CircuitState};
pub use concurrency::{ConcurrencyLimiter, with_timeout};
pub use error::ResilienceError;
pub use rate_limit::{KeyedRateLimiter, RateLimitConfig, RateLimitDecision};
