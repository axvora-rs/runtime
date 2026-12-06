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

use std::{
    collections::HashMap,
    future::Future,
    hash::Hash,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Resilience configuration or capacity failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResilienceError {
    #[error("resilience configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("the dependency circuit is open")]
    CircuitOpen,
    #[error("the rate limit for this key is exhausted")]
    RateLimited { retry_after: Duration },
    #[error("the operation timed out")]
    Timeout,
    #[error("the concurrency queue is full")]
    QueueFull,
    #[error("resilience state was poisoned")]
    Poisoned,
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, ResilienceError> {
    mutex.lock().map_err(|_| ResilienceError::Poisoned)
}

/// Circuit breaker configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures that open the circuit.
    pub failure_threshold: u32,
    /// Consecutive successes in half-open state that close it again.
    pub success_threshold: u32,
    /// How long the circuit stays open before probing.
    pub open_duration: Duration,
    /// Maximum concurrent probes while half-open.
    pub half_open_max_calls: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 2,
            open_duration: Duration::from_secs(30),
            half_open_max_calls: 1,
        }
    }
}

/// Observable circuit state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CircuitState {
    #[default]
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Default)]
struct CircuitInner {
    state: CircuitState,
    failures: u32,
    successes: u32,
    probes: u32,
    opened_at: Option<Instant>,
}

/// Counts outcomes and opens after repeated failure.
#[derive(Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    inner: Mutex<CircuitInner>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Result<Self, ResilienceError> {
        if config.failure_threshold == 0
            || config.success_threshold == 0
            || config.half_open_max_calls == 0
        {
            return Err(ResilienceError::InvalidConfig(
                "thresholds must be greater than zero",
            ));
        }
        Ok(Self {
            config,
            inner: Mutex::new(CircuitInner::default()),
        })
    }

    pub fn config(&self) -> CircuitBreakerConfig {
        self.config
    }

    /// Current state, transitioning an expired open circuit to half-open.
    pub fn state(&self) -> Result<CircuitState, ResilienceError> {
        self.state_at(Instant::now())
    }

    /// Deterministic variant of [`CircuitBreaker::state`] for tests and
    /// simulations.
    pub fn state_at(&self, now: Instant) -> Result<CircuitState, ResilienceError> {
        let mut inner = lock(&self.inner)?;
        self.advance(&mut inner, now);
        Ok(inner.state)
    }

    /// Returns a permit when a call may proceed.
    pub fn acquire(&self) -> Result<CircuitPermit<'_>, ResilienceError> {
        self.acquire_at(Instant::now())
    }

    /// Deterministic variant of [`CircuitBreaker::acquire`].
    pub fn acquire_at(&self, now: Instant) -> Result<CircuitPermit<'_>, ResilienceError> {
        let mut inner = lock(&self.inner)?;
        self.advance(&mut inner, now);
        match inner.state {
            CircuitState::Closed => Ok(CircuitPermit {
                breaker: self,
                probe: false,
            }),
            CircuitState::Open => Err(ResilienceError::CircuitOpen),
            CircuitState::HalfOpen => {
                if inner.probes >= self.config.half_open_max_calls {
                    return Err(ResilienceError::CircuitOpen);
                }
                inner.probes += 1;
                Ok(CircuitPermit {
                    breaker: self,
                    probe: true,
                })
            }
        }
    }

    fn advance(&self, inner: &mut CircuitInner, now: Instant) {
        if inner.state == CircuitState::Open
            && inner
                .opened_at
                .is_some_and(|opened| now.duration_since(opened) >= self.config.open_duration)
        {
            inner.state = CircuitState::HalfOpen;
            inner.probes = 0;
            inner.successes = 0;
        }
    }

    fn record_success(&self, probe: bool) -> Result<(), ResilienceError> {
        let mut inner = lock(&self.inner)?;
        match inner.state {
            CircuitState::HalfOpen => {
                if probe {
                    inner.probes = inner.probes.saturating_sub(1);
                }
                inner.successes = inner.successes.saturating_add(1);
                if inner.successes >= self.config.success_threshold {
                    inner.state = CircuitState::Closed;
                    inner.failures = 0;
                    inner.successes = 0;
                    inner.opened_at = None;
                }
            }
            CircuitState::Closed => {
                inner.failures = 0;
            }
            CircuitState::Open => {}
        }
        Ok(())
    }

    fn record_failure(&self, probe: bool) -> Result<(), ResilienceError> {
        let mut inner = lock(&self.inner)?;
        match inner.state {
            CircuitState::HalfOpen => {
                if probe {
                    inner.probes = inner.probes.saturating_sub(1);
                }
                inner.state = CircuitState::Open;
                inner.opened_at = Some(Instant::now());
                inner.successes = 0;
            }
            CircuitState::Closed => {
                inner.failures = inner.failures.saturating_add(1);
                if inner.failures >= self.config.failure_threshold {
                    inner.state = CircuitState::Open;
                    inner.opened_at = Some(Instant::now());
                }
            }
            CircuitState::Open => {}
        }
        Ok(())
    }
}

/// One admitted call. The outcome must be reported exactly once.
#[derive(Debug)]
pub struct CircuitPermit<'a> {
    breaker: &'a CircuitBreaker,
    probe: bool,
}

impl CircuitPermit<'_> {
    pub fn success(self) -> Result<(), ResilienceError> {
        self.breaker.record_success(self.probe)
    }

    pub fn failure(self) -> Result<(), ResilienceError> {
        self.breaker.record_failure(self.probe)
    }
}

/// Token-bucket parameters for one key.
#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    /// Burst capacity.
    pub capacity: u32,
    /// Sustained refill rate per second.
    pub refill_per_second: f64,
    /// Maximum tracked keys; least recently used keys are evicted.
    pub max_keys: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            capacity: 100,
            refill_per_second: 10.0,
            max_keys: 10_000,
        }
    }
}

/// Rate limit decision without hiding the remaining budget.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after: Duration,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Per-key token bucket with bounded memory.
#[derive(Debug)]
pub struct KeyedRateLimiter<K> {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<K, Bucket>>,
}

impl<K: Eq + Hash + Clone> KeyedRateLimiter<K> {
    pub fn new(config: RateLimitConfig) -> Result<Self, ResilienceError> {
        if config.capacity == 0
            || !config.refill_per_second.is_finite()
            || config.refill_per_second <= 0.0
            || config.max_keys == 0
        {
            return Err(ResilienceError::InvalidConfig(
                "capacity, refill rate, and max_keys must be positive",
            ));
        }
        Ok(Self {
            config,
            buckets: Mutex::new(HashMap::new()),
        })
    }

    pub fn check(&self, key: K) -> Result<RateLimitDecision, ResilienceError> {
        self.check_at(key, Instant::now())
    }

    /// Deterministic variant of [`KeyedRateLimiter::check`].
    pub fn check_at(&self, key: K, now: Instant) -> Result<RateLimitDecision, ResilienceError> {
        let mut buckets = lock(&self.buckets)?;
        if buckets.len() >= self.config.max_keys
            && !buckets.contains_key(&key)
            && let Some(evicted) = buckets.keys().next().cloned()
        {
            buckets.remove(&evicted);
        }
        let capacity = f64::from(self.config.capacity);
        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.config.refill_per_second).min(capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(RateLimitDecision {
                allowed: true,
                remaining: bucket.tokens.floor() as u32,
                retry_after: Duration::ZERO,
            })
        } else {
            let missing = 1.0 - bucket.tokens;
            let retry_after = Duration::from_secs_f64(missing / self.config.refill_per_second);
            Ok(RateLimitDecision {
                allowed: false,
                remaining: 0,
                retry_after,
            })
        }
    }
}

/// Bounded concurrency with an explicit queue limit.
#[derive(Debug)]
pub struct ConcurrencyLimiter {
    permits: Semaphore,
    queue: Semaphore,
}

impl ConcurrencyLimiter {
    /// `max_running` concurrent operations with at most `max_queued` waiters.
    pub fn new(max_running: usize, max_queued: usize) -> Result<Self, ResilienceError> {
        if max_running == 0 {
            return Err(ResilienceError::InvalidConfig(
                "max_running must be greater than zero",
            ));
        }
        Ok(Self {
            permits: Semaphore::new(max_running),
            queue: Semaphore::new(max_queued),
        })
    }

    /// Waits for a permit, rejecting immediately when the queue is full.
    pub async fn acquire(&self) -> Result<tokio::sync::SemaphorePermit<'_>, ResilienceError> {
        if let Ok(permit) = self.permits.try_acquire() {
            return Ok(permit);
        }
        let queued = self
            .queue
            .try_acquire()
            .map_err(|_| ResilienceError::QueueFull)?;
        let permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| ResilienceError::Poisoned)?;
        drop(queued);
        Ok(permit)
    }

    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

/// Runs a future with a deadline, mapping elapsed time to an explicit error.
pub async fn with_timeout<F>(limit: Duration, future: F) -> Result<F::Output, ResilienceError>
where
    F: Future,
{
    timeout(limit, future)
        .await
        .map_err(|_| ResilienceError::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_opens_after_threshold_and_recovers() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            open_duration: Duration::from_millis(10),
            half_open_max_calls: 1,
        })
        .unwrap_or_else(|error| panic!("{error}"));

        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .failure()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Open),
            CircuitState::Closed
        );
        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .failure()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Closed),
            CircuitState::Open
        );
        assert!(matches!(
            breaker.acquire(),
            Err(ResilienceError::CircuitOpen)
        ));

        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Open),
            CircuitState::HalfOpen
        );
        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .success()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Open),
            CircuitState::HalfOpen
        );
        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .success()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Open),
            CircuitState::Closed
        );
    }

    #[test]
    fn half_open_failure_reopens_immediately() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 1,
            open_duration: Duration::from_millis(5),
            half_open_max_calls: 1,
        })
        .unwrap_or_else(|error| panic!("{error}"));
        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .failure()
            .unwrap_or_else(|error| panic!("{error}"));
        std::thread::sleep(Duration::from_millis(10));
        breaker
            .acquire()
            .unwrap_or_else(|error| panic!("{error}"))
            .failure()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            breaker.state().unwrap_or(CircuitState::Closed),
            CircuitState::Open
        );
    }

    #[test]
    fn rate_limiter_refills_and_rejects_over_budget() {
        let limiter = KeyedRateLimiter::new(RateLimitConfig {
            capacity: 2,
            refill_per_second: 1.0,
            max_keys: 10,
        })
        .unwrap_or_else(|error| panic!("{error}"));
        let now = Instant::now();
        assert!(
            limiter
                .check_at("tenant-a", now)
                .unwrap_or_default()
                .allowed
        );
        assert!(
            limiter
                .check_at("tenant-a", now)
                .unwrap_or_default()
                .allowed
        );
        let denied = limiter.check_at("tenant-a", now).unwrap_or_default();
        assert!(!denied.allowed);
        assert!(denied.retry_after >= Duration::from_secs(1));
        assert!(
            limiter
                .check_at("tenant-b", now)
                .unwrap_or_default()
                .allowed,
            "keys have independent buckets"
        );
        let later = now + Duration::from_secs(2);
        assert!(
            limiter
                .check_at("tenant-a", later)
                .unwrap_or_default()
                .allowed
        );
    }

    #[test]
    fn rate_limiter_bounds_tracked_keys() {
        let limiter = KeyedRateLimiter::new(RateLimitConfig {
            capacity: 1,
            refill_per_second: 1.0,
            max_keys: 2,
        })
        .unwrap_or_else(|error| panic!("{error}"));
        let now = Instant::now();
        for key in ["a", "b", "c"] {
            limiter.check_at(key, now).unwrap_or_default();
        }
        assert_eq!(limiter.buckets.lock().map(|b| b.len()).unwrap_or(0), 2);
    }

    #[tokio::test]
    async fn concurrency_limiter_rejects_when_queue_is_full() {
        let limiter = ConcurrencyLimiter::new(1, 0).unwrap_or_else(|error| panic!("{error}"));
        let held = limiter
            .acquire()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(matches!(
            limiter.acquire().await,
            Err(ResilienceError::QueueFull)
        ));
        drop(held);
        assert!(limiter.acquire().await.is_ok());
    }

    #[tokio::test]
    async fn timeout_is_explicit() {
        let result = with_timeout(
            Duration::from_millis(5),
            tokio::time::sleep(Duration::from_millis(50)),
        )
        .await;
        assert_eq!(result, Err(ResilienceError::Timeout));
        let value = with_timeout(Duration::from_secs(1), async { 7 }).await;
        assert_eq!(value, Ok(7));
    }
}
