use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::circuit_breaker::lock;
use crate::error::ResilienceError;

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
pub(crate) struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Per-key token bucket with bounded memory.
#[derive(Debug)]
pub struct KeyedRateLimiter<K> {
    config: RateLimitConfig,
    pub(crate) buckets: Mutex<HashMap<K, Bucket>>,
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
            && let Some(evicted) = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.last)
                .map(|(key, _)| key.clone())
        {
            buckets.remove(&evicted);
        }
        let capacity = f64::from(self.config.capacity);
        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.config.refill_per_second).min(capacity);
        bucket.last = bucket.last.max(now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(RateLimitDecision {
                allowed: true,
                remaining: bucket.tokens.floor() as u32,
                retry_after: Duration::ZERO,
            })
        } else {
            let missing = 1.0 - bucket.tokens;
            let retry_after = Duration::try_from_secs_f64(missing / self.config.refill_per_second)
                .unwrap_or(Duration::MAX);
            Ok(RateLimitDecision {
                allowed: false,
                remaining: 0,
                retry_after,
            })
        }
    }
}
