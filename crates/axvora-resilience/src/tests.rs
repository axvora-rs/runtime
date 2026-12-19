use super::*;
use std::time::{Duration, Instant};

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
fn dropping_half_open_probe_reopens_circuit() {
    let breaker = CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        open_duration: Duration::from_secs(60),
        half_open_max_calls: 1,
    })
    .unwrap_or_else(|error| panic!("{error}"));
    let now = Instant::now();
    breaker
        .acquire_at(now)
        .unwrap_or_else(|error| panic!("{error}"))
        .failure()
        .unwrap_or_else(|error| panic!("{error}"));

    let probe = breaker
        .acquire_at(now + Duration::from_secs(61))
        .unwrap_or_else(|error| panic!("{error}"));
    drop(probe);

    assert_eq!(
        breaker.state().unwrap_or(CircuitState::Closed),
        CircuitState::Open
    );
    assert!(matches!(
        breaker.acquire(),
        Err(ResilienceError::CircuitOpen)
    ));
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
fn rate_limiter_rejects_invalid_config() {
    let err = match KeyedRateLimiter::<&str>::new(RateLimitConfig {
        capacity: 0,
        refill_per_second: 1.0,
        max_keys: 1,
    }) {
        Ok(_) => panic!("zero capacity must be rejected"),
        Err(err) => err,
    };
    assert!(matches!(err, ResilienceError::InvalidConfig(_)));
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

#[test]
fn rate_limiter_evicts_the_least_recently_used_key() {
    let limiter = KeyedRateLimiter::new(RateLimitConfig {
        capacity: 2,
        refill_per_second: 1.0,
        max_keys: 2,
    })
    .unwrap_or_else(|error| panic!("{error}"));
    let now = Instant::now();
    limiter
        .check_at("active", now)
        .unwrap_or_else(|error| panic!("{error}"));
    limiter
        .check_at("idle", now + Duration::from_secs(1))
        .unwrap_or_else(|error| panic!("{error}"));
    limiter
        .check_at("active", now + Duration::from_secs(2))
        .unwrap_or_else(|error| panic!("{error}"));
    limiter
        .check_at("new", now + Duration::from_secs(3))
        .unwrap_or_else(|error| panic!("{error}"));

    let buckets = limiter
        .buckets
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert!(buckets.contains_key("active"));
    assert!(buckets.contains_key("new"));
    assert!(!buckets.contains_key("idle"));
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

#[test]
fn circuit_breaker_degrades_on_injected_failures_then_recovers() {
    let breaker = CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        open_duration: Duration::from_millis(50),
        half_open_max_calls: 1,
    })
    .unwrap_or_else(|error| panic!("{error}"));
    let t0 = Instant::now();

    for _ in 0..2 {
        let permit = breaker
            .acquire_at(t0)
            .unwrap_or_else(|error| panic!("{error}"));
        let _ = permit.failure();
    }

    assert_eq!(
        breaker.state_at(t0).unwrap_or_else(|e| panic!("{e}")),
        CircuitState::Open
    );
    assert!(matches!(
        breaker.acquire_at(t0),
        Err(ResilienceError::CircuitOpen)
    ));

    let half_open_at = t0 + Duration::from_millis(60);
    let probe = breaker
        .acquire_at(half_open_at)
        .unwrap_or_else(|error| panic!("{error}"));
    let _ = probe.success();
    assert_eq!(
        breaker
            .state_at(half_open_at)
            .unwrap_or_else(|e| panic!("{e}")),
        CircuitState::Closed
    );
}
