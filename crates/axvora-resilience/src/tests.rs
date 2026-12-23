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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_load_stays_within_rate_and_concurrency_budgets() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let rate = Arc::new(
        KeyedRateLimiter::new(RateLimitConfig {
            capacity: 10,
            refill_per_second: 0.0001,
            max_keys: 32,
        })
        .unwrap_or_else(|error| panic!("{error}")),
    );
    let mut checks = Vec::new();
    for index in 0..2000 {
        let rate = Arc::clone(&rate);
        checks.push(tokio::spawn(async move {
            rate.check(format!("key-{}", index % 32))
                .unwrap_or_else(|error| panic!("{error}"))
                .allowed
        }));
    }
    let mut allowed = 0;
    for check in checks {
        allowed += usize::from(check.await.unwrap_or_else(|error| panic!("{error}")));
    }
    assert_eq!(allowed, 32 * 10);

    let limiter =
        Arc::new(ConcurrencyLimiter::new(8, 64).unwrap_or_else(|error| panic!("{error}")));
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let limiter = Arc::clone(&limiter);
        let active = Arc::clone(&active);
        let maximum = Arc::clone(&maximum);
        tasks.push(tokio::spawn(async move {
            let _permit = limiter
                .acquire()
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            maximum.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(1)).await;
            active.fetch_sub(1, Ordering::SeqCst);
        }));
    }
    for task in tasks {
        task.await.unwrap_or_else(|error| panic!("{error}"));
    }
    assert!(maximum.load(Ordering::SeqCst) <= 8);
    assert_eq!(limiter.available(), 8);
}

#[tokio::test]
async fn permits_are_released_on_drop_and_after_timeouts() {
    let limiter = ConcurrencyLimiter::new(1, 1).unwrap_or_else(|error| panic!("{error}"));
    {
        let _permit = limiter
            .acquire()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(limiter.available(), 0);
    }
    assert_eq!(limiter.available(), 1);

    let permit = limiter
        .acquire()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(matches!(
        with_timeout(Duration::from_millis(1), std::future::pending::<()>()).await,
        Err(ResilienceError::Timeout)
    ));
    drop(permit);
    assert_eq!(limiter.available(), 1);
}

#[tokio::test]
async fn cancelled_waiters_release_queued_capacity() {
    use std::sync::Arc;

    let limiter = Arc::new(ConcurrencyLimiter::new(1, 1).unwrap_or_else(|error| panic!("{error}")));
    let permit = limiter
        .acquire()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let waiting = Arc::clone(&limiter);
    let task = tokio::spawn(async move {
        let _permit = waiting
            .acquire()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
    });
    tokio::task::yield_now().await;
    task.abort();
    assert!(task.await.is_err());

    let next = Arc::clone(&limiter);
    let queued = tokio::spawn(async move {
        let _permit = next
            .acquire()
            .await
            .unwrap_or_else(|error| panic!("{error}"));
    });
    tokio::task::yield_now().await;
    drop(permit);
    queued.await.unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(limiter.available(), 1);
}

#[test]
fn tenants_have_isolated_rate_budgets() {
    let limiter = KeyedRateLimiter::new(RateLimitConfig {
        capacity: 1,
        refill_per_second: 0.0001,
        max_keys: 2,
    })
    .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        limiter
            .check("tenant-a")
            .unwrap_or_else(|error| panic!("{error}"))
            .allowed
    );
    assert!(
        !limiter
            .check("tenant-a")
            .unwrap_or_else(|error| panic!("{error}"))
            .allowed
    );
    assert!(
        limiter
            .check("tenant-b")
            .unwrap_or_else(|error| panic!("{error}"))
            .allowed
    );
}
