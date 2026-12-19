use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::error::ResilienceError;

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, ResilienceError> {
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
    generation: u128,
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
            || config.open_duration.is_zero()
        {
            return Err(ResilienceError::InvalidConfig(
                "thresholds and open_duration must be greater than zero",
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
                generation: inner.generation,
                probe: false,
                finished: false,
            }),
            CircuitState::Open => Err(ResilienceError::CircuitOpen),
            CircuitState::HalfOpen => {
                if inner.probes >= self.config.half_open_max_calls {
                    return Err(ResilienceError::CircuitOpen);
                }
                inner.probes += 1;
                Ok(CircuitPermit {
                    breaker: self,
                    generation: inner.generation,
                    probe: true,
                    finished: false,
                })
            }
        }
    }

    fn advance(&self, inner: &mut CircuitInner, now: Instant) {
        if inner.state == CircuitState::Open
            && inner
                .opened_at
                .and_then(|opened| now.checked_duration_since(opened))
                .is_some_and(|elapsed| elapsed >= self.config.open_duration)
        {
            inner.state = CircuitState::HalfOpen;
            inner.probes = 0;
            inner.successes = 0;
            inner.generation = inner.generation.wrapping_add(1);
        }
    }

    fn record_success(&self, generation: u128, probe: bool) -> Result<(), ResilienceError> {
        let mut inner = lock(&self.inner)?;
        let current = inner.generation == generation
            && matches!(
                (inner.state, probe),
                (CircuitState::Closed, false) | (CircuitState::HalfOpen, true)
            );
        if !current {
            return Ok(());
        }
        match inner.state {
            CircuitState::HalfOpen => {
                inner.probes = inner.probes.saturating_sub(1);
                inner.successes = inner.successes.saturating_add(1);
                if inner.successes >= self.config.success_threshold {
                    inner.state = CircuitState::Closed;
                    inner.failures = 0;
                    inner.successes = 0;
                    inner.probes = 0;
                    inner.opened_at = None;
                    inner.generation = inner.generation.wrapping_add(1);
                }
            }
            CircuitState::Closed => {
                inner.failures = 0;
            }
            CircuitState::Open => {}
        }
        Ok(())
    }

    fn record_failure(
        &self,
        generation: u128,
        probe: bool,
        now: Instant,
    ) -> Result<(), ResilienceError> {
        let mut inner = lock(&self.inner)?;
        let current = inner.generation == generation
            && matches!(
                (inner.state, probe),
                (CircuitState::Closed, false) | (CircuitState::HalfOpen, true)
            );
        if !current {
            return Ok(());
        }
        match inner.state {
            CircuitState::HalfOpen => {
                inner.probes = inner.probes.saturating_sub(1);
                inner.state = CircuitState::Open;
                inner.opened_at = Some(now);
                inner.successes = 0;
                inner.probes = 0;
                inner.generation = inner.generation.wrapping_add(1);
            }
            CircuitState::Closed => {
                inner.failures = inner.failures.saturating_add(1);
                if inner.failures >= self.config.failure_threshold {
                    inner.state = CircuitState::Open;
                    inner.opened_at = Some(now);
                    inner.generation = inner.generation.wrapping_add(1);
                }
            }
            CircuitState::Open => {}
        }
        Ok(())
    }
}

/// One admitted call.
///
/// Report the outcome with [`CircuitPermit::success`] or
/// [`CircuitPermit::failure`]. Dropping an unreported permit records a failure,
/// so cancellation cannot strand a half-open probe or silently evade the breaker.
#[derive(Debug)]
pub struct CircuitPermit<'a> {
    breaker: &'a CircuitBreaker,
    generation: u128,
    probe: bool,
    finished: bool,
}

impl CircuitPermit<'_> {
    pub fn success(mut self) -> Result<(), ResilienceError> {
        self.finished = true;
        self.breaker.record_success(self.generation, self.probe)
    }

    pub fn failure(mut self) -> Result<(), ResilienceError> {
        self.finished = true;
        self.breaker
            .record_failure(self.generation, self.probe, Instant::now())
    }

    /// Records a failure at a supplied instant for deterministic simulations.
    pub fn failure_at(mut self, now: Instant) -> Result<(), ResilienceError> {
        self.finished = true;
        self.breaker
            .record_failure(self.generation, self.probe, now)
    }
}

impl Drop for CircuitPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self
                .breaker
                .record_failure(self.generation, self.probe, Instant::now());
            self.finished = true;
        }
    }
}
