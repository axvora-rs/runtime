use std::future::Future;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::error::ResilienceError;

/// Bounded concurrency with an explicit queue limit.
#[derive(Debug)]
pub struct ConcurrencyLimiter {
    permits: Semaphore,
    queue: Semaphore,
}

impl ConcurrencyLimiter {
    /// `max_running` concurrent operations with at most `max_queued` waiters.
    pub fn new(max_running: usize, max_queued: usize) -> Result<Self, ResilienceError> {
        if max_running == 0
            || max_running > Semaphore::MAX_PERMITS
            || max_queued > Semaphore::MAX_PERMITS
        {
            return Err(ResilienceError::InvalidConfig(
                "max_running must be positive and concurrency limits must not exceed the semaphore maximum",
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
