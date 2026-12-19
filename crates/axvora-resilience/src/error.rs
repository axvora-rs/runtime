/// Resilience configuration or capacity failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResilienceError {
    #[error("resilience configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("the dependency circuit is open")]
    CircuitOpen,
    #[error("the rate limit for this key is exhausted")]
    RateLimited { retry_after: std::time::Duration },
    #[error("the operation timed out")]
    Timeout,
    #[error("the concurrency queue is full")]
    QueueFull,
    #[error("resilience state was poisoned")]
    Poisoned,
}
