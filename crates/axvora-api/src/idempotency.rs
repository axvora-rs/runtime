//! Idempotent request handling for unsafe HTTP methods.
//!
//! A client that repeats a request with the same `Idempotency-Key` header gets
//! the first stored response instead of a second execution. A key reused with
//! a different request is rejected, and a request that arrives while the first
//! one is still running is rejected rather than executed twice.
//!
//! The middleware buffers request and response bodies within configured
//! limits, so it targets JSON-style APIs, not streaming responses. Responses
//! that exceed the response limit fail with a server error instead of being
//! replayed incorrectly.

mod memory_store;
mod middleware;
mod types;

#[cfg(test)]
mod tests;

/// Request header carrying the client-chosen idempotency key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Response header marking a replayed response.
pub const IDEMPOTENCY_REPLAYED: &str = "idempotency-replayed";
/// Response header indicating that the completed operation was not retained
/// for replay. Clients must reconcile the outcome before retrying.
pub const IDEMPOTENCY_REPLAYABLE: &str = "idempotency-replayable";

pub use memory_store::{
    BeginOutcome, IdempotencyStore, IdempotencyStoreConfigError, MemoryIdempotencyStore,
    StoredResponse,
};
pub use middleware::{IdempotencyConfig, idempotency_middleware};
pub use types::{IdempotencyKey, IdempotencyScope, IdempotencyScopeError};

#[cfg(test)]
mod store_tests;
