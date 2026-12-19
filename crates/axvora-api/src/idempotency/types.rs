use std::fmt;

use crate::{ApiError, ValidationErrors};

const MAX_SCOPE_BYTES: usize = 1024;

/// A validated idempotency key: 1 to 255 printable ASCII characters.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct IdempotencyKey(pub(super) String);

impl fmt::Debug for IdempotencyKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdempotencyKey([redacted])")
    }
}

impl IdempotencyKey {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let valid = !value.is_empty()
            && value.len() <= 255
            && value.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
        if !valid {
            let mut errors = ValidationErrors::new();
            errors.add(
                "idempotency-key",
                "must contain between 1 and 255 printable ASCII characters",
            );
            return Err(ApiError::Validation(errors));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Trusted caller or tenant namespace for idempotency records.
///
/// Authentication middleware must insert this value into request extensions
/// before [`crate::idempotency_middleware`] runs. It is not read from a client header.
#[derive(Clone, Eq, PartialEq)]
pub struct IdempotencyScope(pub(super) String);

impl IdempotencyScope {
    /// Create a scope from a stable authenticated caller or tenant identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, IdempotencyScopeError> {
        let value = value.into();
        if value.trim().is_empty() || value.len() > MAX_SCOPE_BYTES {
            return Err(IdempotencyScopeError);
        }
        Ok(Self(value))
    }
}

impl fmt::Debug for IdempotencyScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdempotencyScope([redacted])")
    }
}

/// The trusted idempotency scope is empty or exceeds its size limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("idempotency scope must contain 1 to 1024 bytes")]
pub struct IdempotencyScopeError;
