//! Provider-neutral service discovery.
//!
//! A [`ServiceDiscovery`] resolves a logical [`ServiceId`] to an endpoint and,
//! when the transport is SPIFFE-authenticated, the expected peer SPIFFE ID.
//! Implementations may be static configuration, a registry, or a workload
//! directory. Resolution never grants authorization by itself.

mod dynamic_discovery;
mod static_discovery;

pub use dynamic_discovery::DynamicServiceDiscovery;
pub use static_discovery::StaticServiceDiscovery;

use axvora_core::ServiceId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current routability of one logical service.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ServiceHealth {
    /// No health information was reported; the endpoint remains routable.
    #[default]
    Unknown,
    Ready,
    Degraded,
    /// The service must not receive traffic.
    Unavailable,
}

impl ServiceHealth {
    /// Whether routing may proceed. Only an explicit `Unavailable` stops it.
    pub const fn permits_routing(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

/// A resolved service endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceEndpoint {
    /// Transport URI such as `https://payments.internal:8443`.
    pub uri: String,
    /// Expected peer SPIFFE ID for mutual TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
}

impl ServiceEndpoint {
    pub fn new(uri: impl Into<String>) -> Result<Self, DiscoveryError> {
        let uri = uri.into();
        validate_uri(&uri)?;
        Ok(Self {
            uri,
            spiffe_id: None,
        })
    }

    /// Binds the endpoint to the peer identity that mTLS must authorize.
    pub fn with_spiffe_id(mut self, spiffe_id: impl Into<String>) -> Result<Self, DiscoveryError> {
        let spiffe_id = spiffe_id.into();
        if !spiffe_id.starts_with("spiffe://")
            || spiffe_id.len() > 2048
            || spiffe_id.chars().any(char::is_control)
            || spiffe_id.chars().any(char::is_whitespace)
        {
            return Err(DiscoveryError::InvalidSpiffeId);
        }
        self.spiffe_id.replace(spiffe_id);
        Ok(self)
    }
}

/// Invalid discovery configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum DiscoveryError {
    #[error("service endpoint URI is invalid")]
    InvalidUri,
    #[error("service endpoint SPIFFE ID is invalid")]
    InvalidSpiffeId,
    #[error("service discovery has no endpoint for the requested service")]
    UnknownService,
    #[error("service discovery reports the requested service as unavailable")]
    Unavailable,
    #[error("service discovery capacity is exhausted")]
    CapacityExhausted,
}

/// Resolves logical service identifiers.
pub trait ServiceDiscovery: Send + Sync {
    fn endpoint(&self, service: &ServiceId) -> Option<ServiceEndpoint>;

    /// Routability reported by this provider. Unknown is routable so a
    /// provider without health data does not silently disable services.
    fn health(&self, _service: &ServiceId) -> ServiceHealth {
        ServiceHealth::Unknown
    }

    /// Resolves an endpoint only when health permits routing.
    fn resolve(&self, service: &ServiceId) -> Result<ServiceEndpoint, DiscoveryError> {
        if !self.health(service).permits_routing() {
            return Err(DiscoveryError::Unavailable);
        }
        self.endpoint(service).ok_or(DiscoveryError::UnknownService)
    }
}

pub(super) fn validate_uri(uri: &str) -> Result<(), DiscoveryError> {
    if uri.is_empty()
        || uri.len() > 2048
        || uri.contains('#')
        || uri
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(DiscoveryError::InvalidUri);
    }
    let (scheme, rest) = uri.split_once("://").ok_or(DiscoveryError::InvalidUri)?;
    if scheme.is_empty()
        || !scheme.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        })
    {
        return Err(DiscoveryError::InvalidUri);
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(DiscoveryError::InvalidUri);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_reject_credentials_and_malformed_uris() {
        for uri in [
            "",
            "payments.internal:8443",
            "https://user:secret@payments.internal",
            "https://payments internal",
            "https://payments.internal/#fragment",
        ] {
            assert_eq!(
                ServiceEndpoint::new(uri).err(),
                Some(DiscoveryError::InvalidUri),
                "{uri}"
            );
        }
    }

    #[test]
    fn spiffe_ids_must_use_the_spiffe_scheme() -> Result<(), Box<dyn std::error::Error>> {
        let endpoint = ServiceEndpoint::new("https://payments.internal")?;
        assert_eq!(
            endpoint.clone().with_spiffe_id("https://example.org").err(),
            Some(DiscoveryError::InvalidSpiffeId)
        );
        assert!(
            endpoint
                .with_spiffe_id("spiffe://axvora.test/payments")
                .is_ok()
        );
        Ok(())
    }
}
