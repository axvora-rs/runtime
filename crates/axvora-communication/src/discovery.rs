//! Provider-neutral service discovery.
//!
//! A [`ServiceDiscovery`] resolves a logical [`ServiceId`] to an endpoint and,
//! when the transport is SPIFFE-authenticated, the expected peer SPIFFE ID.
//! Implementations may be static configuration, a registry, or a workload
//! directory. Resolution never grants authorization by itself.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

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
        self.spiffe_id = Some(spiffe_id);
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

/// Fixed endpoint map for development, tests, and composed applications.
#[derive(Clone, Debug, Default)]
pub struct StaticServiceDiscovery {
    endpoints: BTreeMap<ServiceId, ServiceEndpoint>,
    health: BTreeMap<ServiceId, ServiceHealth>,
}

impl StaticServiceDiscovery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        service: ServiceId,
        endpoint: ServiceEndpoint,
    ) -> Option<ServiceEndpoint> {
        self.endpoints.insert(service, endpoint)
    }

    pub fn remove(&mut self, service: &ServiceId) -> Option<ServiceEndpoint> {
        self.health.remove(service);
        self.endpoints.remove(service)
    }

    /// Records routability for a service. `Unavailable` stops new routing
    /// without discarding the configured endpoint.
    pub fn set_health(
        &mut self,
        service: ServiceId,
        health: ServiceHealth,
    ) -> Option<ServiceHealth> {
        self.health.insert(service, health)
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
}

impl ServiceDiscovery for StaticServiceDiscovery {
    fn endpoint(&self, service: &ServiceId) -> Option<ServiceEndpoint> {
        self.endpoints.get(service).cloned()
    }

    fn health(&self, service: &ServiceId) -> ServiceHealth {
        self.health.get(service).copied().unwrap_or_default()
    }
}

/// Concurrently updatable discovery for long-running processes.
///
/// Updates replace one service atomically. The registry is bounded so a faulty
/// discovery source cannot grow it without limit.
#[derive(Clone, Debug)]
pub struct DynamicServiceDiscovery {
    services: Arc<RwLock<BTreeMap<ServiceId, DiscoveredService>>>,
    max_services: usize,
}

#[derive(Clone, Debug)]
struct DiscoveredService {
    endpoint: ServiceEndpoint,
    health: ServiceHealth,
}

impl DynamicServiceDiscovery {
    const MAX_SERVICES_LIMIT: usize = 10_000;

    pub fn new(max_services: usize) -> Result<Self, DiscoveryError> {
        if max_services == 0 || max_services > Self::MAX_SERVICES_LIMIT {
            return Err(DiscoveryError::CapacityExhausted);
        }
        Ok(Self {
            services: Arc::new(RwLock::new(BTreeMap::new())),
            max_services,
        })
    }

    /// Inserts or replaces an endpoint. Replacement keeps the previous health.
    pub fn upsert(
        &self,
        service: ServiceId,
        endpoint: ServiceEndpoint,
    ) -> Result<Option<ServiceEndpoint>, DiscoveryError> {
        let mut services = self
            .services
            .write()
            .map_err(|_| DiscoveryError::Unavailable)?;
        if let Some(entry) = services.get_mut(&service) {
            return Ok(Some(std::mem::replace(&mut entry.endpoint, endpoint)));
        }
        if services.len() >= self.max_services {
            return Err(DiscoveryError::CapacityExhausted);
        }
        services.insert(
            service,
            DiscoveredService {
                endpoint,
                health: ServiceHealth::Unknown,
            },
        );
        Ok(None)
    }

    pub fn remove(&self, service: &ServiceId) -> Result<Option<ServiceEndpoint>, DiscoveryError> {
        Ok(self
            .services
            .write()
            .map_err(|_| DiscoveryError::Unavailable)?
            .remove(service)
            .map(|previous| previous.endpoint))
    }

    pub fn set_health(
        &self,
        service: &ServiceId,
        health: ServiceHealth,
    ) -> Result<(), DiscoveryError> {
        let mut services = self
            .services
            .write()
            .map_err(|_| DiscoveryError::Unavailable)?;
        let entry = services
            .get_mut(service)
            .ok_or(DiscoveryError::UnknownService)?;
        entry.health = health;
        Ok(())
    }

    pub fn len(&self) -> Result<usize, DiscoveryError> {
        Ok(self
            .services
            .read()
            .map_err(|_| DiscoveryError::Unavailable)?
            .len())
    }

    pub fn is_empty(&self) -> Result<bool, DiscoveryError> {
        Ok(self.len()? == 0)
    }
}

impl ServiceDiscovery for DynamicServiceDiscovery {
    fn endpoint(&self, service: &ServiceId) -> Option<ServiceEndpoint> {
        self.services
            .read()
            .ok()?
            .get(service)
            .map(|entry| entry.endpoint.clone())
    }

    fn health(&self, service: &ServiceId) -> ServiceHealth {
        self.services
            .read()
            .ok()
            .and_then(|services| services.get(service).map(|entry| entry.health))
            .unwrap_or(ServiceHealth::Unavailable)
    }
}

fn validate_uri(uri: &str) -> Result<(), DiscoveryError> {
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

    fn service(name: &str) -> Result<ServiceId, Box<dyn std::error::Error>> {
        Ok(ServiceId::new(name)?)
    }

    #[test]
    fn static_discovery_round_trips_an_endpoint() -> Result<(), Box<dyn std::error::Error>> {
        let mut discovery = StaticServiceDiscovery::new();
        let id = service("payments")?;
        let endpoint = ServiceEndpoint::new("https://payments.internal:8443")?
            .with_spiffe_id("spiffe://axvora.test/workload/payments")?;
        assert_eq!(discovery.insert(id.clone(), endpoint.clone()), None);
        assert_eq!(discovery.endpoint(&id), Some(endpoint));
        assert_eq!(discovery.len(), 1);
        assert!(discovery.remove(&id).is_some());
        assert!(discovery.endpoint(&id).is_none());
        Ok(())
    }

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

    #[test]
    fn health_gates_resolution_without_discarding_the_endpoint()
    -> Result<(), Box<dyn std::error::Error>> {
        let id = service("payments")?;
        let endpoint = ServiceEndpoint::new("https://payments.internal")?;
        let mut discovery = StaticServiceDiscovery::new();
        discovery.insert(id.clone(), endpoint.clone());
        assert_eq!(discovery.resolve(&id)?, endpoint);
        discovery.set_health(id.clone(), ServiceHealth::Unavailable);
        assert_eq!(discovery.endpoint(&id), Some(endpoint));
        assert_eq!(discovery.resolve(&id), Err(DiscoveryError::Unavailable));
        discovery.set_health(id.clone(), ServiceHealth::Degraded);
        assert!(discovery.resolve(&id).is_ok());
        Ok(())
    }

    #[test]
    fn dynamic_discovery_reflects_runtime_updates_and_is_bounded()
    -> Result<(), Box<dyn std::error::Error>> {
        let id = service("payments")?;
        let discovery = DynamicServiceDiscovery::new(1)?;
        discovery.upsert(id.clone(), ServiceEndpoint::new("https://a.internal")?)?;
        assert_eq!(discovery.resolve(&id)?.uri, "https://a.internal".to_owned());
        let other = service("orders")?;
        assert_eq!(
            discovery.upsert(other.clone(), ServiceEndpoint::new("https://b.internal")?),
            Err(DiscoveryError::CapacityExhausted)
        );
        discovery.set_health(&id, ServiceHealth::Unavailable)?;
        assert_eq!(discovery.resolve(&id), Err(DiscoveryError::Unavailable));
        discovery.upsert(id.clone(), ServiceEndpoint::new("https://c.internal")?)?;
        // Replacement preserves the explicit unavailable state.
        assert_eq!(discovery.resolve(&id), Err(DiscoveryError::Unavailable));
        discovery.set_health(&id, ServiceHealth::Ready)?;
        assert_eq!(discovery.resolve(&id)?.uri, "https://c.internal".to_owned());
        assert_eq!(
            discovery.remove(&id)?.map(|endpoint| endpoint.uri),
            Some("https://c.internal".to_owned())
        );
        assert!(discovery.is_empty()?);
        Ok(())
    }

    #[test]
    fn dynamic_discovery_limits_are_validated() {
        assert_eq!(
            DynamicServiceDiscovery::new(0).err(),
            Some(DiscoveryError::CapacityExhausted)
        );
        assert_eq!(
            DynamicServiceDiscovery::new(DynamicServiceDiscovery::MAX_SERVICES_LIMIT + 1).err(),
            Some(DiscoveryError::CapacityExhausted)
        );
    }
}
