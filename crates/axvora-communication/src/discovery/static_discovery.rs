//! Fixed endpoint map for development, tests, and composed applications.

use std::collections::BTreeMap;

use axvora_core::ServiceId;

use super::{ServiceDiscovery, ServiceEndpoint, ServiceHealth};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DiscoveryError;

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
}
