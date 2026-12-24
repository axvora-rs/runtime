//! Concurrently updatable discovery for long-running processes.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use axvora_core::ServiceId;

use super::{DiscoveryError, ServiceDiscovery, ServiceEndpoint, ServiceHealth};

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
    pub(crate) const MAX_SERVICES_LIMIT: usize = 10_000;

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

#[cfg(test)]
mod tests {
    use super::*;

    fn service(name: &str) -> Result<ServiceId, Box<dyn std::error::Error>> {
        Ok(ServiceId::new(name)?)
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
