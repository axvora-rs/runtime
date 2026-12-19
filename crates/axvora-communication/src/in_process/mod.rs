use std::{
    collections::BTreeMap,
    future::Future,
    marker::PhantomData,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use axvora_core::ServiceId;
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::{
    BoundedJsonError, ServiceCall, ServiceTransport, TransportError, is_valid_operation_path,
    serialize_bounded_json,
};

const DEFAULT_RESPONSE_LIMIT: usize = 1024 * 1024;
const DEFAULT_REQUEST_LIMIT: usize = 1024 * 1024;
const DEFAULT_MAX_IN_FLIGHT: usize = 64;

type OperationKey = (ServiceId, String);

#[async_trait]
trait InProcessOperation: Send + Sync {
    async fn invoke(
        &self,
        request: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, TransportError>;
}

struct TypedOperation<C, H> {
    handler: H,
    service: ServiceId,
    marker: PhantomData<fn(C)>,
}

#[async_trait]
impl<C, H, F> InProcessOperation for TypedOperation<C, H>
where
    C: ServiceCall + DeserializeOwned + 'static,
    C::Response: Serialize,
    H: Fn(C) -> F + Send + Sync,
    F: Future<Output = C::Response> + Send,
{
    async fn invoke(
        &self,
        request: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let request =
            serde_json::from_slice::<C>(&request).map_err(|_| TransportError::InvalidRequest {
                service: self.service.clone(),
            })?;
        let response = (self.handler)(request).await;
        serialize_bounded_json(&response, max_response_bytes).map_err(|error| match error {
            BoundedJsonError::TooLarge => TransportError::ResponseTooLarge {
                service: self.service.clone(),
            },
            BoundedJsonError::Json(_) => TransportError::InvalidResponse {
                service: self.service.clone(),
            },
        })
    }
}

/// Errors raised while registering an in-process service operation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum InProcessRegistrationError {
    /// The call contract declares a malformed service identifier.
    #[error("operation declares an invalid service identifier")]
    InvalidServiceId,
    /// The call contract declares an invalid operation path.
    #[error("operation declares an invalid path")]
    InvalidPath,
    /// A handler is already registered for this service and path.
    #[error("operation handler is already registered for service `{service}`")]
    DuplicateOperation { service: ServiceId },
    /// At least one operation handler must be registered before building.
    #[error("at least one in-process operation handler is required")]
    Empty,
}

/// Builder for typed in-process service operation handlers.
pub struct InProcessServiceTransportBuilder {
    operations: BTreeMap<OperationKey, Arc<dyn InProcessOperation>>,
    max_request_bytes: usize,
    max_response_bytes: usize,
    max_in_flight: usize,
}

impl Default for InProcessServiceTransportBuilder {
    fn default() -> Self {
        Self {
            operations: BTreeMap::new(),
            max_request_bytes: DEFAULT_REQUEST_LIMIT,
            max_response_bytes: DEFAULT_RESPONSE_LIMIT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

impl InProcessServiceTransportBuilder {
    /// Registers one handler for a typed service call contract.
    pub fn operation<C, H, F>(mut self, handler: H) -> Result<Self, InProcessRegistrationError>
    where
        C: ServiceCall + DeserializeOwned + 'static,
        C::Response: Serialize,
        H: Fn(C) -> F + Send + Sync + 'static,
        F: Future<Output = C::Response> + Send + 'static,
    {
        let service = ServiceId::new(C::SERVICE_ID)
            .map_err(|_| InProcessRegistrationError::InvalidServiceId)?;
        if !is_valid_operation_path(C::PATH) {
            return Err(InProcessRegistrationError::InvalidPath);
        }

        let key = (service.clone(), C::PATH.to_owned());
        if self.operations.contains_key(&key) {
            return Err(InProcessRegistrationError::DuplicateOperation { service });
        }
        self.operations.insert(
            key,
            Arc::new(TypedOperation::<C, H> {
                handler,
                service,
                marker: PhantomData,
            }),
        );
        Ok(self)
    }

    /// Sets the maximum serialized response size for an in-process operation.
    pub fn with_response_limit(mut self, max_response_bytes: NonZeroUsize) -> Self {
        self.max_response_bytes = max_response_bytes.get();
        self
    }

    /// Sets the maximum request size accepted directly by this transport.
    pub fn with_request_limit(mut self, max_request_bytes: NonZeroUsize) -> Self {
        self.max_request_bytes = max_request_bytes.get();
        self
    }

    /// Sets the maximum number of handlers allowed to run concurrently.
    /// Calls that arrive above this limit fail immediately with `Overloaded`.
    pub fn with_max_in_flight(mut self, max_in_flight: NonZeroUsize) -> Self {
        self.max_in_flight = max_in_flight.get();
        self
    }

    /// Builds the transport after at least one operation has been registered.
    pub fn build(self) -> Result<InProcessServiceTransport, InProcessRegistrationError> {
        if self.operations.is_empty() {
            return Err(InProcessRegistrationError::Empty);
        }
        Ok(InProcessServiceTransport {
            operations: self.operations,
            max_request_bytes: self.max_request_bytes,
            max_response_bytes: self.max_response_bytes,
            max_in_flight: self.max_in_flight,
            in_flight: Arc::new(AtomicUsize::new(0)),
        })
    }
}

/// Typed operation dispatch for services composed in the same process.
pub struct InProcessServiceTransport {
    operations: BTreeMap<OperationKey, Arc<dyn InProcessOperation>>,
    max_request_bytes: usize,
    max_response_bytes: usize,
    max_in_flight: usize,
    in_flight: Arc<AtomicUsize>,
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn try_acquire_in_flight(in_flight: &AtomicUsize, max_in_flight: usize) -> bool {
    let mut current = in_flight.load(Ordering::Acquire);
    loop {
        if current >= max_in_flight {
            return false;
        }
        match in_flight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

#[async_trait]
impl ServiceTransport for InProcessServiceTransport {
    async fn send(
        &self,
        service: &ServiceId,
        path: &str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError> {
        if !is_valid_operation_path(path) {
            return Err(TransportError::InvalidPath {
                service: service.clone(),
            });
        }
        if request.len() > self.max_request_bytes {
            return Err(TransportError::RequestTooLarge {
                service: service.clone(),
            });
        }
        let Some(operation) = self.operations.get(&(service.clone(), path.to_owned())) else {
            let has_service = self
                .operations
                .keys()
                .any(|(registered_service, _)| registered_service == service);
            return if has_service {
                Err(TransportError::UnknownOperation {
                    service: service.clone(),
                })
            } else {
                Err(TransportError::UnknownService {
                    service: service.clone(),
                })
            };
        };

        if !try_acquire_in_flight(&self.in_flight, self.max_in_flight) {
            return Err(TransportError::Overloaded {
                service: service.clone(),
            });
        }
        let _guard = InFlightGuard(self.in_flight.clone());
        operation.invoke(request, self.max_response_bytes).await
    }
}

#[cfg(test)]
mod tests;
