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
mod tests {
    use std::{future::Ready, num::NonZeroUsize, sync::Arc};

    use serde::{Deserialize, Serialize};
    use tokio::sync::Notify;

    use crate::{ServiceCall, ServiceCallError, ServiceClient, ServiceTransport, TransportError};

    use super::{
        InProcessRegistrationError, InProcessServiceTransport, InProcessServiceTransportBuilder,
    };

    #[derive(Deserialize, Serialize)]
    struct Ping {
        value: String,
    }

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Pong {
        value: String,
    }

    impl ServiceCall for Ping {
        type Response = Pong;
        const SERVICE_ID: &'static str = "catalog";
        const PATH: &'static str = "v1/ping";
    }

    #[derive(Deserialize, Serialize)]
    struct MissingOperation;

    impl ServiceCall for MissingOperation {
        type Response = Pong;
        const SERVICE_ID: &'static str = "catalog";
        const PATH: &'static str = "v1/missing";
    }

    #[derive(Deserialize, Serialize)]
    struct MissingService;

    impl ServiceCall for MissingService {
        type Response = Pong;
        const SERVICE_ID: &'static str = "inventory";
        const PATH: &'static str = "v1/ping";
    }

    fn handler() -> impl Fn(Ping) -> Ready<Pong> + Send + Sync + 'static {
        |ping| std::future::ready(Pong { value: ping.value })
    }

    fn transport() -> InProcessServiceTransport {
        InProcessServiceTransportBuilder::default()
            .operation::<Ping, _, _>(handler())
            .and_then(InProcessServiceTransportBuilder::build)
            .unwrap_or_else(|error| panic!("build in-process transport: {error}"))
    }

    #[tokio::test]
    async fn dispatches_a_typed_call_to_its_registered_handler() {
        let client = ServiceClient::new(transport());
        let response = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("in-process call succeeds: {error}"));
        assert_eq!(
            response,
            Pong {
                value: "hello".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn missing_service_and_operation_have_distinct_errors() {
        let client = ServiceClient::new(transport());
        assert!(matches!(
            client.call(&MissingOperation).await,
            Err(ServiceCallError::Transport(
                TransportError::UnknownOperation { .. }
            ))
        ));
        assert!(matches!(
            client.call(&MissingService).await,
            Err(ServiceCallError::Transport(
                TransportError::UnknownService { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn malformed_requests_fail_without_leaking_the_payload() {
        let transport = transport();
        let service = axvora_core::ServiceId::new("catalog")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        let error = match transport
            .send(&service, "v1/ping", b"sensitive malformed payload".to_vec())
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("malformed payload must be rejected"),
        };
        assert!(matches!(error, TransportError::InvalidRequest { .. }));
        assert!(!error.to_string().contains("sensitive malformed payload"));
    }

    #[tokio::test]
    async fn configured_response_limit_is_enforced() {
        let transport = InProcessServiceTransportBuilder::default()
            .with_response_limit(
                NonZeroUsize::new(1)
                    .unwrap_or_else(|| panic!("test response limit must be positive")),
            )
            .operation::<Ping, _, _>(handler())
            .and_then(InProcessServiceTransportBuilder::build)
            .unwrap_or_else(|error| panic!("build limited transport: {error}"));
        let client = ServiceClient::new(transport);
        assert!(matches!(
            client
                .call(&Ping {
                    value: "hello".to_owned(),
                })
                .await,
            Err(ServiceCallError::Transport(
                TransportError::ResponseTooLarge { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn direct_transport_requests_are_bounded() {
        let transport = InProcessServiceTransportBuilder::default()
            .with_request_limit(
                NonZeroUsize::new(1)
                    .unwrap_or_else(|| panic!("test request limit must be positive")),
            )
            .operation::<Ping, _, _>(handler())
            .and_then(InProcessServiceTransportBuilder::build)
            .unwrap_or_else(|error| panic!("build limited transport: {error}"));
        let service = axvora_core::ServiceId::new("catalog")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        assert!(matches!(
            transport.send(&service, "v1/ping", vec![0; 2]).await,
            Err(TransportError::RequestTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn concurrent_handlers_are_bounded_and_excess_calls_fail_fast() {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let handler_started = started.clone();
        let handler_release = release.clone();
        let transport = InProcessServiceTransportBuilder::default()
            .with_max_in_flight(
                NonZeroUsize::new(1)
                    .unwrap_or_else(|| panic!("test concurrency limit must be positive")),
            )
            .operation::<Ping, _, _>(move |_| {
                let started = handler_started.clone();
                let release = handler_release.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    Pong {
                        value: "released".to_owned(),
                    }
                }
            })
            .and_then(InProcessServiceTransportBuilder::build)
            .unwrap_or_else(|error| panic!("build limited transport: {error}"));
        let client = ServiceClient::new(transport);
        let first_client = client.clone();
        let first = tokio::spawn(async move {
            first_client
                .call(&Ping {
                    value: "first".to_owned(),
                })
                .await
        });
        started.notified().await;

        assert!(matches!(
            client
                .call(&Ping {
                    value: "second".to_owned(),
                })
                .await,
            Err(ServiceCallError::Transport(
                TransportError::Overloaded { .. }
            ))
        ));
        release.notify_one();
        assert!(first.await.is_ok_and(|result| result.is_ok()));
    }

    #[test]
    fn duplicate_operation_and_empty_registry_are_rejected() {
        let builder = InProcessServiceTransportBuilder::default()
            .operation::<Ping, _, _>(handler())
            .unwrap_or_else(|error| panic!("register initial operation: {error}"));
        assert!(matches!(
            builder.operation::<Ping, _, _>(handler()),
            Err(InProcessRegistrationError::DuplicateOperation { .. })
        ));
        assert_eq!(
            InProcessServiceTransportBuilder::default().build().err(),
            Some(InProcessRegistrationError::Empty)
        );
    }

    #[tokio::test]
    async fn handlers_can_hold_shared_application_state() {
        let value = Arc::new("catalog-state".to_owned());
        let handler_state = value.clone();
        let transport = InProcessServiceTransportBuilder::default()
            .operation::<Ping, _, _>(move |_| {
                let state = handler_state.clone();
                async move {
                    Pong {
                        value: state.as_str().to_owned(),
                    }
                }
            })
            .and_then(InProcessServiceTransportBuilder::build)
            .unwrap_or_else(|error| panic!("build stateful transport: {error}"));
        let response = ServiceClient::new(transport)
            .call(&Ping {
                value: "ignored".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("stateful in-process call succeeds: {error}"));
        assert_eq!(response.value, "catalog-state");
    }
}
