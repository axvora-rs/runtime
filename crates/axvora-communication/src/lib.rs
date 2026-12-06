//! Typed service-to-service calls with replaceable transports.
//!
//! The caller owns request and response types. [`ServiceClient`] serializes
//! those types and delegates delivery to a [`ServiceTransport`]. The optional
//! `InProcessServiceTransport` dispatches embedded calls to typed handlers.
//! The optional `http` feature supplies a bounded, authenticated HTTP
//! implementation.

use std::{io, io::Write, num::NonZeroUsize, sync::Arc};

use async_trait::async_trait;
use axvora_core::ServiceId;
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Resource name used by `axvora-host` to inject a [`ServiceClient`].
pub const SERVICE_CLIENT_RESOURCE: &str = "axvora.service_client";

/// Capability required by a service that uses an injected [`ServiceClient`].
pub const SERVICE_CLIENT_CAPABILITY: &str = "communication.service_client";

const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// One typed request and its response contract.
pub trait ServiceCall: Serialize + Send + Sync {
    /// Response type decoded from the target service's JSON response.
    type Response: DeserializeOwned + Send;

    /// Stable service identifier selected by the application's discovery map.
    const SERVICE_ID: &'static str;

    /// Relative operation path, such as `v1/orders/create`.
    const PATH: &'static str;
}

/// Errors a transport can report without exposing payloads, credentials, or URLs.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum TransportError {
    /// No adapter is configured for the requested service.
    #[error("no transport provider is configured for service `{service}`")]
    UnknownService { service: ServiceId },
    /// The service exists but has no handler for this operation.
    #[error("service `{service}` has no handler for this operation")]
    UnknownOperation { service: ServiceId },
    /// The operation path is invalid or cannot be represented by this transport.
    #[error("service `{service}` operation path is invalid")]
    InvalidPath { service: ServiceId },
    /// The serialized request exceeds the configured byte limit.
    #[error("service `{service}` request exceeds its configured size limit")]
    RequestTooLarge { service: ServiceId },
    /// The response exceeds the configured byte limit.
    #[error("service `{service}` response exceeds its configured size limit")]
    ResponseTooLarge { service: ServiceId },
    /// The remote service returned a non-success status.
    #[error("service `{service}` returned HTTP status {status}")]
    Rejected { service: ServiceId, status: u16 },
    /// The operation exceeded its configured deadline.
    #[error("service `{service}` did not respond before its deadline")]
    TimedOut { service: ServiceId },
    /// The transport failed before receiving a successful response.
    #[error("service `{service}` transport failed")]
    Unavailable { service: ServiceId },
    /// The in-process service concurrency budget is exhausted.
    #[error("service `{service}` is at its in-flight request limit")]
    Overloaded { service: ServiceId },
    /// An in-process handler could not decode the request contract.
    #[error("service `{service}` received an invalid request contract")]
    InvalidRequest { service: ServiceId },
    /// An in-process handler could not encode its response contract.
    #[error("service `{service}` produced an invalid response contract")]
    InvalidResponse { service: ServiceId },
}

/// Errors returned by the typed service client.
#[derive(Debug, Error)]
pub enum ServiceCallError {
    /// The request contract names a malformed service identifier.
    #[error("service call declares invalid service identifier `{0}`")]
    InvalidServiceId(String),
    /// The operation path is malformed.
    #[error("service call path is invalid for `{0}`")]
    InvalidPath(ServiceId),
    /// The request could not be encoded as JSON.
    #[error("service request could not be serialized")]
    Serialize(#[source] serde_json::Error),
    /// The request exceeded this client's serialization budget.
    #[error("service request exceeds the configured {max_bytes}-byte limit")]
    RequestTooLarge { max_bytes: usize },
    /// The response could not be decoded as the declared response type.
    #[error("service `{service}` returned an invalid response")]
    Deserialize {
        service: ServiceId,
        #[source]
        source: serde_json::Error,
    },
    /// The selected transport rejected or could not deliver the call.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// Replaceable delivery adapter for local, HTTP, or other service transports.
#[async_trait]
pub trait ServiceTransport: Send + Sync {
    /// Sends one serialized request and returns one serialized response.
    ///
    /// Implementations must not retry implicitly: callers may issue
    /// non-idempotent operations, and a lost response leaves commit outcome
    /// uncertain.
    async fn send(
        &self,
        service: &ServiceId,
        path: &str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError>;
}

/// Typed client facade over a replaceable service transport.
#[derive(Clone)]
pub struct ServiceClient {
    transport: Arc<dyn ServiceTransport>,
    max_request_bytes: usize,
}

impl ServiceClient {
    /// Creates a client backed by one application-selected transport.
    pub fn new(transport: impl ServiceTransport + 'static) -> Self {
        Self {
            transport: Arc::new(transport),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        }
    }

    /// Creates a client with an explicit positive request serialization limit.
    pub fn with_request_limit(
        transport: impl ServiceTransport + 'static,
        max_request_bytes: NonZeroUsize,
    ) -> Self {
        Self {
            transport: Arc::new(transport),
            max_request_bytes: max_request_bytes.get(),
        }
    }

    /// Routes calls through `primary`, falling back only when it has no
    /// provider for the requested service.
    ///
    /// Operation errors from the primary transport are preserved. This lets
    /// applications compose local handlers with a remote endpoint map without
    /// hiding a missing local operation or a failed local call.
    pub fn with_fallback(
        primary: impl ServiceTransport + 'static,
        fallback: ServiceClient,
    ) -> Self {
        let max_request_bytes = fallback.max_request_bytes;
        Self {
            transport: Arc::new(FallbackTransport {
                primary: Arc::new(primary),
                fallback,
            }),
            max_request_bytes,
        }
    }

    /// Sends a typed call without automatic retries.
    pub async fn call<C: ServiceCall>(&self, call: &C) -> Result<C::Response, ServiceCallError> {
        let service = ServiceId::new(C::SERVICE_ID)
            .map_err(|_| ServiceCallError::InvalidServiceId(C::SERVICE_ID.to_owned()))?;
        if !is_valid_operation_path(C::PATH) {
            return Err(ServiceCallError::InvalidPath(service));
        }
        let request =
            serialize_bounded_json(call, self.max_request_bytes).map_err(|error| match error {
                BoundedJsonError::TooLarge => ServiceCallError::RequestTooLarge {
                    max_bytes: self.max_request_bytes,
                },
                BoundedJsonError::Json(source) => ServiceCallError::Serialize(source),
            })?;
        let response = self.transport.send(&service, C::PATH, request).await?;
        serde_json::from_slice(&response)
            .map_err(|source| ServiceCallError::Deserialize { service, source })
    }
}

struct FallbackTransport {
    primary: Arc<dyn ServiceTransport>,
    fallback: ServiceClient,
}

#[async_trait]
impl ServiceTransport for FallbackTransport {
    async fn send(
        &self,
        service: &ServiceId,
        path: &str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError> {
        match self.primary.send(service, path, request.clone()).await {
            Err(TransportError::UnknownService { .. }) => {
                self.fallback.transport.send(service, path, request).await
            }
            result => result,
        }
    }
}

pub(crate) enum BoundedJsonError {
    TooLarge,
    Json(serde_json::Error),
}

pub(crate) fn serialize_bounded_json<T: Serialize>(
    value: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedJsonError> {
    let mut writer = BoundedBuffer {
        bytes: Vec::new(),
        max_bytes,
        exceeded: false,
    };
    if let Err(error) = serde_json::to_writer(&mut writer, value) {
        return if writer.exceeded {
            Err(BoundedJsonError::TooLarge)
        } else {
            Err(BoundedJsonError::Json(error))
        };
    }
    Ok(writer.bytes)
}

struct BoundedBuffer {
    bytes: Vec<u8>,
    max_bytes: usize,
    exceeded: bool,
}

impl Write for BoundedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > self.max_bytes {
            self.exceeded = true;
            return Err(io::Error::other("request serialization limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn is_valid_operation_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    })
}

mod in_process;

pub use in_process::{
    InProcessRegistrationError, InProcessServiceTransport, InProcessServiceTransportBuilder,
};

#[cfg(feature = "http")]
mod http;

#[cfg(feature = "http")]
pub use http::{
    BearerToken, EndpointError, HttpServiceEndpoint, HttpServiceTransport,
    HttpServiceTransportBuilder,
};

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axvora_core::ServiceId;
    use serde::{Deserialize, Serialize};

    use super::{
        ServiceCall, ServiceCallError, ServiceClient, ServiceTransport, TransportError,
        is_valid_operation_path,
    };

    #[derive(Serialize)]
    struct Ping {
        value: String,
    }

    #[derive(Deserialize, Debug, Eq, PartialEq)]
    struct Pong {
        value: String,
    }

    impl ServiceCall for Ping {
        type Response = Pong;
        const SERVICE_ID: &'static str = "catalog";
        const PATH: &'static str = "v1/ping";
    }

    struct EchoTransport {
        calls: Arc<Mutex<usize>>,
    }

    struct ErrorTransport(TransportError);

    #[async_trait::async_trait]
    impl ServiceTransport for ErrorTransport {
        async fn send(
            &self,
            _service: &ServiceId,
            _path: &str,
            _request: Vec<u8>,
        ) -> Result<Vec<u8>, TransportError> {
            Err(self.0.clone())
        }
    }

    #[async_trait::async_trait]
    impl ServiceTransport for EchoTransport {
        async fn send(
            &self,
            service: &ServiceId,
            path: &str,
            request: Vec<u8>,
        ) -> Result<Vec<u8>, TransportError> {
            assert_eq!(service.as_str(), "catalog");
            assert_eq!(path, "v1/ping");
            *self.calls.lock().unwrap_or_else(|error| error.into_inner()) += 1;
            Ok(request)
        }
    }

    #[tokio::test]
    async fn client_round_trips_typed_contract_through_transport() {
        let calls = Arc::new(Mutex::new(0));
        let client = ServiceClient::new(EchoTransport {
            calls: calls.clone(),
        });
        let response = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("typed call succeeds: {error}"));
        assert_eq!(
            response,
            Pong {
                value: "hello".to_owned()
            }
        );
        assert_eq!(*calls.lock().unwrap_or_else(|error| error.into_inner()), 1);
    }

    #[tokio::test]
    async fn fallback_is_used_only_when_primary_has_no_service_provider() {
        let fallback_calls = Arc::new(Mutex::new(0));
        let client = ServiceClient::with_fallback(
            ErrorTransport(TransportError::UnknownService {
                service: ServiceId::new("catalog")
                    .unwrap_or_else(|error| panic!("valid test id: {error}")),
            }),
            ServiceClient::new(EchoTransport {
                calls: fallback_calls.clone(),
            }),
        );

        let response = client
            .call(&Ping {
                value: "fallback".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("fallback should dispatch: {error}"));

        assert_eq!(response.value, "fallback");
        assert_eq!(
            *fallback_calls
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
            1
        );
    }

    #[tokio::test]
    async fn fallback_does_not_hide_primary_operation_errors() {
        let fallback_calls = Arc::new(Mutex::new(0));
        let client = ServiceClient::with_fallback(
            ErrorTransport(TransportError::UnknownOperation {
                service: ServiceId::new("catalog")
                    .unwrap_or_else(|error| panic!("valid test id: {error}")),
            }),
            ServiceClient::new(EchoTransport {
                calls: fallback_calls.clone(),
            }),
        );

        assert!(matches!(
            client
                .call(&Ping {
                    value: "local".into()
                })
                .await,
            Err(ServiceCallError::Transport(
                TransportError::UnknownOperation { .. }
            ))
        ));
        assert_eq!(
            *fallback_calls
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
            0
        );
    }

    #[test]
    fn operation_paths_reject_absolute_traversal_and_dynamic_queries() {
        for path in [
            "",
            "/v1/orders",
            "../admin",
            "v1/../admin",
            "v1/orders?all=1",
        ] {
            assert!(
                !is_valid_operation_path(path),
                "accepted unsafe path {path}"
            );
        }
        assert!(is_valid_operation_path("v1/orders.create"));
    }

    #[tokio::test]
    async fn malformed_contract_identifiers_fail_before_transport() {
        struct InvalidCall;
        impl Serialize for InvalidCall {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                serializer.serialize_unit()
            }
        }
        impl ServiceCall for InvalidCall {
            type Response = ();
            const SERVICE_ID: &'static str = "Bad ID";
            const PATH: &'static str = "v1/call";
        }

        let client = ServiceClient::new(EchoTransport {
            calls: Arc::new(Mutex::new(0)),
        });
        assert!(matches!(
            client.call(&InvalidCall).await,
            Err(ServiceCallError::InvalidServiceId(_))
        ));
    }

    #[tokio::test]
    async fn request_serialization_stops_at_the_client_limit() {
        let calls = Arc::new(Mutex::new(0));
        let limit = std::num::NonZeroUsize::new(8)
            .unwrap_or_else(|| panic!("test request limit must be positive"));
        let client = ServiceClient::with_request_limit(
            EchoTransport {
                calls: calls.clone(),
            },
            limit,
        );
        assert!(matches!(
            client
                .call(&Ping {
                    value: "a payload too large".to_owned(),
                })
                .await,
            Err(ServiceCallError::RequestTooLarge { max_bytes: 8 })
        ));
        assert_eq!(*calls.lock().unwrap_or_else(|error| error.into_inner()), 0);
    }
}
