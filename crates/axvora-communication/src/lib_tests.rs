use super::*;
use std::sync::{Arc, Mutex};

use axvora_core::ServiceId;
use serde::{Deserialize, Serialize};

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
