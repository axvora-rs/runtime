use super::*;
use std::{future::Ready, num::NonZeroUsize, sync::Arc};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{ServiceCall, ServiceCallError, ServiceClient, ServiceTransport, TransportError};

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
            NonZeroUsize::new(1).unwrap_or_else(|| panic!("test response limit must be positive")),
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
            NonZeroUsize::new(1).unwrap_or_else(|| panic!("test request limit must be positive")),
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
