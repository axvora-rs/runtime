#[cfg(feature = "crypto")]
use std::collections::BTreeSet;
use std::{collections::BTreeMap, future::Future, time::Duration};

#[cfg(not(feature = "service-http"))]
use crate::ConfigurationError;
#[cfg(feature = "csrf")]
use crate::CsrfConfig;
use crate::builder::{MAX_SHUTDOWN_TIMEOUT, MAX_STARTUP_TIMEOUT};
use crate::{ApplicationConfig, Axvora, AxvoraBuilder, HostError, HttpService};
use async_trait::async_trait;
use axum::http::StatusCode;
use axum::{Router, routing::get};
#[cfg(any(feature = "service-communication", feature = "service-http"))]
use axvora_communication::SERVICE_CLIENT_CAPABILITY;
use axvora_core::{RouteContract, ServiceDatabaseDependency, ServiceDependency};
use axvora_core::{Service, ServiceContext, ServiceDescriptor, ServiceId};
use axvora_db::{
    DatabaseCapabilities, DatabaseConfig, DatabaseEngine, DatabaseError, DatabaseFamily,
    DatabaseId, DatabaseProvider,
};
#[cfg(feature = "service-communication")]
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Notify;

struct TestService {
    descriptor: ServiceDescriptor,
}

#[async_trait]
impl Service for TestService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }
}

impl HttpService for TestService {
    fn router(&self) -> Router {
        let path = format!("/test/{}", self.descriptor.id);
        Router::new().route(&path, get(|| async { StatusCode::OK }))
    }
}

struct MockEngine {
    shutdowns: Arc<AtomicUsize>,
}

struct BlockingShutdownEngine {
    shutdowns: Arc<AtomicUsize>,
    entered: Arc<Notify>,
}

#[async_trait]
impl DatabaseEngine for BlockingShutdownEngine {
    fn provider_id(&self) -> &'static str {
        "blocking-mock"
    }

    fn capabilities(&self) -> DatabaseCapabilities {
        DatabaseCapabilities::new(DatabaseFamily::KeyValue)
    }

    fn native_handle(&self) -> &dyn std::any::Any {
        self
    }

    async fn health_check(&self) -> Result<(), DatabaseError> {
        Ok(())
    }

    async fn shutdown(&self) {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        self.entered.notify_one();
        std::future::pending().await
    }
}

struct BlockingShutdownProvider {
    shutdowns: Arc<AtomicUsize>,
    entered: Arc<Notify>,
}

#[async_trait]
impl DatabaseProvider for BlockingShutdownProvider {
    fn id(&self) -> &'static str {
        "blocking-mock"
    }

    fn capabilities(&self) -> DatabaseCapabilities {
        DatabaseCapabilities::new(DatabaseFamily::KeyValue)
    }

    async fn connect(
        &self,
        _config: &DatabaseConfig,
    ) -> Result<Arc<dyn DatabaseEngine>, DatabaseError> {
        Ok(Arc::new(BlockingShutdownEngine {
            shutdowns: self.shutdowns.clone(),
            entered: self.entered.clone(),
        }))
    }
}

struct PendingConnectGuard(Arc<AtomicUsize>);

impl Drop for PendingConnectGuard {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct BlockingConnectProvider {
    entered: Arc<Notify>,
    cancelled: Arc<AtomicUsize>,
}

#[async_trait]
impl DatabaseProvider for BlockingConnectProvider {
    fn id(&self) -> &'static str {
        "blocking-connect"
    }

    fn capabilities(&self) -> DatabaseCapabilities {
        DatabaseCapabilities::new(DatabaseFamily::KeyValue)
    }

    async fn connect(
        &self,
        _config: &DatabaseConfig,
    ) -> Result<Arc<dyn DatabaseEngine>, DatabaseError> {
        let _guard = PendingConnectGuard(Arc::clone(&self.cancelled));
        self.entered.notify_one();
        std::future::pending().await
    }
}

#[async_trait]
impl DatabaseEngine for MockEngine {
    fn provider_id(&self) -> &'static str {
        "mock"
    }

    fn capabilities(&self) -> DatabaseCapabilities {
        DatabaseCapabilities::new(DatabaseFamily::KeyValue)
    }

    fn native_handle(&self) -> &dyn std::any::Any {
        self
    }

    async fn health_check(&self) -> Result<(), DatabaseError> {
        Ok(())
    }

    async fn shutdown(&self) {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
    }
}

struct MockProvider {
    connects: Arc<AtomicUsize>,
    shutdowns: Arc<AtomicUsize>,
}

#[async_trait]
impl DatabaseProvider for MockProvider {
    fn id(&self) -> &'static str {
        "mock"
    }

    fn capabilities(&self) -> DatabaseCapabilities {
        DatabaseCapabilities::new(DatabaseFamily::KeyValue)
    }

    async fn connect(
        &self,
        _config: &DatabaseConfig,
    ) -> Result<Arc<dyn DatabaseEngine>, DatabaseError> {
        self.connects.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(MockEngine {
            shutdowns: self.shutdowns.clone(),
        }))
    }
}

struct DatabaseAwareService {
    descriptor: ServiceDescriptor,
    received_database: Arc<AtomicBool>,
}

#[cfg(feature = "service-communication")]
struct CommunicationAwareService {
    descriptor: ServiceDescriptor,
    received_client: Arc<AtomicBool>,
}

#[cfg(feature = "service-communication")]
struct MockServiceTransport;

#[cfg(feature = "service-communication")]
#[derive(Deserialize, Serialize)]
struct LocalEchoCall {
    value: String,
}

#[cfg(feature = "service-communication")]
impl axvora_communication::ServiceCall for LocalEchoCall {
    type Response = String;

    const SERVICE_ID: &'static str = "local-echo";
    const PATH: &'static str = "v1/echo";
}

#[cfg(feature = "service-communication")]
#[derive(Deserialize, Serialize)]
struct RemoteEchoCall;

#[cfg(feature = "service-communication")]
impl axvora_communication::ServiceCall for RemoteEchoCall {
    type Response = String;

    const SERVICE_ID: &'static str = "remote-echo";
    const PATH: &'static str = "v1/echo";
}

#[cfg(feature = "service-communication")]
#[derive(Deserialize, Serialize)]
struct MissingLocalOperation {
    value: String,
}

#[cfg(feature = "service-communication")]
impl axvora_communication::ServiceCall for MissingLocalOperation {
    type Response = String;

    const SERVICE_ID: &'static str = "local-echo";
    const PATH: &'static str = "v1/missing";
}

#[cfg(feature = "service-communication")]
struct RemoteFallbackTransport(Arc<AtomicUsize>);

#[cfg(feature = "service-communication")]
#[async_trait]
impl axvora_communication::ServiceTransport for RemoteFallbackTransport {
    async fn send(
        &self,
        service: &ServiceId,
        path: &str,
        _request: Vec<u8>,
    ) -> Result<Vec<u8>, axvora_communication::TransportError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        if service.as_str() != "remote-echo" || path != "v1/echo" {
            return Err(axvora_communication::TransportError::Unavailable {
                service: service.clone(),
            });
        }
        Ok(br#""remote""#.to_vec())
    }
}

#[cfg(feature = "service-communication")]
#[async_trait]
impl axvora_communication::ServiceTransport for MockServiceTransport {
    async fn send(
        &self,
        _service: &ServiceId,
        _path: &str,
        _request: Vec<u8>,
    ) -> Result<Vec<u8>, axvora_communication::TransportError> {
        Ok(b"{}".to_vec())
    }
}

#[cfg(feature = "service-communication")]
#[async_trait]
impl Service for CommunicationAwareService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let client = context
            .resource::<axvora_communication::ServiceClient>(
                axvora_communication::SERVICE_CLIENT_RESOURCE,
            )
            .ok_or("service client was not injected")?;
        let _ = client;
        self.received_client.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(feature = "crypto")]
struct CryptoAwareService {
    descriptor: ServiceDescriptor,
    received_policy: Arc<AtomicBool>,
}

#[cfg(feature = "crypto")]
#[async_trait]
impl Service for CryptoAwareService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let policy = context
            .resource::<axvora_crypto::CryptoPolicy>("crypto.policy")
            .ok_or("crypto policy was not injected")?;
        if policy.version.as_str() != "test-policy" {
            return Err("unexpected crypto policy version".into());
        }
        self.received_policy.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[async_trait]
impl Service for DatabaseAwareService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let handle = context
            .resource::<axvora_db::DatabaseHandle>("users")
            .ok_or("users database was not injected")?;
        if handle.engine().provider_id() != "mock" {
            return Err("unexpected database provider".into());
        }
        if context
            .resource::<axvora_db::DatabaseHandle>("orders")
            .is_some()
        {
            return Err("undeclared database leaked into service context".into());
        }
        self.received_database.store(true, Ordering::Relaxed);
        Ok(())
    }
}

struct HookService {
    descriptor: ServiceDescriptor,
    events: Arc<Mutex<Vec<String>>>,
    fail_start: bool,
    fail_shutdown: bool,
}

#[async_trait]
impl Service for HookService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        _context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
            .push(format!("start:{}", self.descriptor.id));
        if self.fail_start {
            return Err(std::io::Error::other("expected test start error").into());
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
            .push(format!("stop:{}", self.descriptor.id));
        if self.fail_shutdown {
            return Err(std::io::Error::other("expected test shutdown error").into());
        }
        Ok(())
    }
}

struct BlockingStartService {
    descriptor: ServiceDescriptor,
    events: Arc<Mutex<Vec<String>>>,
    entered: Arc<Notify>,
    stopped: Arc<Notify>,
    fail_shutdown: bool,
}

struct BlockingShutdownService {
    descriptor: ServiceDescriptor,
    entered: Arc<Notify>,
    shutdowns: Arc<AtomicUsize>,
}

#[async_trait]
impl Service for BlockingShutdownService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        _context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.shutdowns.fetch_add(1, Ordering::Relaxed) == 0 {
            self.entered.notify_one();
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl Service for BlockingStartService {
    fn descriptor(&self) -> ServiceDescriptor {
        self.descriptor.clone()
    }

    async fn start(
        &mut self,
        _context: &ServiceContext,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
            .push(format!("start:{}", self.descriptor.id));
        self.entered.notify_one();
        std::future::pending().await
    }

    async fn shutdown(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}"))
            .push(format!("stop:{}", self.descriptor.id));
        self.stopped.notify_one();
        if self.fail_shutdown {
            Err(std::io::Error::other("expected cancellation cleanup error").into())
        } else {
            Ok(())
        }
    }
}

fn service(id: &str) -> TestService {
    TestService {
        descriptor: ServiceDescriptor::new(valid_id(id), "0.1.0"),
    }
}

#[cfg(feature = "crypto")]
fn test_crypto_policy() -> axvora_crypto::CryptoPolicy {
    use axvora_crypto::{
        AuthenticationPolicy, CryptoPolicy, KeyExchangeGroup, PolicyVersion, SecurityProfile,
        SignaturePolicy, StoragePolicy, TlsVersion, TransportPolicy,
    };

    CryptoPolicy {
        version: PolicyVersion::new("test-policy")
            .unwrap_or_else(|error| panic!("valid test policy version: {error}")),
        profile: SecurityProfile::PostQuantumRequired,
        transport: TransportPolicy {
            minimum_version: TlsVersion::Tls13,
            allowed_key_exchange_groups: BTreeSet::from([KeyExchangeGroup::X25519MlKem768]),
            require_hybrid_key_exchange: true,
            allow_session_resumption: false,
            allow_early_data: false,
        },
        authentication: AuthenticationPolicy::default(),
        signatures: SignaturePolicy::default(),
        storage: StoragePolicy::default(),
        providers: axvora_crypto::ProviderPolicy::default(),
        exceptions: Vec::new(),
    }
}

fn valid_id(value: &str) -> ServiceId {
    ServiceId::new(value).unwrap_or_else(|error| panic!("test service id must be valid: {error}"))
}

mod anomaly;
mod builder;
mod http;
mod shutdown;
mod slo;
mod startup;
