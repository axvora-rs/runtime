use std::{collections::BTreeMap, fmt, net::IpAddr, sync::Arc, time::Duration};

use axvora_core::ServiceId;
use reqwest::{
    Certificate, Client, Url,
    header::{AUTHORIZATION, HeaderValue},
    redirect::Policy,
};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::{ServiceTransport, TransportError, is_valid_operation_path};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;
const DEFAULT_MAX_IN_FLIGHT: usize = 64;

/// A prevalidated bearer credential whose debug output is always redacted.
#[derive(Clone)]
pub struct BearerToken(HeaderValue);

impl BearerToken {
    /// Validates and stores one bearer token without exposing it through `Debug`.
    pub fn new(value: impl AsRef<str>) -> Result<Self, EndpointError> {
        let value = value.as_ref();
        let token = value.trim_end_matches('=');
        if token.is_empty()
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
            || !value[token.len()..].bytes().all(|byte| byte == b'=')
        {
            return Err(EndpointError::InvalidBearerToken);
        }
        let mut header = HeaderValue::from_str(&format!("Bearer {value}"))
            .map_err(|_| EndpointError::InvalidBearerToken)?;
        header.set_sensitive(true);
        Ok(Self(header))
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken([redacted])")
    }
}

/// Validated HTTP endpoint and resource budgets for one remote service.
pub struct HttpServiceEndpoint {
    base_url: Url,
    authorization: BearerToken,
    timeout: Duration,
    max_request_bytes: usize,
    max_response_bytes: usize,
    max_in_flight: usize,
}

impl HttpServiceEndpoint {
    /// Creates an authenticated endpoint. HTTPS is required except for loopback
    /// hosts used by local development and tests.
    pub fn new(base_url: &str, authorization: BearerToken) -> Result<Self, EndpointError> {
        let mut base_url = Url::parse(base_url).map_err(|_| EndpointError::InvalidBaseUrl)?;
        let local_http = base_url.scheme() == "http" && is_loopback_host(base_url.host_str());
        if !matches!(base_url.scheme(), "http" | "https")
            || (base_url.scheme() != "https" && !local_http)
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(EndpointError::InvalidBaseUrl);
        }
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        Ok(Self {
            base_url,
            authorization,
            timeout: DEFAULT_TIMEOUT,
            max_request_bytes: DEFAULT_BODY_LIMIT,
            max_response_bytes: DEFAULT_BODY_LIMIT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        })
    }

    /// Sets the whole-call deadline, including time waiting for a concurrency slot.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, EndpointError> {
        if timeout.is_zero() {
            return Err(EndpointError::ZeroTimeout);
        }
        self.timeout = timeout;
        Ok(self)
    }

    /// Sets independent serialized request and response size bounds.
    pub fn with_body_limits(
        mut self,
        max_request_bytes: usize,
        max_response_bytes: usize,
    ) -> Result<Self, EndpointError> {
        if max_request_bytes == 0 || max_response_bytes == 0 {
            return Err(EndpointError::ZeroBodyLimit);
        }
        self.max_request_bytes = max_request_bytes;
        self.max_response_bytes = max_response_bytes;
        Ok(self)
    }

    /// Sets the maximum number of concurrent requests to this service.
    pub fn with_max_in_flight(mut self, max_in_flight: usize) -> Result<Self, EndpointError> {
        if max_in_flight == 0 {
            return Err(EndpointError::ZeroConcurrency);
        }
        self.max_in_flight = max_in_flight;
        Ok(self)
    }
}

impl fmt::Debug for HttpServiceEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpServiceEndpoint")
            .field("base_url", &self.base_url)
            .field("authorization", &self.authorization)
            .field("timeout", &self.timeout)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_in_flight", &self.max_in_flight)
            .finish()
    }
}

/// HTTP endpoint configuration errors.
#[derive(Debug, Error)]
pub enum EndpointError {
    /// The URL must be an HTTP(S) base URL without user info, query or fragment.
    #[error("invalid service endpoint URL")]
    InvalidBaseUrl,
    /// Bearer credentials must use the RFC 6750 token alphabet.
    #[error("invalid bearer token")]
    InvalidBearerToken,
    /// Deadlines must be positive.
    #[error("service call timeout must be greater than zero")]
    ZeroTimeout,
    /// Request and response limits must be positive.
    #[error("service request and response limits must be greater than zero")]
    ZeroBodyLimit,
    /// Concurrency limits must be positive.
    #[error("service concurrency limit must be greater than zero")]
    ZeroConcurrency,
    /// A service endpoint can be configured only once.
    #[error("service endpoint is already configured")]
    DuplicateService,
    /// At least one endpoint is required to build an HTTP transport.
    #[error("at least one service endpoint is required")]
    NoEndpoints,
    /// The HTTP client could not be initialized.
    #[error("HTTP service client could not be initialized")]
    ClientBuild(#[source] reqwest::Error),
    /// A configured trusted certificate is not valid DER.
    #[error("trusted service root certificate is invalid")]
    InvalidTrustedRoot,
}

struct Endpoint {
    base_url: Url,
    authorization: BearerToken,
    timeout: Duration,
    max_request_bytes: usize,
    max_response_bytes: usize,
    semaphore: Arc<Semaphore>,
}

/// Bounded HTTP implementation of the provider-neutral service transport.
pub struct HttpServiceTransport {
    client: Client,
    endpoints: BTreeMap<ServiceId, Endpoint>,
}

impl HttpServiceTransport {
    /// Starts an HTTP transport builder.
    pub fn builder() -> HttpServiceTransportBuilder {
        HttpServiceTransportBuilder::default()
    }
}

/// Builder for service-specific endpoint, authentication, and resource limits.
#[derive(Default)]
pub struct HttpServiceTransportBuilder {
    endpoints: BTreeMap<ServiceId, HttpServiceEndpoint>,
    trusted_roots: Vec<Certificate>,
}

impl HttpServiceTransportBuilder {
    /// Adds a trusted root certificate encoded as DER.
    ///
    /// The certificate is merged with the platform or bundled trust store. TLS
    /// certificate-chain and server-name verification remain enabled.
    pub fn trusted_root_certificate_der(
        mut self,
        certificate_der: &[u8],
    ) -> Result<Self, EndpointError> {
        let certificate = Certificate::from_der(certificate_der)
            .map_err(|_| EndpointError::InvalidTrustedRoot)?;
        self.trusted_roots.push(certificate);
        Ok(self)
    }

    /// Registers one remote service endpoint.
    pub fn endpoint(
        mut self,
        service: ServiceId,
        endpoint: HttpServiceEndpoint,
    ) -> Result<Self, EndpointError> {
        if self.endpoints.contains_key(&service) {
            return Err(EndpointError::DuplicateService);
        }
        self.endpoints.insert(service, endpoint);
        Ok(self)
    }

    /// Builds an HTTP client with redirects disabled and independent service limits.
    pub fn build(self) -> Result<HttpServiceTransport, EndpointError> {
        if self.endpoints.is_empty() {
            return Err(EndpointError::NoEndpoints);
        }
        let client_builder = Client::builder().redirect(Policy::none());
        let client_builder = if self.trusted_roots.is_empty() {
            client_builder
        } else {
            client_builder.tls_certs_merge(self.trusted_roots)
        };
        let client = client_builder.build().map_err(EndpointError::ClientBuild)?;
        let endpoints = self
            .endpoints
            .into_iter()
            .map(|(service, config)| {
                (
                    service,
                    Endpoint {
                        base_url: config.base_url,
                        authorization: config.authorization,
                        timeout: config.timeout,
                        max_request_bytes: config.max_request_bytes,
                        max_response_bytes: config.max_response_bytes,
                        semaphore: Arc::new(Semaphore::new(config.max_in_flight)),
                    },
                )
            })
            .collect();
        Ok(HttpServiceTransport { client, endpoints })
    }
}

#[async_trait::async_trait]
impl ServiceTransport for HttpServiceTransport {
    async fn send(
        &self,
        service: &ServiceId,
        path: &str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError> {
        let endpoint =
            self.endpoints
                .get(service)
                .ok_or_else(|| TransportError::UnknownService {
                    service: service.clone(),
                })?;
        if !is_valid_operation_path(path) {
            return Err(TransportError::InvalidPath {
                service: service.clone(),
            });
        }
        if request.len() > endpoint.max_request_bytes {
            return Err(TransportError::RequestTooLarge {
                service: service.clone(),
            });
        }
        let url = endpoint
            .base_url
            .join(path)
            .map_err(|_| TransportError::InvalidPath {
                service: service.clone(),
            })?;
        let future = async {
            let _permit = endpoint
                .semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| TransportError::Unavailable {
                    service: service.clone(),
                })?;
            let mut response = self
                .client
                .post(url)
                .header(AUTHORIZATION, endpoint.authorization.0.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(request)
                .timeout(endpoint.timeout)
                .send()
                .await
                .map_err(|error| map_request_error(service, error))?;
            if !response.status().is_success() {
                return Err(TransportError::Rejected {
                    service: service.clone(),
                    status: response.status().as_u16(),
                });
            }
            if response
                .content_length()
                .is_some_and(|length| length > endpoint.max_response_bytes as u64)
            {
                return Err(TransportError::ResponseTooLarge {
                    service: service.clone(),
                });
            }
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| map_request_error(service, error))?
            {
                if body.len().saturating_add(chunk.len()) > endpoint.max_response_bytes {
                    return Err(TransportError::ResponseTooLarge {
                        service: service.clone(),
                    });
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        };
        match tokio::time::timeout(endpoint.timeout, future).await {
            Ok(result) => result,
            Err(_) => Err(TransportError::TimedOut {
                service: service.clone(),
            }),
        }
    }
}

fn map_request_error(service: &ServiceId, error: reqwest::Error) -> TransportError {
    if error.is_timeout() {
        TransportError::TimedOut {
            service: service.clone(),
        }
    } else {
        TransportError::Unavailable {
            service: service.clone(),
        }
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    host.is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use serde::{Deserialize, Serialize};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    use crate::{ServiceCall, ServiceCallError, ServiceClient};

    use super::{
        BearerToken, EndpointError, HttpServiceEndpoint, HttpServiceTransport, TransportError,
    };

    #[derive(Deserialize, Serialize)]
    struct Ping {
        value: String,
    }

    #[derive(Deserialize, Serialize, Debug, Eq, PartialEq)]
    struct Pong {
        value: String,
    }

    impl ServiceCall for Ping {
        type Response = Pong;
        const SERVICE_ID: &'static str = "catalog";
        const PATH: &'static str = "v1/ping";
    }

    #[derive(Serialize)]
    struct RedirectPing;

    impl ServiceCall for RedirectPing {
        type Response = Pong;
        const SERVICE_ID: &'static str = "catalog";
        const PATH: &'static str = "v1/redirect";
    }

    async fn start_server(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("bind local test server: {error}"));
        let address = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("read local test server address: {error}"));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{address}/"), task)
    }

    fn service_client(
        base_url: &str,
        timeout: Duration,
        request_limit: usize,
        response_limit: usize,
    ) -> ServiceClient {
        service_client_with_concurrency(base_url, timeout, request_limit, response_limit, 64)
    }

    fn service_client_with_concurrency(
        base_url: &str,
        timeout: Duration,
        request_limit: usize,
        response_limit: usize,
        max_in_flight: usize,
    ) -> ServiceClient {
        let service = axvora_core::ServiceId::new("catalog")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        let endpoint = HttpServiceEndpoint::new(
            base_url,
            BearerToken::new("test-token")
                .unwrap_or_else(|error| panic!("valid test token: {error}")),
        )
        .and_then(|endpoint| endpoint.with_timeout(timeout))
        .and_then(|endpoint| endpoint.with_body_limits(request_limit, response_limit))
        .and_then(|endpoint| endpoint.with_max_in_flight(max_in_flight))
        .unwrap_or_else(|error| panic!("valid test endpoint: {error}"));
        let transport = HttpServiceTransport::builder()
            .endpoint(service, endpoint)
            .and_then(|builder| builder.build())
            .unwrap_or_else(|error| panic!("build test transport: {error}"));
        ServiceClient::new(transport)
    }

    fn service_client_with_root(base_url: &str, root: &[u8]) -> ServiceClient {
        let service = axvora_core::ServiceId::new("catalog")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        let endpoint = HttpServiceEndpoint::new(
            base_url,
            BearerToken::new("test-token")
                .unwrap_or_else(|error| panic!("valid test token: {error}")),
        )
        .unwrap_or_else(|error| panic!("valid test endpoint: {error}"));
        let transport = HttpServiceTransport::builder()
            .trusted_root_certificate_der(root)
            .and_then(|builder| builder.endpoint(service, endpoint))
            .and_then(|builder| builder.build())
            .unwrap_or_else(|error| panic!("build trusted test transport: {error}"));
        ServiceClient::new(transport)
    }

    async fn start_tls_server(
        subject_alt_name: &str,
    ) -> (String, Vec<u8>, tokio::task::JoinHandle<()>) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key =
            KeyPair::generate().unwrap_or_else(|error| panic!("generate test CA key: {error}"));
        let ca_certificate = ca_params
            .self_signed(&ca_key)
            .unwrap_or_else(|error| panic!("issue test CA certificate: {error}"));
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let server_params = CertificateParams::new(vec![subject_alt_name.to_owned()])
            .unwrap_or_else(|error| panic!("valid server subject alternative name: {error}"));
        let server_key =
            KeyPair::generate().unwrap_or_else(|error| panic!("generate test server key: {error}"));
        let server_certificate = server_params
            .signed_by(&server_key, &issuer)
            .unwrap_or_else(|error| panic!("issue test server certificate: {error}"));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|error| panic!("select supported test TLS versions: {error}"))
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(server_certificate.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .unwrap_or_else(|error| panic!("configure test TLS server identity: {error}"));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("bind local TLS test server: {error}"));
        let address: SocketAddr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("read local TLS test server address: {error}"));
        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return;
            };
            let mut request = [0; 4096];
            if stream.read(&mut request).await.is_err() {
                return;
            }
            let body = r#"{"value":"verified TLS"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        (
            format!("https://{address}/"),
            ca_certificate.der().to_vec(),
            task,
        )
    }

    async fn authenticated_ping(headers: HeaderMap, Json(ping): Json<Ping>) -> Json<Pong> {
        assert_eq!(
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some("Bearer test-token")
        );
        Json(Pong { value: ping.value })
    }

    #[tokio::test]
    async fn http_transport_sends_bearer_auth_and_round_trips_typed_json() {
        let router = Router::new().route("/v1/ping", post(authenticated_ping));
        let (base_url, task) = start_server(router).await;
        let client = service_client(&base_url, Duration::from_secs(1), 1024, 1024);
        let result = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("HTTP service call succeeds: {error}"));
        assert_eq!(
            result,
            Pong {
                value: "hello".to_owned()
            }
        );
        task.abort();
    }

    async fn unavailable() -> (StatusCode, &'static str) {
        (StatusCode::SERVICE_UNAVAILABLE, "private upstream details")
    }

    #[tokio::test]
    async fn non_success_status_is_reported_without_response_body_or_retries() {
        let calls = Arc::new(AtomicUsize::new(0));
        let state = calls.clone();
        async fn counted_unavailable(
            State(calls): State<Arc<AtomicUsize>>,
        ) -> (StatusCode, &'static str) {
            calls.fetch_add(1, Ordering::SeqCst);
            unavailable().await
        }
        let router = Router::new()
            .route("/v1/ping", post(counted_unavailable))
            .with_state(state);
        let (base_url, task) = start_server(router).await;
        let client = service_client(&base_url, Duration::from_secs(1), 1024, 1024);
        let error = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("503 response must fail"));
        assert!(matches!(
            error,
            ServiceCallError::Transport(TransportError::Rejected { status: 503, .. })
        ));
        assert!(!error.to_string().contains("private upstream details"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        task.abort();
    }

    async fn oversized() -> Json<Pong> {
        Json(Pong {
            value: "a response larger than the configured maximum".to_owned(),
        })
    }

    #[tokio::test]
    async fn response_body_limit_is_enforced() {
        let router = Router::new().route("/v1/ping", post(oversized));
        let (base_url, task) = start_server(router).await;
        let client = service_client(&base_url, Duration::from_secs(1), 1024, 16);
        let error = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("oversized response must fail"));
        assert!(matches!(
            error,
            ServiceCallError::Transport(TransportError::ResponseTooLarge { .. })
        ));
        task.abort();
    }

    async fn slow() -> Json<Pong> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        Json(Pong {
            value: "late".to_owned(),
        })
    }

    #[tokio::test]
    async fn request_deadline_is_enforced() {
        let router = Router::new().route("/v1/ping", post(slow));
        let (base_url, task) = start_server(router).await;
        let client = service_client(&base_url, Duration::from_millis(10), 1024, 1024);
        let error = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("late response must time out"));
        assert!(matches!(
            error,
            ServiceCallError::Transport(TransportError::TimedOut { .. })
        ));
        task.abort();
    }

    #[derive(Default)]
    struct ConcurrencyCounters {
        current: AtomicUsize,
        maximum: AtomicUsize,
    }

    async fn concurrent_call(
        State(counters): State<Arc<ConcurrencyCounters>>,
        Json(ping): Json<Ping>,
    ) -> Json<Pong> {
        let current = counters.current.fetch_add(1, Ordering::SeqCst) + 1;
        counters.maximum.fetch_max(current, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        counters.current.fetch_sub(1, Ordering::SeqCst);
        Json(Pong { value: ping.value })
    }

    #[tokio::test]
    async fn per_service_concurrency_limit_is_enforced() {
        let counters = Arc::new(ConcurrencyCounters::default());
        let router = Router::new()
            .route("/v1/ping", post(concurrent_call))
            .with_state(counters.clone());
        let (base_url, task) = start_server(router).await;
        let client =
            service_client_with_concurrency(&base_url, Duration::from_secs(1), 1024, 1024, 1);
        let first_request = Ping {
            value: "first".to_owned(),
        };
        let second_request = Ping {
            value: "second".to_owned(),
        };
        let (first, second) =
            tokio::join!(client.call(&first_request), client.call(&second_request));
        assert!(first.is_ok() && second.is_ok());
        assert_eq!(counters.maximum.load(Ordering::SeqCst), 1);
        task.abort();
    }

    async fn redirect() -> (StatusCode, [(&'static str, &'static str); 1], &'static str) {
        (
            StatusCode::TEMPORARY_REDIRECT,
            [("location", "/v1/after-redirect")],
            "",
        )
    }

    async fn redirected_call(calls: State<Arc<AtomicUsize>>) -> Json<Pong> {
        calls.fetch_add(1, Ordering::SeqCst);
        Json(Pong {
            value: "redirect followed".to_owned(),
        })
    }

    #[tokio::test]
    async fn redirects_are_returned_as_status_errors_without_following_them() {
        let calls = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/v1/redirect", post(redirect))
            .route("/v1/after-redirect", post(redirected_call))
            .with_state(calls.clone());
        let (base_url, task) = start_server(router).await;
        let client = service_client(&base_url, Duration::from_secs(1), 1024, 1024);
        let error = client
            .call(&RedirectPing)
            .await
            .err()
            .unwrap_or_else(|| panic!("redirect response must fail"));
        assert!(matches!(
            error,
            crate::ServiceCallError::Transport(TransportError::Rejected { status: 307, .. })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn trusted_root_accepts_a_valid_server_chain_and_ip_identity() {
        let (base_url, root, task) = start_tls_server("127.0.0.1").await;
        let client = service_client_with_root(&base_url, &root);
        let response = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .unwrap_or_else(|error| panic!("trusted TLS service call succeeds: {error}"));
        assert_eq!(response.value, "verified TLS");
        task.abort();
    }

    #[tokio::test]
    async fn trusted_root_does_not_disable_server_name_verification() {
        let (base_url, root, task) = start_tls_server("wrong.test").await;
        let client = service_client_with_root(&base_url, &root);
        let error = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("mismatched server identity must fail"));
        assert!(matches!(
            error,
            crate::ServiceCallError::Transport(TransportError::Unavailable { .. })
        ));
        task.abort();
    }

    #[test]
    fn endpoint_rejects_plain_http_outside_loopback_and_redacts_authentication() {
        let token = BearerToken::new("sensitive-token")
            .unwrap_or_else(|error| panic!("valid test token: {error}"));
        assert!(!format!("{token:?}").contains("sensitive-token"));
        assert!(matches!(
            HttpServiceEndpoint::new("http://example.test/", token.clone()),
            Err(EndpointError::InvalidBaseUrl)
        ));
        assert!(HttpServiceEndpoint::new("http://127.0.0.1/", token).is_ok());
    }

    #[test]
    fn rejects_credentials_with_invalid_header_characters() {
        assert!(matches!(
            BearerToken::new("token\r\nInjected: yes"),
            Err(EndpointError::InvalidBearerToken)
        ));
    }

    #[tokio::test]
    async fn request_body_limit_is_enforced_before_network_io() {
        let client = service_client("http://127.0.0.1:1/", Duration::from_secs(1), 2, 1024);
        let error = client
            .call(&Ping {
                value: "payload".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("oversized request must fail"));
        assert!(matches!(
            error,
            ServiceCallError::Transport(TransportError::RequestTooLarge { .. })
        ));
    }

    async fn unit_response() -> Result<Json<()>, Infallible> {
        Ok(Json(()))
    }

    #[tokio::test]
    async fn unknown_service_maps_to_a_typed_error() {
        let router = Router::new().route("/v1/ping", post(unit_response));
        let (base_url, task) = start_server(router).await;
        let other_id = axvora_core::ServiceId::new("orders")
            .unwrap_or_else(|error| panic!("valid service id: {error}"));
        let other = HttpServiceEndpoint::new(
            &base_url,
            BearerToken::new("test-token")
                .unwrap_or_else(|error| panic!("valid test token: {error}")),
        )
        .unwrap_or_else(|error| panic!("valid test endpoint: {error}"));
        let transport = HttpServiceTransport::builder()
            .endpoint(other_id, other)
            .and_then(|builder| builder.build())
            .unwrap_or_else(|error| panic!("build test transport: {error}"));
        let client = ServiceClient::new(transport);
        let error = client
            .call(&Ping {
                value: "hello".to_owned(),
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("unknown service must fail"));
        assert!(matches!(
            error,
            ServiceCallError::Transport(TransportError::UnknownService { .. })
        ));
        task.abort();
    }
}
