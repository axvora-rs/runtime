use std::{
    collections::BTreeMap,
    fmt,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use axvora_core::{DlpDecision, DlpPolicy, ServiceId};
use reqwest::{
    Certificate, Client, Url,
    header::{AUTHORIZATION, HeaderValue},
    redirect::Policy,
};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::{
    DiscoveryError, EgressPolicy, ServiceDiscovery, ServiceTransport, TransportError,
    is_valid_operation_path,
};
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;
const DEFAULT_MAX_IN_FLIGHT: usize = 64;
const DEFAULT_MAX_QUEUED: usize = 64;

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
    max_queued: usize,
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
            max_queued: DEFAULT_MAX_QUEUED,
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
        if max_in_flight > Semaphore::MAX_PERMITS {
            return Err(EndpointError::ConcurrencyTooLarge);
        }
        self.max_in_flight = max_in_flight;
        Ok(self)
    }

    /// Sets the maximum number of requests allowed to wait for an in-flight
    /// slot. A zero value rejects requests immediately when all slots are busy.
    pub fn with_max_queued(mut self, max_queued: usize) -> Result<Self, EndpointError> {
        if max_queued > Semaphore::MAX_PERMITS {
            return Err(EndpointError::ConcurrencyTooLarge);
        }
        self.max_queued = max_queued;
        Ok(self)
    }
}

impl fmt::Debug for HttpServiceEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpServiceEndpoint")
            .field("base_url", &"[REDACTED]")
            .field("authorization", &self.authorization)
            .field("timeout", &self.timeout)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_in_flight", &self.max_in_flight)
            .field("max_queued", &self.max_queued)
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
    /// Concurrency limits cannot exceed Tokio's semaphore capacity.
    #[error("service concurrency limit exceeds the semaphore maximum")]
    ConcurrencyTooLarge,
    /// A service endpoint can be configured only once.
    #[error("service endpoint is already configured")]
    DuplicateService,
    /// Discovery returned no endpoint for the requested service.
    #[error("service discovery has no endpoint for the requested service")]
    UnknownService,
    /// Discovery reports the service as unavailable.
    #[error("service discovery reports the requested service as unavailable")]
    UnavailableService,
    /// The discovered endpoint requires SPIFFE mutual TLS, which the bearer
    /// HTTP transport cannot provide.
    #[error("discovered endpoint requires SPIFFE mutual TLS")]
    RequiresMutualTls,
    /// At least one endpoint is required to build an HTTP transport.
    #[error("at least one service endpoint is required")]
    NoEndpoints,
    /// The HTTP client could not be initialized.
    #[error("HTTP service client could not be initialized")]
    ClientBuild(#[source] reqwest::Error),
    /// A configured trusted certificate is not valid DER.
    #[error("trusted service root certificate is invalid")]
    InvalidTrustedRoot,
    /// The endpoint host is not permitted by the egress policy.
    #[error("service endpoint host is not allowed by the egress policy")]
    EgressDenied,
}

struct Endpoint {
    base_url: Url,
    /// Shared so a composed application can rotate one service credential
    /// without rebuilding the transport or touching other services.
    authorization: Arc<RwLock<BearerToken>>,
    /// Optional content policy applied to every outbound request body.
    dlp: Option<DlpPolicy>,
    /// Optional host allowlist re-checked for every request.
    egress: Option<EgressPolicy>,
    timeout: Duration,
    max_request_bytes: usize,
    max_response_bytes: usize,
    semaphore: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    /// When present, the base URL is re-resolved for every request so endpoint
    /// and health updates take effect without rebuilding the transport.
    discovery: Option<Arc<dyn ServiceDiscovery>>,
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

    /// Replaces the bearer credential for one service. In-flight requests keep
    /// the credential they read; later requests use the new value. The token is
    /// never returned or logged.
    pub fn rotate_bearer_token(
        &self,
        service: &ServiceId,
        token: BearerToken,
    ) -> Result<(), TransportError> {
        let endpoint =
            self.endpoints
                .get(service)
                .ok_or_else(|| TransportError::UnknownService {
                    service: service.clone(),
                })?;
        let mut authorization =
            endpoint
                .authorization
                .write()
                .map_err(|_| TransportError::Unavailable {
                    service: service.clone(),
                })?;
        *authorization = token;
        Ok(())
    }
}

/// Builder for service-specific endpoint, authentication, and resource limits.
#[derive(Default)]
pub struct HttpServiceTransportBuilder {
    endpoints: BTreeMap<ServiceId, ConfiguredEndpoint>,
    trusted_roots: Vec<Certificate>,
    dlp: Option<DlpPolicy>,
    egress: Option<EgressPolicy>,
}

struct ConfiguredEndpoint {
    endpoint: HttpServiceEndpoint,
    discovery: Option<Arc<dyn ServiceDiscovery>>,
}

impl HttpServiceTransportBuilder {
    /// Applies a content policy to every outbound request body. A blocked
    /// payload is never sent; a redacted payload is re-checked against the
    /// service size limit.
    pub fn with_dlp(mut self, policy: DlpPolicy) -> Self {
        self.dlp = Some(policy);
        self
    }

    /// Restricts every endpoint, including dynamically discovered ones, to the
    /// hosts allowed by `policy`.
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress = Some(policy);
        self
    }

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
        if let Some(egress) = &self.egress
            && !egress.allows(endpoint.base_url.as_str())
        {
            return Err(EndpointError::EgressDenied);
        }
        self.endpoints.insert(
            service,
            ConfiguredEndpoint {
                endpoint,
                discovery: None,
            },
        );
        Ok(self)
    }

    /// Resolves one endpoint from a discovery provider.
    ///
    /// Endpoints that require SPIFFE mutual TLS are rejected: this transport
    /// authenticates with a bearer token and must not silently ignore the
    /// discovered peer identity requirement.
    pub fn discovered_endpoint(
        self,
        service: ServiceId,
        discovery: &impl ServiceDiscovery,
        authorization: BearerToken,
    ) -> Result<Self, EndpointError> {
        let discovered = discovery.resolve(&service).map_err(|error| match error {
            DiscoveryError::UnknownService => EndpointError::UnknownService,
            _ => EndpointError::UnavailableService,
        })?;
        if discovered.spiffe_id.is_some() {
            return Err(EndpointError::RequiresMutualTls);
        }
        if let Some(egress) = &self.egress
            && !egress.allows(&discovered.uri)
        {
            return Err(EndpointError::EgressDenied);
        }
        let endpoint = HttpServiceEndpoint::new(&discovered.uri, authorization)?;
        self.endpoint(service, endpoint)
    }

    /// Registers a service whose endpoint and health are re-resolved from
    /// `discovery` for every request. The initial endpoint is validated now;
    /// later unavailability rejects the call instead of using a stale URL.
    pub fn dynamic_endpoint(
        mut self,
        service: ServiceId,
        discovery: Arc<dyn ServiceDiscovery>,
        authorization: BearerToken,
    ) -> Result<Self, EndpointError> {
        if self.endpoints.contains_key(&service) {
            return Err(EndpointError::DuplicateService);
        }
        let discovered = discovery.resolve(&service).map_err(|error| match error {
            DiscoveryError::UnknownService => EndpointError::UnknownService,
            _ => EndpointError::UnavailableService,
        })?;
        if discovered.spiffe_id.is_some() {
            return Err(EndpointError::RequiresMutualTls);
        }
        if let Some(egress) = &self.egress
            && !egress.allows(&discovered.uri)
        {
            return Err(EndpointError::EgressDenied);
        }
        let endpoint = HttpServiceEndpoint::new(&discovered.uri, authorization)?;
        self.endpoints.insert(
            service,
            ConfiguredEndpoint {
                endpoint,
                discovery: Some(discovery),
            },
        );
        Ok(self)
    }

    /// Builds an HTTP client with redirects disabled and independent service limits.
    pub fn build(self) -> Result<HttpServiceTransport, EndpointError> {
        if self.endpoints.is_empty() {
            return Err(EndpointError::NoEndpoints);
        }
        let egress = self.egress;
        let client_builder = Client::builder().redirect(Policy::none());
        let client_builder = match &egress {
            Some(policy) => client_builder.no_proxy().dns_resolver(ValidatedResolver {
                policy: Arc::new(policy.clone()),
            }),
            None => client_builder,
        };
        let client_builder = if self.trusted_roots.is_empty() {
            client_builder
        } else {
            client_builder.tls_certs_merge(self.trusted_roots)
        };
        let client = client_builder.build().map_err(EndpointError::ClientBuild)?;
        let dlp = self.dlp;
        let endpoints = self
            .endpoints
            .into_iter()
            .map(|(service, configured)| {
                let config = configured.endpoint;
                (
                    service,
                    Endpoint {
                        base_url: config.base_url,
                        authorization: Arc::new(RwLock::new(config.authorization)),
                        dlp: dlp.clone(),
                        egress: egress.clone(),
                        timeout: config.timeout,
                        max_request_bytes: config.max_request_bytes,
                        max_response_bytes: config.max_response_bytes,
                        semaphore: Arc::new(Semaphore::new(config.max_in_flight)),
                        queue: Arc::new(Semaphore::new(config.max_queued)),
                        discovery: configured.discovery,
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
        let request = match &endpoint.dlp {
            Some(policy) => {
                let text =
                    std::str::from_utf8(&request).map_err(|_| TransportError::DlpBlocked {
                        service: service.clone(),
                    })?;
                let inspection = policy
                    .inspect(text)
                    .map_err(|_| TransportError::DlpBlocked {
                        service: service.clone(),
                    })?;
                match inspection.decision(policy) {
                    DlpDecision::Allow => request,
                    DlpDecision::Redact => inspection
                        .redact(policy, text)
                        .map_err(|_| TransportError::DlpBlocked {
                            service: service.clone(),
                        })?
                        .into_bytes(),
                    DlpDecision::Block => {
                        return Err(TransportError::DlpBlocked {
                            service: service.clone(),
                        });
                    }
                }
            }
            None => request,
        };
        if request.len() > endpoint.max_request_bytes {
            return Err(TransportError::RequestTooLarge {
                service: service.clone(),
            });
        }
        let base_url = match &endpoint.discovery {
            Some(discovery) => {
                let discovered = discovery.resolve(service).map_err(|error| match error {
                    DiscoveryError::UnknownService => TransportError::UnknownService {
                        service: service.clone(),
                    },
                    _ => TransportError::Unavailable {
                        service: service.clone(),
                    },
                })?;
                if discovered.spiffe_id.is_some() {
                    return Err(TransportError::Unavailable {
                        service: service.clone(),
                    });
                }
                let authorization = endpoint
                    .authorization
                    .read()
                    .map_err(|_| TransportError::Unavailable {
                        service: service.clone(),
                    })?
                    .clone();
                HttpServiceEndpoint::new(&discovered.uri, authorization)
                    .map_err(|_| TransportError::Unavailable {
                        service: service.clone(),
                    })?
                    .base_url
            }
            None => endpoint.base_url.clone(),
        };
        if let Some(egress) = &endpoint.egress
            && !egress.allows(base_url.as_str())
        {
            return Err(TransportError::EgressDenied {
                service: service.clone(),
            });
        }
        let url = base_url
            .join(path)
            .map_err(|_| TransportError::InvalidPath {
                service: service.clone(),
            })?;
        let authorization = endpoint
            .authorization
            .read()
            .map_err(|_| TransportError::Unavailable {
                service: service.clone(),
            })?
            .0
            .clone();
        let future = async {
            let _permit = match endpoint.semaphore.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    let queued = endpoint.queue.clone().try_acquire_owned().map_err(|_| {
                        TransportError::Overloaded {
                            service: service.clone(),
                        }
                    })?;
                    let permit =
                        endpoint
                            .semaphore
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| TransportError::Unavailable {
                                service: service.clone(),
                            })?;
                    drop(queued);
                    permit
                }
            };
            let mut response = self
                .client
                .post(url)
                .header(AUTHORIZATION, authorization)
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

/// DNS resolver that validates every returned address against the egress
/// policy before the HTTP client can connect to it.
struct ValidatedResolver {
    policy: Arc<EgressPolicy>,
}

impl reqwest::dns::Resolve for ValidatedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = Arc::clone(&self.policy);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?
                .collect::<Vec<_>>();
            policy
                .validate_addresses(&host, &resolved)
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?;
            Ok(Box::new(resolved.into_iter()) as reqwest::dns::Addrs)
        })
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
mod tests;
