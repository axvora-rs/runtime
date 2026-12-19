//! HTTP authentication, tenant resolution, and authorization middleware.
//!
//! The middleware is deny-by-default and intended for protected routers:
//! every request must carry a verifiable bearer credential, a configured
//! tenant resolver must yield a valid tenant, and the application authorizer
//! must allow the request. Anonymous access is never granted implicitly.
//!
//! Failures are rendered as RFC 9457 problem responses. Authentication
//! failures share one generic challenge and never reveal whether a
//! credential was unknown, disabled, or expired.
//!
//! This guard is a transport-level check. Use cases must still authorize
//! domain operations with [`axvora_authz`] before touching data.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
};

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axvora_api::Problem;
use axvora_auth::{AuthError, BearerToken, Principal, TokenVerifier};
use axvora_authz::{Outcome, Subject};
use axvora_tenancy::{TenancyError, TenantId, TenantResolver};
use thiserror::Error;

/// The authenticated caller and resolved tenant for one request.
///
/// The type is inserted into request extensions by the security middleware
/// and can be extracted directly in handlers.
#[derive(Clone)]
pub struct RequestContext {
    principal: Principal,
    tenant: Option<TenantId>,
}

impl fmt::Debug for RequestContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestContext")
            .field("principal", &"[REDACTED]")
            .field("tenant_present", &self.tenant.is_some())
            .finish()
    }
}

impl RequestContext {
    pub fn new(principal: Principal, tenant: Option<TenantId>) -> Self {
        Self { principal, tenant }
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn tenant(&self) -> Option<&TenantId> {
        self.tenant.as_ref()
    }

    /// Converts the caller into an authorization subject for use-case checks.
    pub fn subject(&self) -> Subject {
        let mut subject = Subject::new(self.principal.subject.clone());
        if let Some(tenant) = &self.tenant {
            subject = subject.with_tenant(tenant.as_str());
        }
        for role in &self.principal.roles {
            subject = subject.with_role(role.clone());
        }
        for (name, value) in &self.principal.attributes {
            subject = subject.with_attribute(name.clone(), value.clone());
        }
        subject
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RequestContext {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<RequestContext>()
            .cloned()
            .ok_or_else(|| {
                Problem::from_status(StatusCode::INTERNAL_SERVER_ERROR)
                    .with_detail("the security middleware did not run for this route")
            })
    }
}

/// Read-only request metadata available to authorization decisions.
pub struct RequestInfo<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: &'a HeaderMap,
}

/// Decides whether an authenticated request may proceed.
///
/// Implementations must deny by default when no policy matches. The guard is
/// not a substitute for authorizing the domain operation itself.
pub trait RequestAuthorizer: Send + Sync {
    fn authorize(&self, context: &RequestContext, request: &RequestInfo<'_>) -> Outcome;
}

/// Security failures raised before a handler runs.
#[derive(Debug, Error)]
pub enum SecurityError {
    #[error(transparent)]
    Authentication(#[from] AuthError),
    #[error(transparent)]
    Tenancy(#[from] TenancyError),
    #[error(
        "tenant `{resolved}` does not match the authenticated principal's tenant `{principal}`"
    )]
    TenantMismatch { principal: String, resolved: String },
    #[error("the authenticated principal has no tenant claim")]
    MissingPrincipalTenant,
}

impl SecurityError {
    fn into_problem(self) -> Problem {
        match self {
            Self::Authentication(_) => Problem::from_status(StatusCode::UNAUTHORIZED),
            Self::Tenancy(TenancyError::MissingTenant | TenancyError::InvalidTenantId(_)) => {
                Problem::from_status(StatusCode::BAD_REQUEST)
                    .with_detail("the request does not identify a valid tenant")
            }
            Self::Tenancy(_) => Problem::from_status(StatusCode::FORBIDDEN)
                .with_detail("the tenant is not available"),
            Self::TenantMismatch { .. } | Self::MissingPrincipalTenant => {
                Problem::from_status(StatusCode::FORBIDDEN)
                    .with_detail("the tenant is not authorized for the authenticated principal")
            }
        }
    }
}

/// Authentication, optional tenant resolution, and authorization for HTTP
/// routes.
pub struct SecurityLayer {
    verifier: Arc<dyn TokenVerifier>,
    tenant_resolver: Option<Arc<dyn TenantResolver>>,
    authorizer: Arc<dyn RequestAuthorizer>,
}

impl SecurityLayer {
    pub fn new(verifier: Arc<dyn TokenVerifier>, authorizer: Arc<dyn RequestAuthorizer>) -> Self {
        Self {
            verifier,
            tenant_resolver: None,
            authorizer,
        }
    }

    /// Selects the request tenant from metadata. The resolved tenant must also
    /// match the authenticated principal's tenant claim; a header alone never
    /// grants access to a tenant.
    pub fn with_tenant_resolver(mut self, resolver: Arc<dyn TenantResolver>) -> Self {
        self.tenant_resolver = Some(resolver);
        self
    }

    /// Guards one request. Exposed so applications can wrap it in their own
    /// middleware; [`security_middleware`] is the Axum adapter.
    pub async fn guard(&self, mut request: Request, next: Next) -> Response {
        #[cfg(feature = "request-debug")]
        crate::diagnostics::checkpoint(&request, "security.enter");
        let token = match authorization_header(request.headers()) {
            Ok(token) => token,
            Err(_) => {
                #[cfg(feature = "request-debug")]
                crate::diagnostics::checkpoint(&request, "security.credentials");
                return challenge();
            }
        };
        let principal = match self.verifier.verify(token.as_str()) {
            Ok(principal) => principal,
            Err(_) => {
                #[cfg(feature = "request-debug")]
                crate::diagnostics::checkpoint(&request, "security.verification");
                return challenge();
            }
        };
        let tenant = match self.resolve_tenant(&principal, request.headers()) {
            Ok(tenant) => tenant,
            Err(error) => {
                #[cfg(feature = "request-debug")]
                crate::diagnostics::checkpoint(&request, "security.tenant");
                return error.into_problem().into_response();
            }
        };
        let context = RequestContext::new(principal, tenant);
        let info = RequestInfo {
            method: request.method(),
            path: request.uri().path(),
            headers: request.headers(),
        };
        if !self
            .authorizer
            .authorize(&context, &info)
            .decision
            .is_allowed()
        {
            #[cfg(feature = "request-debug")]
            crate::diagnostics::checkpoint(&request, "security.denied");
            return Problem::from_status(StatusCode::FORBIDDEN).into_response();
        }
        #[cfg(feature = "request-debug")]
        crate::diagnostics::checkpoint(&request, "security.allowed");
        request.extensions_mut().insert(context);
        next.run(request).await
    }

    fn resolve_tenant(
        &self,
        principal: &Principal,
        headers: &HeaderMap,
    ) -> Result<Option<TenantId>, SecurityError> {
        let resolved = match &self.tenant_resolver {
            Some(resolver) => Some(resolver.resolve(&header_map(headers))?),
            None => match &principal.tenant {
                Some(value) => Some(TenantId::new(value.clone())?),
                None => None,
            },
        };
        if self.tenant_resolver.is_some() && principal.tenant.is_none() {
            return Err(SecurityError::MissingPrincipalTenant);
        }
        if let (Some(claimed), Some(resolved)) = (&principal.tenant, &resolved)
            && claimed != resolved.as_str()
        {
            return Err(SecurityError::TenantMismatch {
                principal: claimed.clone(),
                resolved: resolved.to_string(),
            });
        }
        Ok(resolved)
    }
}

/// Axum adapter for [`SecurityLayer`].
///
/// Register it with
/// `axum::middleware::from_fn_with_state(layer, security_middleware)` on a
/// protected router.
pub async fn security_middleware(
    State(security): State<Arc<SecurityLayer>>,
    request: Request,
    next: Next,
) -> Response {
    security.guard(request, next).await
}

fn authorization_header(headers: &HeaderMap) -> Result<BearerToken, AuthError> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next().ok_or(AuthError::MissingCredentials)?;
    if values.next().is_some() {
        return Err(AuthError::MalformedCredentials);
    }
    let value = value
        .to_str()
        .map_err(|_| AuthError::MalformedCredentials)?;
    BearerToken::parse(value)
}

fn header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (name, value) in headers {
        let name = name.as_str().to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            values.remove(&name);
            continue;
        }
        if let Ok(value) = value.to_str() {
            values.insert(name, value.to_owned());
        }
    }
    values
}

fn challenge() -> Response {
    let mut response = Problem::from_status(StatusCode::UNAUTHORIZED).into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

#[cfg(test)]
#[path = "security_tests.rs"]
mod tests;
