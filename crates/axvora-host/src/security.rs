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

use std::{collections::BTreeMap, fmt, sync::Arc};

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
            Self::TenantMismatch { .. } => Problem::from_status(StatusCode::FORBIDDEN)
                .with_detail("the tenant does not match the authenticated principal"),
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

    /// Resolves the request tenant from trusted request metadata. Without a
    /// resolver, the principal's own tenant claim is used when present.
    pub fn with_tenant_resolver(mut self, resolver: Arc<dyn TenantResolver>) -> Self {
        self.tenant_resolver = Some(resolver);
        self
    }

    /// Guards one request. Exposed so applications can wrap it in their own
    /// middleware; [`security_middleware`] is the Axum adapter.
    pub async fn guard(&self, mut request: Request, next: Next) -> Response {
        let token = match authorization_header(request.headers()) {
            Ok(token) => token,
            Err(_) => return challenge(),
        };
        let principal = match self.verifier.verify(token.as_str()) {
            Ok(principal) => principal,
            Err(_) => return challenge(),
        };
        let tenant = match self.resolve_tenant(&principal, request.headers()) {
            Ok(tenant) => tenant,
            Err(error) => return error.into_problem().into_response(),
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
            return Problem::from_status(StatusCode::FORBIDDEN).into_response();
        }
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
    let value = headers
        .get(header::AUTHORIZATION)
        .ok_or(AuthError::MissingCredentials)?;
    let value = value
        .to_str()
        .map_err(|_| AuthError::MalformedCredentials)?;
    BearerToken::parse(value)
}

fn header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.to_owned()))
        })
        .collect()
}

fn challenge() -> Response {
    let mut response = Problem::from_status(StatusCode::UNAUTHORIZED).into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::to_bytes, routing::get};
    use axvora_auth::AuthenticationMethod;
    use axvora_tenancy::HeaderTenantResolver;
    use tower::ServiceExt;

    struct StaticVerifier {
        principals: BTreeMap<String, Principal>,
    }

    impl TokenVerifier for StaticVerifier {
        fn verify(&self, token: &str) -> Result<Principal, AuthError> {
            self.principals
                .get(token)
                .cloned()
                .ok_or(AuthError::InvalidCredentials)
        }
    }

    struct PathPolicy;

    impl RequestAuthorizer for PathPolicy {
        fn authorize(&self, context: &RequestContext, request: &RequestInfo<'_>) -> Outcome {
            if context.principal().has_role("reader") && request.path == "/protected" {
                Outcome::allow("reader may read the protected route")
            } else {
                Outcome::deny("no matching policy")
            }
        }
    }

    async fn handler(context: RequestContext) -> String {
        match context.tenant() {
            Some(tenant) => format!("{}:{tenant}", context.principal().subject),
            None => context.principal().subject.clone(),
        }
    }

    fn verifier() -> Arc<StaticVerifier> {
        let mut principals = BTreeMap::new();
        principals.insert(
            "reader-key".to_owned(),
            Principal::authenticated("alice", AuthenticationMethod::ApiKey).with_role("reader"),
        );
        principals.insert(
            "tenant-key".to_owned(),
            Principal::authenticated("bob", AuthenticationMethod::ApiKey)
                .with_role("reader")
                .with_tenant("acme"),
        );
        Arc::new(StaticVerifier { principals })
    }

    fn app(with_tenant_resolver: bool) -> Router {
        let mut layer = SecurityLayer::new(verifier(), Arc::new(PathPolicy));
        if with_tenant_resolver {
            layer = layer.with_tenant_resolver(Arc::new(HeaderTenantResolver::default_header()));
        }
        Router::new()
            .route("/protected", get(handler))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(layer),
                security_middleware,
            ))
    }

    fn request(token: Option<&str>, tenant: Option<&str>) -> Request {
        let mut builder = Request::builder().uri("/protected");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(tenant) = tenant {
            builder = builder.header("x-axvora-tenant", tenant);
        }
        builder
            .body(axum::body::Body::empty())
            .unwrap_or_else(|error| panic!("{error}"))
    }

    async fn body(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        String::from_utf8(bytes.to_vec()).unwrap_or_else(|error| panic!("{error}"))
    }

    #[tokio::test]
    async fn missing_credentials_are_challenged() {
        let response = app(false)
            .oneshot(request(None, None))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
    }

    #[test]
    fn request_context_debug_output_redacts_principal_and_tenant() {
        let principal = Principal::authenticated(
            "private-subject",
            AuthenticationMethod::Custom("private-auth-method".to_owned()),
        )
        .with_tenant("private-tenant");
        let context = RequestContext::new(
            principal,
            Some(TenantId::new("private-tenant").unwrap_or_else(|error| panic!("{error}"))),
        );

        let debug = format!("{context:?}");
        assert!(!debug.contains("private-subject"));
        assert!(!debug.contains("private-auth-method"));
        assert!(!debug.contains("private-tenant"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn invalid_credentials_share_the_same_challenge() {
        let response = app(false)
            .oneshot(request(Some("wrong"), None))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!body(response).await.contains("wrong"));
    }

    #[tokio::test]
    async fn authorization_denies_by_default() {
        let mut principals = BTreeMap::new();
        principals.insert(
            "plain-key".to_owned(),
            Principal::authenticated("eve", AuthenticationMethod::ApiKey),
        );
        let layer = SecurityLayer::new(
            Arc::new(StaticVerifier { principals }),
            Arc::new(PathPolicy),
        );
        let router = Router::new().route("/protected", get(handler)).layer(
            axum::middleware::from_fn_with_state(Arc::new(layer), security_middleware),
        );
        let response = router
            .oneshot(request(Some("plain-key"), None))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn allowed_request_reaches_the_handler_with_tenant() {
        let response = app(true)
            .oneshot(request(Some("reader-key"), Some("acme")))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await, "alice:acme");
    }

    #[tokio::test]
    async fn tenant_header_must_match_the_principal() {
        let response = app(true)
            .oneshot(request(Some("tenant-key"), Some("other")))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn missing_tenant_is_a_client_error() {
        let response = app(true)
            .oneshot(request(Some("reader-key"), None))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn principal_tenant_is_used_without_a_resolver() {
        let response = app(false)
            .oneshot(request(Some("tenant-key"), None))
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await, "bob:acme");
    }
}
