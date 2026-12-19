use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    routing::get,
};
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
        if context.principal().has_role("reader")
            && request.method == axum::http::Method::GET
            && request.path == "/protected"
        {
            Outcome::allow("reader may GET the protected route")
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
async fn route_authorization_table_covers_methods_paths_and_roles() {
    let mut principals = BTreeMap::new();
    principals.insert(
        "reader-key".to_owned(),
        Principal::authenticated("alice", AuthenticationMethod::ApiKey).with_role("reader"),
    );
    principals.insert(
        "plain-key".to_owned(),
        Principal::authenticated("eve", AuthenticationMethod::ApiKey),
    );
    let layer = SecurityLayer::new(
        Arc::new(StaticVerifier { principals }),
        Arc::new(PathPolicy),
    );
    let router = Router::new()
        .route("/protected", get(handler).post(|| async { "created" }))
        .route("/public", get(|| async { "public" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(layer),
            security_middleware,
        ));

    let cases = [
        ("reader-key", "GET", "/protected", StatusCode::OK),
        ("reader-key", "POST", "/protected", StatusCode::FORBIDDEN),
        ("reader-key", "GET", "/public", StatusCode::FORBIDDEN),
        ("plain-key", "GET", "/protected", StatusCode::FORBIDDEN),
    ];
    for (token, method, path, expected) in cases {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap_or_else(|error| panic!("valid test request: {error}"));
        let response = router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|error| panic!("route response: {error}"));
        assert_eq!(response.status(), expected, "{method} {path}");
    }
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
async fn tenant_header_requires_an_authenticated_tenant_claim() {
    let response = app(true)
        .oneshot(request(Some("reader-key"), Some("acme")))
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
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
