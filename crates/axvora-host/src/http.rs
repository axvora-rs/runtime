use std::sync::Arc;

use axum::{Router, routing::get};
use axvora_core::ServiceDescriptor;
use axvora_observability::{HealthRegistry, HealthReport};

use crate::builder::RegisteredService;
#[cfg(feature = "security")]
use crate::{SecurityLayer, security_middleware};

pub(crate) fn compose_router(
    _descriptors: &[ServiceDescriptor],
    services: &[RegisteredService],
    order: &[usize],
    health: Arc<HealthRegistry>,
    #[cfg(feature = "security")] security: Option<Arc<SecurityLayer>>,
) -> Router {
    let mut router = health_router(health);
    for index in order {
        let routes = services[*index].router.clone();
        #[cfg(feature = "request-debug")]
        let routes = crate::diagnostics::service(routes, &_descriptors[*index].id);
        #[cfg(feature = "security")]
        let routes = match &security {
            Some(security) => routes.layer(axum::middleware::from_fn_with_state(
                Arc::clone(security),
                security_middleware,
            )),
            None => routes,
        };
        router = router.merge(routes);
    }
    router
}

/// Liveness and readiness endpoints backed by the shared registry.
///
/// Readiness returns 503 when a required component is unhealthy, so a load
/// balancer stops sending traffic. Liveness stays 200 unless a component that
/// is explicitly scoped to liveness fails, which avoids restart loops caused by
/// unavailable optional dependencies.
fn health_router(health: Arc<HealthRegistry>) -> Router {
    let live = Arc::clone(&health);
    let ready = Arc::clone(&health);
    Router::new()
        .route(
            "/health/live",
            get(move || {
                let health = Arc::clone(&live);
                async move { render_health(health.liveness(), "liveness") }
            }),
        )
        .route(
            "/health/ready",
            get(move || {
                let health = Arc::clone(&ready);
                async move { render_health(health.readiness(), "readiness") }
            }),
        )
}

fn render_health(
    report: Result<HealthReport, axvora_observability::ObservabilityError>,
    kind: &str,
) -> (axum::http::StatusCode, String) {
    match report {
        Ok(report) => {
            let mut body = format!("{kind}: {:?}\n", report.status);
            for (name, (status, _detail)) in &report.components {
                // Component details may contain provider diagnostics or
                // connection data. Keep them available in the internal
                // report, but never expose them through public probes.
                body.push_str(&format!("{name}: {status:?}\n"));
            }
            (
                axum::http::StatusCode::from_u16(report.http_status())
                    .unwrap_or(axum::http::StatusCode::SERVICE_UNAVAILABLE),
                body,
            )
        }
        Err(_) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            format!("{kind}: unavailable\n"),
        ),
    }
}

#[cfg(all(test, feature = "security"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{RequestAuthorizer, RequestContext, RequestInfo, SecurityLayer};
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
        routing::get,
    };
    use axvora_auth::{AuthError, AuthenticationMethod, Principal, TokenVerifier};
    use axvora_authz::Outcome;
    use tower::ServiceExt;

    struct StaticVerifier;
    impl TokenVerifier for StaticVerifier {
        fn verify(&self, token: &str) -> Result<Principal, AuthError> {
            if token == "ok" {
                Ok(Principal::authenticated("u", AuthenticationMethod::ApiKey).with_role("reader"))
            } else {
                Err(AuthError::InvalidCredentials)
            }
        }
    }
    struct AllowGet;
    impl RequestAuthorizer for AllowGet {
        fn authorize(&self, _c: &RequestContext, r: &RequestInfo<'_>) -> Outcome {
            if r.method == axum::http::Method::GET {
                Outcome::allow("get")
            } else {
                Outcome::deny("no")
            }
        }
    }
    fn svc_router() -> Router {
        Router::new().route("/svc", get(|| async { "ok" }))
    }
    fn descriptors() -> Vec<ServiceDescriptor> {
        vec![ServiceDescriptor::new(
            axvora_core::ServiceId::new("svc").unwrap(),
            "0.1.0",
        )]
    }
    fn services() -> Vec<RegisteredService> {
        vec![RegisteredService {
            service: Box::new(DummySvc),
            router: svc_router(),
        }]
    }
    struct DummySvc;
    impl axvora_core::Service for DummySvc {
        fn descriptor(&self) -> ServiceDescriptor {
            ServiceDescriptor::new(axvora_core::ServiceId::new("svc").unwrap(), "0.1.0")
        }
    }

    #[tokio::test]
    async fn security_layer_guards_all_service_routes_but_keeps_health_public() {
        let health = Arc::new(HealthRegistry::new());
        let layer = Arc::new(SecurityLayer::new(
            Arc::new(StaticVerifier),
            Arc::new(AllowGet),
        ));
        let router = compose_router(&descriptors(), &services(), &[0], health, Some(layer));

        let unauth = router
            .clone()
            .oneshot(Request::builder().uri("/svc").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let auth = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/svc")
                    .header(header::AUTHORIZATION, "Bearer ok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), StatusCode::OK);

        let live = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(live.status(), StatusCode::OK);
        let ready = router
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
    }
}
