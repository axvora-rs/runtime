use super::*;

#[tokio::test]
async fn health_endpoints_reflect_the_shared_registry() {
    use axum::body::Body;
    use axum::http::Request;
    use axvora_observability::{HealthScope, HealthStatus};
    use tower::ServiceExt as _;

    let builder = Axvora::builder();
    let health = builder.health_registry();
    let router = builder
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router();

    let live = router
        .clone()
        .oneshot(
            Request::get("/health/live")
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(live.status(), StatusCode::OK);

    let ready = router
        .clone()
        .oneshot(
            Request::get("/health/ready")
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(ready.status(), StatusCode::OK);

    health
        .report(
            "database",
            HealthStatus::Unhealthy,
            Some("connection refused".to_owned()),
            HealthScope::READINESS,
        )
        .unwrap_or_else(|error| panic!("{error}"));

    let ready = router
        .clone()
        .oneshot(
            Request::get("/health/ready")
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

    let live = router
        .oneshot(
            Request::get("/health/live")
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        live.status(),
        StatusCode::OK,
        "a readiness-only failure must not fail liveness"
    );
}

#[cfg(feature = "csrf")]
#[tokio::test]
async fn csrf_requires_a_matching_double_submit_token() {
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::post;
    use tower::ServiceExt as _;

    struct SubmitService;

    #[async_trait]
    impl Service for SubmitService {
        fn descriptor(&self) -> ServiceDescriptor {
            ServiceDescriptor::new(
                ServiceId::new("submit").unwrap_or_else(|error| panic!("{error}")),
                "0.1.0",
            )
        }
    }

    impl HttpService for SubmitService {
        fn router(&self) -> Router {
            Router::new().route("/submit", post(|| async { StatusCode::OK }))
        }
    }

    let config = CsrfConfig::default();
    let router = AxvoraBuilder::new()
        .register_http(SubmitService)
        .csrf(config)
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router();

    let request = |method: &str, token: Option<&str>, cookie: Option<&str>| {
        let mut builder = Request::builder().method(method).uri("/submit");
        if let Some(token) = token {
            builder = builder.header("x-csrf-token", token);
        }
        if let Some(cookie) = cookie {
            builder = builder.header("cookie", cookie);
        }
        builder
            .body(Body::empty())
            .unwrap_or_else(|error| panic!("{error}"))
    };

    // A safe request issues the cookie.
    let response = router
        .clone()
        .oneshot(
            Request::get("/health/live")
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let set_cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("missing CSRF cookie"))
        .to_owned();
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("; Secure"));
    assert!(set_cookie.contains("Path=/"));
    let token = set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_owned())
        .unwrap_or_else(|| panic!("missing token"));
    let cookie = format!("__Host-axvora-csrf={token}");

    // Missing header, wrong header, and missing cookie are all rejected.
    assert_eq!(
        router
            .clone()
            .oneshot(request("POST", None, Some(&cookie)))
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        router
            .clone()
            .oneshot(request("POST", Some("wrong"), Some(&cookie)))
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        router
            .clone()
            .oneshot(request("POST", Some(&token), None))
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .status(),
        StatusCode::FORBIDDEN
    );

    // A matching double-submit pair passes.
    assert_eq!(
        router
            .clone()
            .oneshot(request("POST", Some(&token), Some(&cookie)))
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .status(),
        StatusCode::OK
    );

    // An existing cookie is not replaced.
    let response = router
        .clone()
        .oneshot(
            Request::get("/health/live")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap_or_else(|error| panic!("{error}")),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(response.headers().get("set-cookie").is_none());

    // Explicitly exempt paths bypass validation.
    let exempt = AxvoraBuilder::new()
        .register_http(SubmitService)
        .csrf(CsrfConfig::default().with_exempt_paths(["/submit"]))
        .build()
        .unwrap_or_else(|error| panic!("{error}"))
        .into_router();
    assert_eq!(
        exempt
            .oneshot(request("POST", None, None))
            .await
            .unwrap_or_else(|error| panic!("{error}"))
            .status(),
        StatusCode::OK
    );
}
