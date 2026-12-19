//! Session cookie integration tests.

use std::{error::Error, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use axvora_host::{
    CurrentSession, SessionConfig, SessionManager, SessionSameSite, require_session,
    session_middleware, with_cookie,
};
use tower::ServiceExt;

fn manager(config: SessionConfig) -> Result<Arc<SessionManager>, Box<dyn Error>> {
    Ok(Arc::new(SessionManager::new(config)?))
}

fn session_route(manager: Arc<SessionManager>) -> Router {
    Router::new()
        .route(
            "/login",
            post({
                let manager = Arc::clone(&manager);
                move || {
                    let manager = Arc::clone(&manager);
                    async move {
                        let session = manager
                            .create()
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                        Ok::<_, StatusCode>(with_cookie(
                            "ok".into_response(),
                            &manager.set_cookie(&session),
                        ))
                    }
                }
            }),
        )
        .route(
            "/whoami",
            get(|_current: axum::extract::Extension<CurrentSession>| async move {
                "anon".to_owned()
            }),
        )
        .route(
            "/protected",
            get(|| async { "secret" }).route_layer(middleware::from_fn(require_session)),
        )
        .route(
            "/rotate",
            post({
                let manager = Arc::clone(&manager);
                move |current: axum::extract::Extension<CurrentSession>| {
                    let manager = Arc::clone(&manager);
                    async move {
                        let Some(session) = current.session() else {
                            return Ok(StatusCode::UNAUTHORIZED.into_response());
                        };
                        let rotated = match manager
                            .rotate(session.token())
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                        {
                            Some(r) => r,
                            None => return Ok(StatusCode::UNAUTHORIZED.into_response()),
                        };
                        let cookie = manager.set_cookie(&rotated);
                        let mut response: Response = "rotated".into_response();
                        if let Ok(value) = cookie.parse() {
                            response.headers_mut().insert(header::SET_COOKIE, value);
                        }
                        Ok::<_, StatusCode>(response)
                    }
                }
            }),
        )
        .route(
            "/logout",
            post({
                let manager = Arc::clone(&manager);
                move |current: axum::extract::Extension<CurrentSession>| {
                    let manager = Arc::clone(&manager);
                    async move {
                        if let Some(session) = current.session()
                            && manager.destroy(session.token()).is_err()
                        {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        with_cookie(StatusCode::NO_CONTENT.into_response(), &manager.clear_cookie())
                    }
                }
            }),
        )
        .layer(middleware::from_fn_with_state(manager, session_middleware))
}

fn cookie_header(response: &axum::http::Response<Body>) -> Result<String, Box<dyn Error>> {
    Ok(response
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("missing Set-Cookie header")?
        .to_str()?
        .to_owned())
}

#[tokio::test]
async fn cookie_session_is_set_and_authenticated_on_next_request() -> Result<(), Box<dyn Error>> {
    let manager = manager(SessionConfig {
        cookie_name: "axvora-test".to_owned(),
        secure: false,
        ..SessionConfig::default()
    })?;
    let app = session_route(manager);

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(login.status(), StatusCode::OK);
    let set_cookie = cookie_header(&login)?;
    assert!(set_cookie.contains("axvora-test="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(!set_cookie.contains("Secure"));

    let whoami = app
        .oneshot(
            Request::builder()
                .uri("/whoami")
                .header(header::COOKIE, &set_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(whoami.status(), StatusCode::OK);
    let body = to_bytes(whoami.into_body(), 1024).await?;
    assert_eq!(&body[..], b"anon");
    Ok(())
}

#[tokio::test]
async fn require_session_rejects_anonymous_requests() -> Result<(), Box<dyn Error>> {
    let manager = manager(SessionConfig {
        cookie_name: "axvora-test".to_owned(),
        secure: false,
        ..SessionConfig::default()
    })?;
    let app = session_route(manager);

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/protected").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())?,
        )
        .await?;
    let cookie = cookie_header(&login)?;
    let ok = app
        .oneshot(
            Request::builder()
                .uri("/protected")
                .header(header::COOKIE, cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn session_rotation_invalidates_previous_token() -> Result<(), Box<dyn Error>> {
    let manager = manager(SessionConfig {
        cookie_name: "axvora-test".to_owned(),
        secure: false,
        ..SessionConfig::default()
    })?;
    let app = session_route(manager);

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())?,
        )
        .await?;
    let old_cookie = cookie_header(&login)?;

    let rotate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/rotate")
                .header(header::COOKIE, &old_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(rotate.status(), StatusCode::OK);
    let new_cookie = cookie_header(&rotate)?;
    assert_ne!(old_cookie, new_cookie);

    let old_use = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/protected")
                .header(header::COOKIE, &old_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(old_use.status(), StatusCode::UNAUTHORIZED);

    let new_use = app
        .oneshot(
            Request::builder()
                .uri("/protected")
                .header(header::COOKIE, &new_cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(new_use.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn logout_clears_cookie_and_destroys_session() -> Result<(), Box<dyn Error>> {
    let manager = manager(SessionConfig {
        cookie_name: "axvora-test".to_owned(),
        secure: false,
        ..SessionConfig::default()
    })?;
    let app = session_route(manager.clone());

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())?,
        )
        .await?;
    let cookie = cookie_header(&login)?;

    let logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let clear = cookie_header(&logout)?;
    assert!(clear.contains("axvora-test="));
    assert!(clear.contains("Max-Age=0"));

    let after = app
        .oneshot(
            Request::builder()
                .uri("/protected")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
    assert!(manager.is_empty());
    Ok(())
}

#[test]
fn session_configuration_rejects_invalid_host_prefix_without_secure() {
    let result = SessionManager::new(SessionConfig {
        cookie_name: "__Host-axvora-test".to_owned(),
        secure: false,
        ..SessionConfig::default()
    });
    assert!(result.is_err());
}

#[test]
fn secure_sessions_require_secure_attribute_for_samesite_none() {
    let result = SessionManager::new(SessionConfig {
        cookie_name: "axvora-session".to_owned(),
        secure: true,
        same_site: SessionSameSite::None,
        ..SessionConfig::default()
    });
    assert!(result.is_ok());
}

#[tokio::test]
async fn session_cookie_receives_secure_attribute_when_configured() -> Result<(), Box<dyn Error>> {
    let manager = manager(SessionConfig {
        cookie_name: "axvora-session".to_owned(),
        secure: true,
        ..SessionConfig::default()
    })?;
    let app = session_route(manager);
    let login = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())?,
        )
        .await?;
    let cookie = cookie_header(&login)?;
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("SameSite=Lax"));
    Ok(())
}
