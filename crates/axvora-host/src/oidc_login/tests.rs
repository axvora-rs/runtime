#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axvora_auth::{
    AuthError, AuthenticationMethod, OAuth2Client, OidcLogin, Principal, TokenTransport,
    TokenVerifier,
};

use super::*;

struct FixedVerifier(Arc<Mutex<String>>);

impl TokenVerifier for FixedVerifier {
    fn verify(&self, _token: &str) -> Result<Principal, AuthError> {
        let nonce = self.0.lock().map(|value| value.clone()).unwrap_or_default();
        let mut principal = Principal::authenticated("alice", AuthenticationMethod::BearerJwt)
            .with_tenant("acme")
            .with_role("admin");
        principal
            .attributes
            .insert("nonce".to_owned(), serde_json::json!(nonce));
        Ok(principal)
    }
}

struct FixedTransport(&'static str);

#[async_trait]
impl TokenTransport for FixedTransport {
    async fn post_form(
        &self,
        _url: &str,
        _body: &str,
        _max_response_bytes: usize,
    ) -> Result<(u16, String), AuthError> {
        Ok((200, self.0.to_owned()))
    }
}

fn session_config() -> crate::SessionConfig {
    crate::SessionConfig {
        cookie_name: "axvora-session".to_owned(),
        secure: false,
        same_site: crate::SessionSameSite::Lax,
        idle_timeout: Duration::from_secs(300),
        absolute_timeout: Duration::from_secs(600),
        max_sessions: 100,
        max_age: None,
    }
}

fn state(nonce: Arc<Mutex<String>>) -> Arc<OidcLoginState> {
    let client = OAuth2Client::new(
        "axvora",
        "https://app.example/callback",
        "https://issuer.example/authorize",
        "https://issuer.example/token",
    )
    .expect("oauth client");
    let verifier: Arc<dyn TokenVerifier> = Arc::new(FixedVerifier(nonce));
    let transport: Arc<dyn TokenTransport> = Arc::new(FixedTransport(
        r#"{"access_token":"access","token_type":"Bearer","id_token":"id-token"}"#,
    ));
    let sessions = Arc::new(SessionManager::new(session_config()).expect("sessions"));
    Arc::new(
        OidcLoginState::new(
            OidcLogin::new(client, verifier),
            transport,
            sessions,
            OidcLoginConfig::default(),
        )
        .expect("state"),
    )
}

fn cookie_header(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("axvora-session={token}")).expect("cookie"),
    );
    headers
}

fn session_cookie(response: &Response) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| {
            value
                .split(';')
                .next()
                .and_then(|cookie| cookie.strip_prefix("axvora-session="))
                .map(str::to_owned)
        })
}

#[tokio::test]
async fn login_and_callback_rotate_to_an_authenticated_session() {
    let nonce = Arc::new(Mutex::new(String::new()));
    let state = state(Arc::clone(&nonce));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("authorization redirect");
    assert!(location.starts_with("https://issuer.example/authorize?"));
    assert!(location.contains("code_challenge="));
    let pending = session_cookie(&response).expect("pending session cookie");
    let pending_session = state
        .sessions
        .load(&pending)
        .expect("load pending")
        .expect("pending session");
    let expected_state = pending_session
        .get(STATE_KEY)
        .expect("stored state")
        .to_owned();
    *nonce.lock().expect("nonce lock") = pending_session
        .get(NONCE_KEY)
        .expect("stored nonce")
        .to_owned();

    let response = complete_login(
        &state,
        &cookie_header(&pending),
        CallbackParams {
            code: Some("code".to_owned()),
            state: Some(expected_state),
            error: None,
        },
    )
    .await
    .expect("callback response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let authenticated = session_cookie(&response).expect("rotated session cookie");
    assert_ne!(pending, authenticated);
    assert!(state.sessions.load(&pending).expect("load old").is_none());
    let session = state
        .sessions
        .load(&authenticated)
        .expect("load new")
        .expect("authenticated session");
    assert_eq!(session.get(SUBJECT_KEY), Some("alice"));
    assert_eq!(session.get(TENANT_KEY), Some("acme"));
    assert_eq!(session.get(KIND_KEY), Some("user"));
    assert_eq!(session.get(ROLES_KEY), Some("admin"));
    assert!(session.get(STATE_KEY).is_none());
    assert!(session.get(NONCE_KEY).is_none());
    assert!(session.get(VERIFIER_KEY).is_none());
}

#[tokio::test]
async fn state_substitution_is_rejected_and_consumed() {
    let nonce = Arc::new(Mutex::new(String::new()));
    let state = state(Arc::clone(&nonce));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let pending_session = state
        .sessions
        .load(&pending)
        .expect("load pending")
        .expect("pending session");
    *nonce.lock().expect("nonce lock") = pending_session
        .get(NONCE_KEY)
        .expect("stored nonce")
        .to_owned();
    let result = complete_login(
        &state,
        &cookie_header(&pending),
        CallbackParams {
            code: Some("code".to_owned()),
            state: Some("attacker-state".to_owned()),
            error: None,
        },
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::UNAUTHORIZED));
    let session = state
        .sessions
        .load(&pending)
        .expect("load pending")
        .expect("pending session");
    assert!(session.get(STATE_KEY).is_none());
}

#[tokio::test]
async fn nonce_substitution_is_rejected() {
    let nonce = Arc::new(Mutex::new(String::new()));
    let state = state(Arc::clone(&nonce));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let session = state
        .sessions
        .load(&pending)
        .expect("load pending")
        .expect("pending session");
    let expected_state = session.get(STATE_KEY).expect("stored state").to_owned();
    *nonce.lock().expect("nonce lock") = "replayed-nonce".to_owned();
    let result = complete_login(
        &state,
        &cookie_header(&pending),
        CallbackParams {
            code: Some("code".to_owned()),
            state: Some(expected_state),
            error: None,
        },
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn callback_without_a_session_is_rejected() {
    let state = state(Arc::new(Mutex::new("n-1".to_owned())));
    let result = complete_login(
        &state,
        &HeaderMap::new(),
        CallbackParams {
            code: Some("code".to_owned()),
            state: Some("state".to_owned()),
            error: None,
        },
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn logout_destroys_the_session_and_clears_the_cookie() {
    let state = state(Arc::new(Mutex::new("n-1".to_owned())));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let response = finish_logout(&state, &cookie_header(&pending)).expect("logout");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(state.sessions.load(&pending).expect("load").is_none());
    assert!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.contains("Max-Age=0"))
    );
}

#[test]
fn backslash_and_protocol_relative_redirects_are_rejected() {
    for path in ["//evil.example", "/\\evil.example", "/ok\\evil.example"] {
        let config = OidcLoginConfig {
            post_login_redirect: path.to_owned(),
            ..OidcLoginConfig::default()
        };
        assert!(config.validate().is_err(), "login {path}");
        let config = OidcLoginConfig {
            post_logout_redirect: path.to_owned(),
            ..OidcLoginConfig::default()
        };
        assert!(config.validate().is_err(), "logout {path}");
    }
    assert!(OidcLoginConfig::default().validate().is_ok());
}

#[test]
fn absolute_redirects_are_rejected() {
    let client = OAuth2Client::new(
        "axvora",
        "https://app.example/callback",
        "https://issuer.example/authorize",
        "https://issuer.example/token",
    )
    .expect("oauth client");
    let verifier: Arc<dyn TokenVerifier> =
        Arc::new(FixedVerifier(Arc::new(Mutex::new("n-1".to_owned()))));
    let transport: Arc<dyn TokenTransport> = Arc::new(FixedTransport("{}"));
    let sessions = Arc::new(SessionManager::new(session_config()).expect("sessions"));
    let result = OidcLoginState::new(
        OidcLogin::new(client, verifier),
        transport,
        sessions,
        OidcLoginConfig {
            post_login_redirect: "https://attacker.example/".to_owned(),
            ..OidcLoginConfig::default()
        },
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn logout_rejects_cross_site_requests() {
    let state = state(Arc::new(Mutex::new("n-1".to_owned())));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let mut headers = cookie_header(&pending);
    headers.insert(
        axum::http::HeaderName::from_static("sec-fetch-site"),
        "cross-site".parse().expect("header"),
    );
    let result = finish_logout(&state, &headers);
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
    assert!(
        state.sessions.load(&pending).expect("load").is_some(),
        "session must not be destroyed by a cross-site logout"
    );
}

#[tokio::test]
async fn logout_rejects_mismatched_origin() {
    let state = state(Arc::new(Mutex::new("n-1".to_owned())));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let mut headers = cookie_header(&pending);
    headers.insert(
        header::ORIGIN,
        "https://evil.example".parse().expect("origin"),
    );
    headers.insert(header::HOST, "app.example.test".parse().expect("host"));
    let result = finish_logout(&state, &headers);
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
    assert!(
        state.sessions.load(&pending).expect("load").is_some(),
        "session must not be destroyed by an origin-mismatched logout"
    );
}

#[test]
fn logout_without_csrf_header_is_allowed_by_handler() {
    // The handler enforces origin / Sec-Fetch-Site checks only. A CSRF
    // header must not be required, because the handler cannot validate a
    // double-submit token without `CsrfConfig`.
    let state = state(Arc::new(Mutex::new("n-1".to_owned())));
    let response = begin_login(&state, &HeaderMap::new()).expect("login response");
    let pending = session_cookie(&response).expect("pending session cookie");
    let result = finish_logout(&state, &cookie_header(&pending));
    assert_eq!(
        result.map(|response| response.status()),
        Ok(StatusCode::SEE_OTHER)
    );
    assert!(state.sessions.load(&pending).expect("load").is_none());
}
