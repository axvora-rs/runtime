//! HTTP Authorization Code Flow endpoints backed by [`OidcLogin`].
//!
//! The pending state, nonce, and PKCE verifier live in the server-side
//! session, never in a readable cookie. A callback consumes them exactly once
//! and rotates the session on success. Tokens are not written to the session;
//! only a minimal identity summary is retained.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axvora_auth::{OidcLogin, TokenTransport, TokenVerifier};
use jiff::Timestamp;
use serde::Deserialize;

use crate::{Session, SessionManager, cookies::cookie_value, with_cookie};

const STATE_KEY: &str = "oidc.state";
const NONCE_KEY: &str = "oidc.nonce";
const VERIFIER_KEY: &str = "oidc.verifier";
const STARTED_KEY: &str = "oidc.started_ms";
const SUBJECT_KEY: &str = "identity.subject";
const TENANT_KEY: &str = "identity.tenant";
const KIND_KEY: &str = "identity.kind";
const ROLES_KEY: &str = "identity.roles";

/// Redirect and pending-login policy for the OIDC endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcLoginConfig {
    /// Local path after a successful login.
    pub post_login_redirect: String,
    /// Local path after logout.
    pub post_logout_redirect: String,
    /// How long a started login may wait for its callback.
    pub pending_timeout: Duration,
}

impl Default for OidcLoginConfig {
    fn default() -> Self {
        Self {
            post_login_redirect: "/".to_owned(),
            post_logout_redirect: "/".to_owned(),
            pending_timeout: Duration::from_secs(10 * 60),
        }
    }
}

impl OidcLoginConfig {
    fn validate(&self) -> Result<(), String> {
        for path in [&self.post_login_redirect, &self.post_logout_redirect] {
            if !path.starts_with('/')
                || path.starts_with("//")
                || path.contains('\\')
                || path.chars().any(char::is_control)
            {
                return Err(format!(
                    "OIDC redirect `{path}` must be a local absolute path"
                ));
            }
        }
        if self.pending_timeout.is_zero() {
            return Err("OIDC pending timeout must be non-zero".to_owned());
        }
        Ok(())
    }
}

/// Shared state for the OIDC login routes.
pub struct OidcLoginState {
    login: OidcLogin<Arc<dyn TokenVerifier>>,
    transport: Arc<dyn TokenTransport>,
    sessions: Arc<SessionManager>,
    config: OidcLoginConfig,
}

impl OidcLoginState {
    pub fn new(
        login: OidcLogin<Arc<dyn TokenVerifier>>,
        transport: Arc<dyn TokenTransport>,
        sessions: Arc<SessionManager>,
        config: OidcLoginConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            login,
            transport,
            sessions,
            config,
        })
    }
}

/// Routes: `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout`.
pub fn routes(state: Arc<OidcLoginState>) -> Router {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn login(State(state): State<Arc<OidcLoginState>>, headers: HeaderMap) -> Response {
    begin_login(&state, &headers).unwrap_or_else(|status| status.into_response())
}

async fn callback(
    State(state): State<Arc<OidcLoginState>>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    complete_login(&state, &headers, params)
        .await
        .unwrap_or_else(|status| status.into_response())
}

async fn logout(State(state): State<Arc<OidcLoginState>>, headers: HeaderMap) -> Response {
    finish_logout(&state, &headers).unwrap_or_else(|status| status.into_response())
}

fn begin_login(state: &OidcLoginState, headers: &HeaderMap) -> Result<Response, StatusCode> {
    let mut session = match session_from_headers(&state.sessions, headers)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        Some(session) => session,
        None => state
            .sessions
            .create()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    };
    let request = state
        .login
        .start()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    session.insert(STATE_KEY, request.state);
    session.insert(NONCE_KEY, request.nonce);
    session.insert(VERIFIER_KEY, request.code_verifier);
    session.insert(STARTED_KEY, Timestamp::now().as_millisecond().to_string());
    state
        .sessions
        .save(&session)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let response = Redirect::to(&request.url).into_response();
    Ok(with_cookie(response, &state.sessions.set_cookie(&session)))
}

async fn complete_login(
    state: &OidcLoginState,
    headers: &HeaderMap,
    params: CallbackParams,
) -> Result<Response, StatusCode> {
    if params.error.is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let session = session_from_headers(&state.sessions, headers)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let expected_state = session
        .get(STATE_KEY)
        .filter(|value| !value.is_empty())
        .ok_or(StatusCode::UNAUTHORIZED)?
        .to_owned();
    let expected_nonce = session
        .get(NONCE_KEY)
        .filter(|value| !value.is_empty())
        .ok_or(StatusCode::UNAUTHORIZED)?
        .to_owned();
    let verifier = session
        .get(VERIFIER_KEY)
        .filter(|value| !value.is_empty())
        .ok_or(StatusCode::UNAUTHORIZED)?
        .to_owned();
    let started_ms = session
        .get(STARTED_KEY)
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let timeout_ms = i64::try_from(state.config.pending_timeout.as_millis()).unwrap_or(i64::MAX);
    if Timestamp::now().as_millisecond().saturating_sub(started_ms) > timeout_ms {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Consume the one-time correlation values before any exchange, so a
    // failed or replayed callback cannot reuse them.
    let mut consumed = session.clone();
    for key in [STATE_KEY, NONCE_KEY, VERIFIER_KEY, STARTED_KEY] {
        consumed.remove(key);
    }
    state
        .sessions
        .save(&consumed)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let code = params.code.ok_or(StatusCode::UNAUTHORIZED)?;
    let completion = state
        .login
        .complete(
            &state.transport,
            &code,
            params.state.as_deref(),
            &expected_state,
            &expected_nonce,
            &verifier,
        )
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    let mut authenticated = consumed;
    authenticated.insert(SUBJECT_KEY, completion.principal.subject);
    if let Some(tenant) = completion.principal.tenant {
        authenticated.insert(TENANT_KEY, tenant);
    }
    authenticated.insert(KIND_KEY, completion.principal.kind.as_str());
    authenticated.insert(
        ROLES_KEY,
        completion
            .principal
            .roles
            .into_iter()
            .collect::<Vec<_>>()
            .join(","),
    );
    state
        .sessions
        .save(&authenticated)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rotated = state
        .sessions
        .rotate(authenticated.token())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let response = Redirect::to(&state.config.post_login_redirect).into_response();
    Ok(with_cookie(response, &state.sessions.set_cookie(&rotated)))
}

fn finish_logout(state: &OidcLoginState, headers: &HeaderMap) -> Result<Response, StatusCode> {
    // Logout CSRF is rejected by the origin / Sec-Fetch-Site checks below.
    // A double-submit CSRF token is deliberately not required here: this
    // handler has no access to `CsrfConfig`, and a presence-only header
    // check would accept any forged value. Deployments that enable the
    // `csrf` feature additionally protect this route through
    // `csrf_middleware`.
    reject_cross_site_logout(headers)?;

    if let Some(session) = session_from_headers(&state.sessions, headers)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        state
            .sessions
            .destroy(session.token())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    let response = Redirect::to(&state.config.post_logout_redirect).into_response();
    Ok(with_cookie(response, &state.sessions.clear_cookie()))
}

fn reject_cross_site_logout(headers: &HeaderMap) -> Result<(), StatusCode> {
    if let Some(value) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let value = value.trim().to_ascii_lowercase();
        if value == "cross-site" {
            return Err(StatusCode::FORBIDDEN);
        }
        // same-origin, same-site, and none (direct user navigation) are acceptable.
    }

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
            return Err(StatusCode::FORBIDDEN);
        };
        let Some(authority) = origin.split("://").nth(1) else {
            return Err(StatusCode::FORBIDDEN);
        };
        let authority = authority.trim_end_matches('/');
        if !authority.eq_ignore_ascii_case(host) {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    Ok(())
}

fn session_from_headers(
    manager: &SessionManager,
    headers: &HeaderMap,
) -> Result<Option<Session>, crate::HostError> {
    let token = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| cookie_value(cookies, &manager.config().cookie_name))
        .map(str::to_owned);
    match token {
        Some(token) => manager.load(&token),
        None => Ok(None),
    }
}

#[cfg(test)]
#[path = "oidc_login/tests.rs"]
mod tests;
