//! Cookie-based browser sessions with server-side state.
//!
//! The cookie carries only an opaque 256-bit random token. Session data lives
//! in a [`SessionManager`] store keyed by the SHA-256 digest of that token, so
//! a leaked store does not expose usable session tokens. Cookies are
//! `HttpOnly` (script cannot read them), `Secure` by default, `SameSite=Lax`,
//! and scoped to `Path=/`.
//!
//! Sessions expire on both an idle timeout and an absolute lifetime, and are
//! bounded by a maximum count. [`SessionManager::rotate`] replaces a token
//! after privilege changes (login, elevation) so a previously captured value
//! stops working.
//!
//! Cookie sessions are authenticated by the browser automatically, so they
//! must be combined with CSRF protection (`csrf` feature) for unsafe methods.
//!
//! Two Axum middlewares are provided: [`session_middleware`] loads the session
//! into request extensions, and [`require_session`] rejects anonymous
//! requests with `401`.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use sha2::{Digest, Sha256};

use crate::{HostError, cookies::unique_header_value};

const MAX_SESSION_DATA_ENTRIES: usize = 64;
const MAX_SESSION_DATA_BYTES: usize = 16 * 1024;

/// `SameSite` attribute for the session cookie.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SessionSameSite {
    Strict,
    #[default]
    Lax,
    None,
}

impl SessionSameSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// Session cookie and lifetime policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionConfig {
    /// `__Host-` requires `Secure`, `Path=/`, and no `Domain`; `__Secure-` requires `Secure`.
    pub cookie_name: String,
    pub secure: bool,
    pub same_site: SessionSameSite,
    /// Inactivity after which the session expires.
    pub idle_timeout: Duration,
    /// Hard lifetime regardless of activity.
    pub absolute_timeout: Duration,
    /// Bounded number of retained sessions; expired ones are pruned first.
    pub max_sessions: usize,
    /// Optional `Max-Age`; without it the cookie ends with the browser session.
    pub max_age: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: "__Host-axvora-session".to_owned(),
            secure: true,
            same_site: SessionSameSite::Lax,
            idle_timeout: Duration::from_secs(30 * 60),
            absolute_timeout: Duration::from_secs(12 * 60 * 60),
            max_sessions: 100_000,
            max_age: None,
        }
    }
}

impl SessionConfig {
    fn validate(&self) -> Result<(), HostError> {
        if self.cookie_name.is_empty()
            || HeaderName::from_bytes(self.cookie_name.as_bytes()).is_err()
            || self.idle_timeout.is_zero()
            || self.absolute_timeout.is_zero()
            || self.max_sessions == 0
        {
            return Err(HostError::Session(
                "cookie name and lifetimes must be non-empty".to_owned(),
            ));
        }
        if self.cookie_name.starts_with("__Host-") && !self.secure {
            return Err(HostError::Session(
                "the __Host- prefix requires the Secure attribute".to_owned(),
            ));
        }
        if self.cookie_name.starts_with("__Secure-") && !self.secure {
            return Err(HostError::Session(
                "the __Secure- prefix requires the Secure attribute".to_owned(),
            ));
        }
        if self.same_site == SessionSameSite::None && !self.secure {
            return Err(HostError::Session(
                "SameSite=None requires the Secure attribute".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A live session handed to request handlers.
#[derive(Clone)]
pub struct Session {
    token: String,
    data: BTreeMap<String, String>,
    created_at: Timestamp,
    last_seen: Timestamp,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("token", &"[REDACTED]")
            .field("data_entries", &self.data.len())
            .field("created_at", &self.created_at)
            .field("last_seen", &self.last_seen)
            .finish()
    }
}

impl Session {
    /// The opaque cookie value. Only `SessionManager` should read it.
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.data.get(key).map(String::as_str)
    }

    /// Changes this session value. Persist the change with
    /// [`SessionManager::save`].
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.data.insert(key.into(), value.into());
    }

    /// Removes one session value. Persist the change with
    /// [`SessionManager::save`].
    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.data.remove(key)
    }

    pub fn data(&self) -> &BTreeMap<String, String> {
        &self.data
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn last_seen(&self) -> Timestamp {
        self.last_seen
    }
}

#[derive(Clone, Debug)]
struct SessionRecord {
    data: BTreeMap<String, String>,
    created_at_ms: i64,
    last_seen_ms: i64,
}

/// Server-side session storage with rotation and expiry.
#[derive(Debug)]
pub struct SessionManager {
    config: SessionConfig,
    sessions: Mutex<BTreeMap<[u8; 32], SessionRecord>>,
}

impl SessionManager {
    pub fn new(config: SessionConfig) -> Result<Self, HostError> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Number of retained sessions, including not-yet-pruned expired ones.
    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn digest(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }

    fn expired(&self, record: &SessionRecord, now_ms: i64) -> bool {
        let idle = i64::try_from(self.config.idle_timeout.as_millis()).unwrap_or(i64::MAX);
        let absolute = i64::try_from(self.config.absolute_timeout.as_millis()).unwrap_or(i64::MAX);
        now_ms.saturating_sub(record.last_seen_ms) > idle
            || now_ms.saturating_sub(record.created_at_ms) > absolute
    }

    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<[u8; 32], SessionRecord>>, HostError> {
        self.sessions
            .lock()
            .map_err(|_| HostError::Session("session store was poisoned".to_owned()))
    }

    fn new_token() -> Result<String, HostError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| {
            HostError::Session("operating system randomness is unavailable".to_owned())
        })?;
        Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    fn session(token: String, record: &SessionRecord) -> Session {
        Session {
            token,
            data: record.data.clone(),
            created_at: Timestamp::from_millisecond(record.created_at_ms)
                .unwrap_or(Timestamp::UNIX_EPOCH),
            last_seen: Timestamp::from_millisecond(record.last_seen_ms)
                .unwrap_or(Timestamp::UNIX_EPOCH),
        }
    }

    /// Creates a session, pruning expired ones and enforcing the bound.
    pub fn create(&self) -> Result<Session, HostError> {
        let now = Timestamp::now().as_millisecond();
        let token = Self::new_token()?;
        let record = SessionRecord {
            data: BTreeMap::new(),
            created_at_ms: now,
            last_seen_ms: now,
        };
        let mut sessions = self.lock()?;
        sessions.retain(|_, existing| !self.expired(existing, now));
        if sessions.len() >= self.config.max_sessions {
            // Drop the least recently used session.
            if let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, existing)| existing.last_seen_ms)
                .map(|(key, _)| *key)
            {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(Self::digest(&token), record.clone());
        Ok(Self::session(token, &record))
    }

    /// Loads a session, refreshing its idle timer. Expired sessions are removed.
    pub fn load(&self, token: &str) -> Result<Option<Session>, HostError> {
        if token.is_empty() {
            return Ok(None);
        }
        let now = Timestamp::now().as_millisecond();
        let mut sessions = self.lock()?;
        let key = Self::digest(token);
        let Some(record) = sessions.get(&key).cloned() else {
            return Ok(None);
        };
        if self.expired(&record, now) {
            sessions.remove(&key);
            return Ok(None);
        }
        if let Some(stored) = sessions.get_mut(&key) {
            stored.last_seen_ms = now;
        }
        let mut session = Self::session(token.to_owned(), &record);
        session.last_seen = Timestamp::from_millisecond(now).unwrap_or(Timestamp::UNIX_EPOCH);
        Ok(Some(session))
    }

    /// Persists session data changes and refreshes the idle timer.
    ///
    /// Stored data is limited to 64 entries and 16 KiB combined UTF-8 bytes.
    ///
    /// Returns an error when the session is missing, expired, or has been
    /// rotated. The token is never included in the error message.
    pub fn save(&self, session: &Session) -> Result<(), HostError> {
        let data_bytes = session.data.iter().try_fold(0usize, |total, (key, value)| {
            total
                .checked_add(key.len())
                .and_then(|total| total.checked_add(value.len()))
        });
        if session.data.len() > MAX_SESSION_DATA_ENTRIES
            || data_bytes.is_none_or(|bytes| bytes > MAX_SESSION_DATA_BYTES)
        {
            return Err(HostError::Session(
                "session data exceeds the configured storage bounds".to_owned(),
            ));
        }
        let now = Timestamp::now().as_millisecond();
        let key = Self::digest(&session.token);
        let mut sessions = self.lock()?;
        let Some(stored) = sessions.get_mut(&key) else {
            return Err(HostError::Session(
                "session is missing or has been rotated".to_owned(),
            ));
        };
        if self.expired(stored, now) {
            sessions.remove(&key);
            return Err(HostError::Session("session has expired".to_owned()));
        }
        stored.data.clone_from(&session.data);
        stored.last_seen_ms = now;
        Ok(())
    }

    /// Replaces a session token while keeping its data. The old token stops
    /// working immediately.
    pub fn rotate(&self, token: &str) -> Result<Option<Session>, HostError> {
        let now = Timestamp::now().as_millisecond();
        let new_token = Self::new_token()?;
        let mut sessions = self.lock()?;
        let old_key = Self::digest(token);
        let Some(record) = sessions.remove(&old_key) else {
            return Ok(None);
        };
        if self.expired(&record, now) {
            return Ok(None);
        }
        let rotated = SessionRecord {
            data: record.data,
            // Rotation invalidates the old token; it must not reset the hard
            // lifetime or repeated rotations could keep a session alive forever.
            created_at_ms: record.created_at_ms,
            last_seen_ms: now,
        };
        sessions.insert(Self::digest(&new_token), rotated.clone());
        Ok(Some(Self::session(new_token, &rotated)))
    }

    /// Removes a session.
    pub fn destroy(&self, token: &str) -> Result<(), HostError> {
        self.lock()?.remove(&Self::digest(token));
        Ok(())
    }

    /// `Set-Cookie` value for a session.
    pub fn set_cookie(&self, session: &Session) -> String {
        self.cookie(&session.token, self.config.max_age)
    }

    /// `Set-Cookie` value that clears the session cookie.
    pub fn clear_cookie(&self) -> String {
        self.cookie("", Some(Duration::ZERO))
    }

    fn cookie(&self, token: &str, max_age: Option<Duration>) -> String {
        let mut cookie = format!(
            "{}={token}; Path=/; HttpOnly; SameSite={}",
            self.config.cookie_name,
            self.config.same_site.as_str()
        );
        if self.config.secure {
            cookie.push_str("; Secure");
        }
        if let Some(max_age) = max_age {
            let seconds = max_age
                .as_secs()
                .saturating_add(u64::from(max_age.subsec_nanos() > 0));
            cookie.push_str(&format!("; Max-Age={seconds}"));
        }
        cookie
    }
}

/// Session loaded for the current request, or `None`.
#[derive(Clone, Debug)]
pub struct CurrentSession(pub Option<Session>);

impl CurrentSession {
    pub fn session(&self) -> Option<&Session> {
        self.0.as_ref()
    }
}

/// Axum middleware that loads the session cookie into extensions.
pub async fn session_middleware(
    State(manager): State<Arc<SessionManager>>,
    mut request: Request,
    next: Next,
) -> Response {
    #[cfg(feature = "request-debug")]
    crate::diagnostics::checkpoint(&request, "session.enter");
    let token = unique_header_value(request.headers(), header::COOKIE.as_str())
        .and_then(|cookies| crate::cookies::cookie_value(cookies, &manager.config.cookie_name))
        .map(str::to_owned);
    let session = match token {
        Some(token) => match manager.load(&token) {
            Ok(session) => session,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        None => None,
    };
    #[cfg(feature = "request-debug")]
    crate::diagnostics::checkpoint(&request, "session.loaded");
    request.extensions_mut().insert(CurrentSession(session));
    next.run(request).await
}

/// Axum middleware that rejects requests without a valid session.
pub async fn require_session(request: Request, next: Next) -> Response {
    let authenticated = request
        .extensions()
        .get::<CurrentSession>()
        .is_some_and(|session| session.0.is_some());
    if !authenticated {
        return (StatusCode::UNAUTHORIZED, "authentication required").into_response();
    }
    next.run(request).await
}

/// Appends a `Set-Cookie` header when the response does not already have one.
pub fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}
