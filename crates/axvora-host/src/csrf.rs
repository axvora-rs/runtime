//! CSRF protection for cookie-authenticated browser sessions.
//!
//! The double-submit-cookie pattern is used:
//!
//! 1. A safe request (GET/HEAD/OPTIONS/TRACE) without a CSRF cookie receives a
//!    fresh random token in a `Set-Cookie` header.
//! 2. The browser page reads the cookie and echoes it in a request header.
//! 3. An unsafe request is accepted only when the header matches the cookie.
//!
//! Security defaults:
//!
//! - Tokens are 32 bytes from the OS CSPRNG, hex encoded.
//! - Comparison is constant time.
//! - The cookie is `Secure`, `SameSite=Lax`, and scoped to `Path=/`; it is not
//!   `HttpOnly` because the double-submit pattern requires the page to read it.
//! - Requests without a cookie or without the header are rejected.
//! - Only explicitly configured paths are exempt (for example signature-
//!   verified webhooks or bearer-token APIs that carry no cookies).
//!
//! This guards cookie-based sessions. Bearer-token APIs are not vulnerable to
//! CSRF, so deployments that mix both should exempt API paths deliberately.

use std::sync::Arc;

use crate::cookies::{cookie_value, unique_header_value};
use subtle::ConstantTimeEq;

use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// `SameSite` attribute of the CSRF cookie.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SameSite {
    Strict,
    #[default]
    Lax,
    None,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// CSRF middleware configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsrfConfig {
    /// Cookie holding the token. `__Host-` and `__Secure-` require `Secure`.
    pub cookie_name: String,
    /// Header that must echo the cookie value.
    pub header_name: String,
    /// Adds the `Secure` attribute. Disable only for plain-HTTP local tests.
    pub secure: bool,
    pub same_site: SameSite,
    /// Exact request paths excluded from validation.
    pub exempt_paths: Vec<String>,
}

impl Default for CsrfConfig {
    fn default() -> Self {
        Self {
            cookie_name: "__Host-axvora-csrf".to_owned(),
            header_name: "x-csrf-token".to_owned(),
            secure: true,
            same_site: SameSite::Lax,
            exempt_paths: Vec::new(),
        }
    }
}

impl CsrfConfig {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if HeaderName::from_bytes(self.cookie_name.as_bytes()).is_err() {
            return Err("cookie_name must be a valid cookie token");
        }
        if HeaderName::from_bytes(self.header_name.as_bytes()).is_err() {
            return Err("header_name must be a valid HTTP header name");
        }
        if self.cookie_name.starts_with("__Host-") && !self.secure {
            return Err("the __Host- prefix requires the Secure attribute");
        }
        if self.cookie_name.starts_with("__Secure-") && !self.secure {
            return Err("the __Secure- prefix requires the Secure attribute");
        }
        if self.same_site == SameSite::None && !self.secure {
            return Err("SameSite=None requires the Secure attribute");
        }
        Ok(())
    }

    /// Configures paths that never require a CSRF token.
    pub fn with_exempt_paths(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.exempt_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    fn is_exempt(&self, path: &str) -> bool {
        self.exempt_paths.iter().any(|exempt| exempt == path)
    }

    fn set_cookie(&self, token: &str) -> String {
        let mut cookie = format!(
            "{}={token}; Path=/; SameSite={}",
            self.cookie_name,
            self.same_site.as_str()
        );
        if self.secure {
            cookie.push_str("; Secure");
        }
        cookie
    }
}

// Length is public. Compare all bytes of equal-length tokens.
fn constant_time_eq(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn safe_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

/// Extracts one cookie value from a `Cookie` header.
fn random_token() -> Result<String, ()> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Axum middleware enforcing double-submit CSRF validation.
pub async fn csrf_middleware(
    State(config): State<Arc<CsrfConfig>>,
    request: Request,
    next: Next,
) -> Response {
    #[cfg(feature = "request-debug")]
    crate::diagnostics::checkpoint(&request, "csrf.enter");
    if safe_method(request.method()) || config.is_exempt(request.uri().path()) {
        let existing = unique_header_value(request.headers(), header::COOKIE.as_str())
            .and_then(|cookies| cookie_value(cookies, &config.cookie_name))
            .map(str::to_owned);
        #[cfg(feature = "request-debug")]
        crate::diagnostics::checkpoint(&request, "csrf.exempt");
        let mut response = next.run(request).await;
        if existing.is_none() {
            match random_token() {
                Ok(token) => {
                    if let Ok(value) = HeaderValue::from_str(&config.set_cookie(&token)) {
                        response.headers_mut().append(header::SET_COOKIE, value);
                    }
                }
                Err(()) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "CSRF token unavailable")
                        .into_response();
                }
            }
        }
        return response;
    }

    let cookie = unique_header_value(request.headers(), header::COOKIE.as_str())
        .and_then(|cookies| cookie_value(cookies, &config.cookie_name));
    let header_token = unique_header_value(request.headers(), &config.header_name);
    match (cookie, header_token) {
        (Some(cookie), Some(header_token))
            if !cookie.is_empty() && constant_time_eq(cookie, header_token) =>
        {
            #[cfg(feature = "request-debug")]
            crate::diagnostics::checkpoint(&request, "csrf.allowed");
            next.run(request).await
        }
        _ => {
            #[cfg(feature = "request-debug")]
            crate::diagnostics::checkpoint(&request, "csrf.denied");
            (StatusCode::FORBIDDEN, "CSRF token missing or invalid").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing_selects_the_named_value() {
        let cookies = "theme=dark; __Host-axvora-csrf=abc123; other=x";
        assert_eq!(cookie_value(cookies, "__Host-axvora-csrf"), Some("abc123"));
        assert_eq!(cookie_value(cookies, "missing"), None);
        assert_eq!(cookie_value("", "any"), None);
    }

    #[test]
    fn comparison_is_exact() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn default_cookie_is_secure_and_host_scoped() {
        let config = CsrfConfig::default();
        let cookie = config.set_cookie("token");
        assert!(cookie.starts_with("__Host-axvora-csrf=token; Path=/; SameSite=Lax"));
        assert!(cookie.contains("; Secure"));
        assert!(!cookie.contains("HttpOnly"));
        let insecure = CsrfConfig {
            secure: false,
            same_site: SameSite::Strict,
            ..CsrfConfig::default()
        };
        assert!(!insecure.set_cookie("t").contains("Secure"));
        assert!(insecure.set_cookie("t").contains("SameSite=Strict"));
    }

    #[test]
    fn tokens_are_unique_hex() {
        let first = random_token().unwrap_or_else(|()| panic!("no entropy"));
        let second = random_token().unwrap_or_else(|()| panic!("no entropy"));
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn safe_methods_and_exempt_paths_are_recognized() {
        assert!(safe_method(&Method::GET));
        assert!(safe_method(&Method::HEAD));
        assert!(safe_method(&Method::OPTIONS));
        assert!(!safe_method(&Method::POST));
        assert!(!safe_method(&Method::DELETE));
        let config = CsrfConfig::default().with_exempt_paths(["/webhooks/stripe"]);
        assert!(config.is_exempt("/webhooks/stripe"));
        assert!(!config.is_exempt("/webhooks/stripe/extra"));
        assert!(!config.is_exempt("/orders"));
    }
}
