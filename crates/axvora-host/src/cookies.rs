//! Small cookie helpers shared by the CSRF and session middleware.

use axum::http::HeaderMap;

/// Returns a header value only when exactly one valid value is present.
pub(crate) fn unique_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// Extracts one cookie value from a `Cookie` header.
pub(crate) fn cookie_value<'a>(cookies: &'a str, name: &str) -> Option<&'a str> {
    let mut values = cookies.split(';').filter_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key.trim() == name).then_some(value.trim())
    });
    let value = values.next()?;
    values.next().is_none().then_some(value)
}
