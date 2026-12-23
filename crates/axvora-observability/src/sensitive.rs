//! Shared detection for credential-like structured field names.

/// Replacement emitted instead of a sensitive structured value.
pub(crate) const REDACTED: &str = "[REDACTED]";

const SENSITIVE: &[&str] = &[
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "privatekey",
    "credential",
    "session_key",
];

/// Normalize a field name so casing and punctuation do not bypass matching.
pub(crate) fn normalize_fragment(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    let mut characters = value.chars().peekable();
    let mut previous = None;
    while let Some(character) = characters.next() {
        if character.is_ascii_alphanumeric() {
            let starts_word = character.is_ascii_uppercase()
                && (previous.is_some_and(|previous: char| {
                    previous.is_ascii_lowercase() || previous.is_ascii_digit()
                }) || (previous.is_some_and(|previous: char| previous.is_ascii_uppercase())
                    && characters
                        .peek()
                        .is_some_and(|next| next.is_ascii_lowercase())));
            if starts_word && !normalized.ends_with('_') {
                normalized.push('_');
            }
            normalized.push(character.to_ascii_lowercase());
        } else if !normalized.ends_with('_') {
            normalized.push('_');
        }
        previous = Some(character);
    }
    normalized
}

/// Return true when a field name identifies a built-in or configured secret.
pub(crate) fn is_sensitive(field_name: &str, extra: &[String]) -> bool {
    let normalized = normalize_fragment(field_name);
    SENSITIVE.iter().any(|needle| normalized.contains(needle))
        || extra
            .iter()
            .any(|needle| !needle.is_empty() && normalized.contains(needle))
}
