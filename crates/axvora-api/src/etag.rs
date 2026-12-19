//! HTTP entity tags and conditional request preconditions (RFC 9110).
//!
//! These types implement the comparison rules exactly as specified: `If-Match`
//! uses the strong comparison function, while `If-None-Match` uses the weak
//! comparison function. Date-based preconditions (`If-Modified-Since`) are not
//! modelled.

use axum::http::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::ApiError;

/// An HTTP entity tag: a validator for one representation of a resource.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EntityTag {
    Strong(String),
    Weak(String),
}

impl EntityTag {
    pub fn strong(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        validate_opaque(&value)?;
        Ok(Self::Strong(value))
    }

    pub fn weak(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        validate_opaque(&value)?;
        Ok(Self::Weak(value))
    }

    /// Parses a single entity tag, with or without the `W/` weakness prefix.
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let value = value.trim();
        match value.strip_prefix("W/") {
            Some(opaque) => Self::weak(strip_quotes(opaque)?),
            None => Self::strong(strip_quotes(value)?),
        }
    }

    pub fn is_weak(&self) -> bool {
        matches!(self, Self::Weak(_))
    }

    pub fn opaque(&self) -> &str {
        match self {
            Self::Strong(value) | Self::Weak(value) => value,
        }
    }

    /// Serializes the tag for an `ETag` response header.
    pub fn to_header_value(&self) -> String {
        match self {
            Self::Strong(value) => format!("\"{value}\""),
            Self::Weak(value) => format!("W/\"{value}\""),
        }
    }

    /// Strong comparison: both tags must be strong and identical.
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.is_weak() && !other.is_weak() && self.opaque() == other.opaque()
    }

    /// Weak comparison: the opaque tags are identical regardless of weakness.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.opaque() == other.opaque()
    }
}

/// A parsed `If-Match` header value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IfMatch {
    /// `*`: matches when any current representation exists.
    Any,
    Tags(Vec<EntityTag>),
}

/// A parsed `If-None-Match` header value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IfNoneMatch {
    /// `*`: matches when any current representation exists.
    Any,
    Tags(Vec<EntityTag>),
}

impl IfMatch {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        if value.trim() == "*" {
            return Ok(Self::Any);
        }
        Ok(Self::Tags(parse_tag_list(value)?))
    }
}

impl IfNoneMatch {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        if value.trim() == "*" {
            return Ok(Self::Any);
        }
        Ok(Self::Tags(parse_tag_list(value)?))
    }
}

/// The outcome of evaluating preconditions for a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Precondition {
    /// Continue processing the request.
    Proceed,
    /// The client's cached representation is current: respond `304`.
    NotModified,
    /// The precondition failed: respond `412`.
    Failed,
}

impl Precondition {
    /// The response status required by this outcome, if any.
    pub fn status(self) -> Option<StatusCode> {
        match self {
            Self::Proceed => None,
            Self::NotModified => Some(StatusCode::NOT_MODIFIED),
            Self::Failed => Some(StatusCode::PRECONDITION_FAILED),
        }
    }
}

/// Evaluates `If-Match` and `If-None-Match` against the current validator.
///
/// `current` is `None` when the target resource has no current
/// representation. The request method decides whether a matching
/// `If-None-Match` yields `304` (safe methods) or `412` (state-changing
/// methods).
pub fn evaluate(
    method: &Method,
    if_match: Option<&IfMatch>,
    if_none_match: Option<&IfNoneMatch>,
    current: Option<&EntityTag>,
) -> Precondition {
    if let Some(condition) = if_match {
        let matched = match (condition, current) {
            (IfMatch::Any, Some(_)) => true,
            (IfMatch::Any, None) => false,
            (IfMatch::Tags(tags), Some(current)) => tags.iter().any(|tag| tag.strong_eq(current)),
            (IfMatch::Tags(_), None) => false,
        };
        if !matched {
            return Precondition::Failed;
        }
    }
    if let Some(condition) = if_none_match {
        let matched = match (condition, current) {
            (IfNoneMatch::Any, Some(_)) => true,
            (IfNoneMatch::Any, None) => false,
            (IfNoneMatch::Tags(tags), Some(current)) => tags.iter().any(|tag| tag.weak_eq(current)),
            (IfNoneMatch::Tags(_), None) => false,
        };
        if matched {
            return if is_safe(method) {
                Precondition::NotModified
            } else {
                Precondition::Failed
            };
        }
    }
    Precondition::Proceed
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

fn parse_tag_list(value: &str) -> Result<Vec<EntityTag>, ApiError> {
    let mut tags = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    for (index, byte) in value.bytes().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                tags.push(parse_tag_list_item(&value[start..index], value)?);
                start = index + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err(invalid_tag(value));
    }
    tags.push(parse_tag_list_item(&value[start..], value)?);
    Ok(tags)
}

fn parse_tag_list_item(part: &str, list: &str) -> Result<EntityTag, ApiError> {
    let part = part.trim();
    if part.is_empty() {
        return Err(invalid_tag(list));
    }
    EntityTag::parse(part)
}

fn strip_quotes(value: &str) -> Result<String, ApiError> {
    let stripped = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| invalid_tag(value))?;
    validate_opaque(stripped)?;
    Ok(stripped.to_owned())
}

fn validate_opaque(value: &str) -> Result<(), ApiError> {
    let valid = value
        .bytes()
        .all(|byte| byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80);
    if value.is_empty() || !valid {
        return Err(invalid_tag(value));
    }
    Ok(())
}

fn invalid_tag(value: &str) -> ApiError {
    let mut errors = crate::ValidationErrors::new();
    errors.add("etag", format!("`{value}` is not a valid entity tag"));
    ApiError::Validation(errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current() -> EntityTag {
        EntityTag::strong("v1").unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn tags_round_trip_through_headers() {
        let strong = current();
        assert_eq!(strong.to_header_value(), "\"v1\"");
        let weak = EntityTag::weak("v1").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(weak.to_header_value(), "W/\"v1\"");
        assert_eq!(
            EntityTag::parse("W/\"v1\"").unwrap_or_else(|error| panic!("{error}")),
            weak
        );
        assert_eq!(
            EntityTag::parse("\"v1\"").unwrap_or_else(|error| panic!("{error}")),
            strong
        );
    }

    #[test]
    fn invalid_tags_are_rejected() {
        assert!(EntityTag::strong("has space").is_err());
        assert!(EntityTag::strong("has\"quote").is_err());
        assert!(EntityTag::strong("").is_err());
        assert!(EntityTag::parse("v1").is_err());
        assert!(EntityTag::parse("W/").is_err());
    }

    #[test]
    fn comparisons_follow_rfc_strength_rules() {
        let strong = current();
        let weak = EntityTag::weak("v1").unwrap_or_else(|error| panic!("{error}"));
        let other = EntityTag::strong("v2").unwrap_or_else(|error| panic!("{error}"));
        assert!(strong.strong_eq(&strong));
        assert!(!strong.strong_eq(&weak));
        assert!(strong.weak_eq(&weak));
        assert!(!strong.weak_eq(&other));
    }

    #[test]
    fn if_match_fails_without_a_current_representation() {
        let condition = IfMatch::parse("\"v1\"").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            evaluate(&Method::PUT, Some(&condition), None, None),
            Precondition::Failed
        );
    }

    #[test]
    fn if_match_uses_strong_comparison() {
        let condition = IfMatch::parse("W/\"v1\"").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            evaluate(&Method::PUT, Some(&condition), None, Some(&current())),
            Precondition::Failed
        );
    }

    #[test]
    fn if_none_match_returns_not_modified_for_safe_methods() {
        let condition = IfNoneMatch::parse("W/\"v1\"").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            evaluate(&Method::GET, None, Some(&condition), Some(&current())),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&Method::HEAD, None, Some(&condition), Some(&current())),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&Method::PUT, None, Some(&condition), Some(&current())),
            Precondition::Failed
        );
    }

    #[test]
    fn wildcard_conditions_require_an_existing_representation() {
        let any = IfMatch::Any;
        assert_eq!(
            evaluate(&Method::PUT, Some(&any), None, Some(&current())),
            Precondition::Proceed
        );
        assert_eq!(
            evaluate(&Method::PUT, Some(&any), None, None),
            Precondition::Failed
        );
        let none = IfNoneMatch::Any;
        assert_eq!(
            evaluate(&Method::GET, None, Some(&none), Some(&current())),
            Precondition::NotModified
        );
        assert_eq!(
            evaluate(&Method::GET, None, Some(&none), None),
            Precondition::Proceed
        );
    }

    #[test]
    fn lists_are_parsed_with_optional_whitespace() {
        let condition =
            IfMatch::parse("\"v1\", W/\"v2\"").unwrap_or_else(|error| panic!("{error}"));
        let IfMatch::Tags(tags) = condition else {
            panic!("expected tags");
        };
        assert_eq!(tags.len(), 2);
        assert!(!tags[0].is_weak());
        assert!(tags[1].is_weak());
        assert!(IfMatch::parse("\"v1\",").is_err());
        assert!(IfMatch::parse("").is_err());
    }

    #[test]
    fn commas_inside_quoted_tags_do_not_split_the_list() {
        let condition =
            IfMatch::parse("\"revision,blue\", W/\"v2\"").unwrap_or_else(|error| panic!("{error}"));
        let IfMatch::Tags(tags) = condition else {
            panic!("expected tags");
        };
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].opaque(), "revision,blue");
        assert_eq!(tags[1].opaque(), "v2");
    }

    #[test]
    fn precondition_statuses_map_to_http() {
        assert_eq!(Precondition::Proceed.status(), None);
        assert_eq!(
            Precondition::NotModified.status(),
            Some(StatusCode::NOT_MODIFIED)
        );
        assert_eq!(
            Precondition::Failed.status(),
            Some(StatusCode::PRECONDITION_FAILED)
        );
    }
}
