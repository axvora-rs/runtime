//! OpenAPI 3.1 document derived from the host's runtime route inventory.
//!
//! Axum routers do not expose an introspectable route table, so the
//! inventory the host actually composes is its source of truth: every
//! registered service's declared route contracts plus the host health
//! endpoints (`GET` and `HEAD` for `/health/live` and `/health/ready`). The
//! document is deterministic (sorted paths and operations), refuses ambiguous
//! inventories, and marks service operations whose response contract is
//! undeclared as `x-axvora-contract: incomplete` instead of inventing
//! schemas — the same honesty rule the file-based CLI export applies.

use std::collections::{BTreeMap, BTreeSet};

use axvora_core::{ServiceDescriptor, ServiceId};
use serde::Serialize;

use crate::error::HostError;

/// OpenAPI version emitted by this module.
pub const OPENAPI_VERSION: &str = "3.1.0";
/// Service id attributed to host-owned health operations.
pub const HOST_SERVICE_ID: &str = "axvora-host";

const SUPPORTED_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// A generated OpenAPI 3.1 document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiDocument {
    pub openapi: &'static str,
    pub info: OpenApiInfo,
    pub paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>>,
}

/// Document metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiInfo {
    pub title: String,
    pub version: String,
    pub description: String,
}

/// One operation under a path item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiOperation {
    #[serde(rename = "x-axvora-contract")]
    pub contract: &'static str,
    #[serde(rename = "operationId")]
    pub operation_id: String,
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<OpenApiParameter>,
    pub responses: BTreeMap<String, OpenApiResponse>,
}

/// One operation parameter. Only path parameters are derivable from a
/// [`axvora_core::RouteContract`]; query/header/body contracts stay with
/// the declaring service.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiParameter {
    pub name: String,
    #[serde(rename = "in")]
    pub location: &'static str,
    pub required: bool,
    pub schema: OpenApiSchema,
}

/// Minimal JSON-schema object for a string path parameter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiSchema {
    #[serde(rename = "type")]
    pub schema_type: &'static str,
}

/// One response entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenApiResponse {
    pub description: String,
}

/// Builds the OpenAPI document for `descriptors` plus the host health
/// routes. `title` falls back to `AXVORA API` when blank.
///
/// Fails with [`HostError::RouteConflict`] when two owners declare the
/// same method and normalized path (including a service redeclaring a health route)
/// and with [`HostError::InvalidRouteContract`] for unsupported methods
/// or malformed paths.
pub fn openapi_document(
    title: &str,
    descriptors: &[ServiceDescriptor],
) -> Result<OpenApiDocument, HostError> {
    let host = ServiceId::new(HOST_SERVICE_ID).map_err(|_| {
        HostError::InvalidRouteContract(HOST_SERVICE_ID.to_owned(), "host id".into())
    })?;
    let mut entries: Vec<(ServiceId, String, String)> = vec![
        (host.clone(), "GET".to_owned(), "/health/live".to_owned()),
        (host.clone(), "HEAD".to_owned(), "/health/live".to_owned()),
        (host.clone(), "GET".to_owned(), "/health/ready".to_owned()),
        (host.clone(), "HEAD".to_owned(), "/health/ready".to_owned()),
    ];
    for service in descriptors {
        for route in &service.routes {
            let method = route.method.to_ascii_uppercase();
            if !SUPPORTED_METHODS.contains(&method.as_str()) {
                return Err(HostError::InvalidRouteContract(
                    service.id.to_string(),
                    format!("unsupported HTTP method `{}`", route.method),
                ));
            }
            if !route.path.starts_with('/')
                || route.path.contains(['?', '#'])
                || route.path.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(HostError::InvalidRouteContract(
                    service.id.to_string(),
                    format!("invalid route path `{}`", route.path),
                ));
            }
            let path = normalize_path(&route.path);
            if !valid_path_parameters(&path) {
                return Err(HostError::InvalidRouteContract(
                    service.id.to_string(),
                    format!("invalid route path `{}`", route.path),
                ));
            }
            entries.push((service.id.clone(), method, path));
        }
    }
    entries.sort_by(|left, right| {
        left.2
            .cmp(&right.2)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.0.as_str().cmp(right.0.as_str()))
    });

    let mut seen: BTreeMap<(String, String), ServiceId> = BTreeMap::new();
    let mut operation_ids: BTreeSet<String> = BTreeSet::new();
    let mut paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>> = BTreeMap::new();
    for (service, method, path) in entries {
        let key = (method.clone(), route_conflict_path(&path));
        if let Some(first) = seen.insert(key, service.clone()) {
            return Err(HostError::RouteConflict {
                method: method.to_ascii_lowercase(),
                path,
                first,
                second: service,
            });
        }
        let is_health = service.as_str() == HOST_SERVICE_ID;
        let operation_id = unique_operation_id(&service, &method, &path, &mut operation_ids);
        let openapi_path = replace_parameters(&path, |name| {
            format!("{{{}}}", name.strip_prefix('*').unwrap_or(name))
        });
        paths.entry(openapi_path.clone()).or_default().insert(
            method.to_ascii_lowercase(),
            OpenApiOperation {
                contract: if is_health {
                    "host-health-v1"
                } else {
                    "incomplete"
                },
                operation_id,
                tags: vec![service.to_string()],
                parameters: path_parameters(&openapi_path),
                responses: if is_health {
                    BTreeMap::from([
                        (
                            "200".to_owned(),
                            OpenApiResponse {
                                description: "Component health report.".to_owned(),
                            },
                        ),
                        (
                            "503".to_owned(),
                            OpenApiResponse {
                                description: "A required component is unavailable.".to_owned(),
                            },
                        ),
                    ])
                } else {
                    BTreeMap::from([(
                        "default".to_owned(),
                        OpenApiResponse {
                            description:
                                "Response contract is not declared in the service route contract."
                                    .to_owned(),
                        },
                    )])
                },
            },
        );
    }

    Ok(OpenApiDocument {
        openapi: OPENAPI_VERSION,
        info: OpenApiInfo {
            title: if title.trim().is_empty() {
                "AXVORA API".to_owned()
            } else {
                title.to_owned()
            },
            version: "0.1.0".to_owned(),
            description:
                "Generated from the AXVORA host route inventory. Undeclared operations are marked incomplete."
                    .to_owned(),
        },
        paths,
    })
}

/// Normalizes legacy `:param` segments to OpenAPI `{param}` form.
fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if let Some(name) = segment.strip_prefix(':') {
                format!("{{{name}}}")
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn route_conflict_path(path: &str) -> String {
    replace_parameters(path, |_| "{}".to_owned())
}

fn path_parameters(path: &str) -> Vec<OpenApiParameter> {
    let mut parameters = Vec::new();
    let _ = replace_parameters(path, |raw_name| {
        let name = raw_name.strip_prefix('*').unwrap_or(raw_name);
        if !parameters
            .iter()
            .any(|parameter: &OpenApiParameter| parameter.name == name)
        {
            parameters.push(OpenApiParameter {
                name: name.to_owned(),
                location: "path",
                required: true,
                schema: OpenApiSchema {
                    schema_type: "string",
                },
            });
        }
        format!("{{{name}}}")
    });
    parameters
}

fn valid_path_parameters(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'}' => return false,
            b'{' => {
                let Some(relative_close) = bytes[index + 1..].iter().position(|byte| *byte == b'}')
                else {
                    return false;
                };
                let close = index + 1 + relative_close;
                let raw_name = &path[index + 1..close];
                let wildcard = raw_name.starts_with('*');
                let name = raw_name.strip_prefix('*').unwrap_or(raw_name);
                if name.is_empty()
                    || name.bytes().any(|byte| {
                        !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
                    })
                    || (wildcard
                        && (close + 1 != bytes.len() || index == 0 || bytes[index - 1] != b'/'))
                {
                    return false;
                }
                index = close + 1;
            }
            _ => index += 1,
        }
    }
    true
}

fn replace_parameters(path: &str, mut replacement: impl FnMut(&str) -> String) -> String {
    let mut output = String::with_capacity(path.len());
    let mut remaining = path;
    while let Some(open) = remaining.find('{') {
        let Some(close) = remaining[open + 1..].find('}') else {
            output.push_str(remaining);
            return output;
        };
        let close = open + 1 + close;
        output.push_str(&remaining[..open]);
        output.push_str(&replacement(&remaining[open + 1..close]));
        remaining = &remaining[close + 1..];
    }
    output.push_str(remaining);
    output
}

fn slug(value: &str) -> String {
    let slug: String = value
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_owned();
    if slug.is_empty() {
        "root".to_owned()
    } else {
        slug
    }
}

fn unique_operation_id(
    service: &ServiceId,
    method: &str,
    path: &str,
    taken: &mut BTreeSet<String>,
) -> String {
    let base = format!(
        "{}_{}_{}",
        slug(service.as_str()),
        method.to_ascii_lowercase(),
        slug(path)
    );
    let mut candidate = base.clone();
    let mut suffix = 2;
    while !taken.insert(candidate.clone()) {
        candidate = format!("{base}_{suffix}");
        suffix += 1;
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use axvora_core::RouteContract;

    fn service(id: &str, routes: &[(&str, &str)]) -> ServiceDescriptor {
        let mut descriptor = ServiceDescriptor::new(
            ServiceId::new(id).unwrap_or_else(|error| panic!("{error}")),
            "0.1.0",
        );
        descriptor.routes = routes
            .iter()
            .map(|(method, path)| RouteContract {
                method: (*method).to_owned(),
                path: (*path).to_owned(),
            })
            .collect();
        descriptor
    }

    #[test]
    fn derives_operations_parameters_and_health_routes_deterministically() {
        let descriptors = vec![
            service(
                "invoices",
                &[("GET", "/invoices/{id}"), ("POST", "/invoices")],
            ),
            service("accounts", &[("DELETE", "/accounts/:name")]),
        ];
        let document =
            openapi_document("Billing", &descriptors).unwrap_or_else(|error| panic!("{error}"));
        let again =
            openapi_document("Billing", &descriptors).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(document, again);
        assert_eq!(document.info.title, "Billing");

        let get_invoice = &document.paths["/invoices/{id}"]["get"];
        assert_eq!(get_invoice.contract, "incomplete");
        assert_eq!(get_invoice.tags, ["invoices"]);
        assert_eq!(get_invoice.parameters.len(), 1);
        assert_eq!(get_invoice.parameters[0].name, "id");
        assert!(get_invoice.parameters[0].required);

        let delete_account = &document.paths["/accounts/{name}"]["delete"];
        assert_eq!(delete_account.parameters[0].name, "name");

        for probe in ["/health/live", "/health/ready"] {
            let health = &document.paths[probe]["get"];
            assert_eq!(health.contract, "host-health-v1");
            assert!(health.responses.contains_key("503"));
        }
    }

    #[test]
    fn blank_title_falls_back_and_serializes() {
        let document = openapi_document(" ", &[]).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(document.info.title, "AXVORA API");
        let rendered = serde_json::to_string(&document).unwrap_or_else(|error| panic!("{error}"));
        assert!(rendered.contains("\"openapi\":\"3.1.0\""));
        assert!(rendered.contains("/health/live"));
    }

    #[test]
    fn duplicate_and_invalid_contracts_are_refused() {
        let conflicting = vec![
            service("a", &[("GET", "/items")]),
            service("b", &[("get", "/items")]),
        ];
        assert!(matches!(
            openapi_document("x", &conflicting),
            Err(HostError::RouteConflict { .. })
        ));
        let health_clash = vec![service("a", &[("GET", "/health/live")])];
        assert!(matches!(
            openapi_document("x", &health_clash),
            Err(HostError::RouteConflict { .. })
        ));
        let bad_method = vec![service("a", &[("FETCH", "/items")])];
        assert!(matches!(
            openapi_document("x", &bad_method),
            Err(HostError::InvalidRouteContract(..))
        ));
        let bad_path = vec![service("a", &[("GET", "/items?x=1")])];
        assert!(matches!(
            openapi_document("x", &bad_path),
            Err(HostError::InvalidRouteContract(..))
        ));
    }
}
