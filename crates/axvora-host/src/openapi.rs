//! OpenAPI 3.1 document derived from the host's runtime route inventory.
//!
//! Axum routers do not expose an introspectable route table, so the
//! inventory the host actually composes is its source of truth: every
//! registered service's declared route contracts plus the host health
//! endpoints (`GET` and `HEAD` for `/health/live` and `/health/ready`). The
//! document is deterministic (sorted paths and operations), refuses ambiguous
//! inventories, and marks service operations whose response contract is
//! undeclared as `x-axvora-contract: incomplete` instead of inventing
//! schemas.
//!
//! The OpenAPI document and schemas are generated with `utoipa` when the
//! `openapi` feature is enabled. Route validation is always available.

use std::collections::{BTreeMap, BTreeSet};

use axvora_core::{RouteContract, RouteParamContract, ServiceDescriptor, ServiceId};

use crate::error::HostError;

/// OpenAPI version emitted by this module.
pub const OPENAPI_VERSION: &str = "3.1.0";
/// Service id attributed to host-owned health operations.
pub const HOST_SERVICE_ID: &str = "axvora-host";

const SUPPORTED_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Validates the route inventory (methods, paths, parameter names, and conflicts)
/// including host-owned health routes.
pub(crate) fn validate_route_inventory(descriptors: &[ServiceDescriptor]) -> Result<(), HostError> {
    normalized_entries(descriptors).map(|_| ())
}

#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "openapi"), allow(dead_code))]
struct RouteEntry {
    service: ServiceId,
    method: String,
    path: String,
    route: RouteContract,
    is_health: bool,
}

fn normalized_entries(descriptors: &[ServiceDescriptor]) -> Result<Vec<RouteEntry>, HostError> {
    let host = ServiceId::new(HOST_SERVICE_ID).map_err(|_| {
        HostError::InvalidRouteContract(HOST_SERVICE_ID.to_owned(), "host id".into())
    })?;
    let mut entries: Vec<RouteEntry> = host_health_routes(&host)
        .into_iter()
        .map(|(method, path, route)| RouteEntry {
            service: host.clone(),
            method,
            path,
            route,
            is_health: true,
        })
        .collect();
    entries.extend(normalized_service_entries(descriptors)?);
    sort_and_check_conflicts(&mut entries)?;
    Ok(entries)
}

fn normalized_service_entries(
    descriptors: &[ServiceDescriptor],
) -> Result<Vec<RouteEntry>, HostError> {
    let mut entries = Vec::new();
    for service in descriptors {
        for route in &service.routes {
            let method = route.method.to_ascii_uppercase();
            if !SUPPORTED_METHODS.contains(&method.as_str()) {
                return Err(HostError::InvalidRouteContract(
                    service.id.to_string(),
                    format!("unsupported HTTP method `{}`", route.method),
                ));
            }
            validate_path(service.id.as_str(), &route.path)?;
            let path = normalize_path(&route.path);
            if !valid_path_parameters(&path) {
                return Err(HostError::InvalidRouteContract(
                    service.id.to_string(),
                    format!("invalid route path `{}`", route.path),
                ));
            }
            validate_declared_params(service.id.as_str(), &path, &route.params)?;
            entries.push(RouteEntry {
                service: service.id.clone(),
                method,
                path,
                route: route.clone(),
                is_health: false,
            });
        }
    }
    sort_and_check_conflicts(&mut entries)?;
    Ok(entries)
}

fn sort_and_check_conflicts(entries: &mut [RouteEntry]) -> Result<(), HostError> {
    entries.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.method.cmp(&right.method))
            .then_with(|| left.service.as_str().cmp(right.service.as_str()))
    });

    let mut seen: BTreeMap<(String, String), ServiceId> = BTreeMap::new();
    for entry in entries.iter() {
        let key = (entry.method.clone(), route_conflict_path(&entry.path));
        if let Some(first) = seen.insert(key, entry.service.clone()) {
            return Err(HostError::RouteConflict {
                method: entry.method.to_ascii_lowercase(),
                path: entry.path.clone(),
                first,
                second: entry.service.clone(),
            });
        }
    }
    Ok(())
}

fn host_health_routes(host: &ServiceId) -> Vec<(String, String, RouteContract)> {
    let mut routes = Vec::new();
    for path in ["/health/live", "/health/ready"] {
        for method in ["GET", "HEAD"] {
            let mut route = RouteContract::new(method, path);
            route.operation_id = Some(format!(
                "host_{}_{}",
                method.to_ascii_lowercase(),
                path.trim_start_matches("/health/").replace('/', "_")
            ));
            route.summary = Some(if path.ends_with("live") {
                "Liveness probe".to_owned()
            } else {
                "Readiness probe".to_owned()
            });
            route.description = Some(
                "Host-owned health endpoint derived from the registered health registry. No authentication or service-specific authorization is declared by this OpenAPI document; deployment middleware may still protect it."
                    .to_owned(),
            );
            route.tag = Some(host.to_string());
            route.responses = vec![
                axvora_core::RouteResponseContract {
                    status: "200".to_owned(),
                    description: "Health report.".to_owned(),
                    content_type: Some("text/plain".to_owned()),
                    schema: Some(serde_json::json!({"type": "string"})),
                },
                axvora_core::RouteResponseContract {
                    status: "503".to_owned(),
                    description: "A required component is unavailable or the health report cannot be rendered.".to_owned(),
                    content_type: Some("text/plain".to_owned()),
                    schema: Some(serde_json::json!({"type": "string"})),
                },
            ];
            routes.push((method.to_owned(), path.to_owned(), route));
        }
    }
    routes
}

fn validate_path(service: &str, path: &str) -> Result<(), HostError> {
    if !path.starts_with('/')
        || path.contains(['?', '#'])
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(HostError::InvalidRouteContract(
            service.to_owned(),
            format!("invalid route path `{path}`"),
        ));
    }
    Ok(())
}

fn validate_declared_params(
    service: &str,
    path: &str,
    params: &[RouteParamContract],
) -> Result<(), HostError> {
    let mut seen = BTreeSet::new();
    let path_names = path_param_names(path);
    for param in params {
        let location = param.location.to_ascii_lowercase();
        if !matches!(location.as_str(), "path" | "query" | "header") {
            return Err(HostError::InvalidRouteContract(
                service.to_owned(),
                format!("unsupported parameter location `{}`", param.location),
            ));
        }
        if param.name.is_empty() || !seen.insert((location.clone(), param.name.clone())) {
            return Err(HostError::InvalidRouteContract(
                service.to_owned(),
                format!("invalid or duplicate parameter `{}`", param.name),
            ));
        }
        if location == "path" {
            if !path_names.contains(&param.name) {
                return Err(HostError::InvalidRouteContract(
                    service.to_owned(),
                    format!("path parameter `{}` is not present in `{path}`", param.name),
                ));
            }
            if !param.required {
                return Err(HostError::InvalidRouteContract(
                    service.to_owned(),
                    format!("path parameter `{}` must be required", param.name),
                ));
            }
        }
    }
    for name in path_names {
        if !params
            .iter()
            .any(|param| param.location.eq_ignore_ascii_case("path") && param.name == name)
        {
            // Path params can be derived when undeclared; no error.
            let _ = name;
        }
    }
    Ok(())
}

fn path_param_names(path: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let _ = replace_parameters(path, |raw| {
        let name = raw.strip_prefix('*').unwrap_or(raw).to_owned();
        names.insert(name.clone());
        format!("{{{name}}}")
    });
    names
}

/// Normalizes legacy `:param` segments to OpenAPI `{param}` form.
pub fn normalize_path(path: &str) -> String {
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

#[cfg(feature = "openapi")]
mod generated {
    use super::*;
    use utoipa::openapi::path::{OperationBuilder, ParameterBuilder, ParameterIn};
    use utoipa::openapi::request_body::RequestBodyBuilder;
    use utoipa::openapi::schema::{ObjectBuilder, Schema, SchemaType, Type};
    use utoipa::openapi::{
        ContentBuilder, OpenApiBuilder, PathItem, PathsBuilder, RefOr, ResponseBuilder,
    };

    /// Utoipa-generated OpenAPI document type.
    pub type OpenApiDocument = utoipa::openapi::OpenApi;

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
        declared: Option<&str>,
        taken: &mut BTreeSet<String>,
    ) -> String {
        let base = declared
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "{}_{}_{}",
                    slug(service.as_str()),
                    method.to_ascii_lowercase(),
                    slug(path)
                )
            });
        let mut candidate = base.clone();
        let mut suffix = 2;
        while !taken.insert(candidate.clone()) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        candidate
    }

    /// Builds the OpenAPI document for `descriptors` plus the host health
    /// routes. `title` falls back to `AXVORA API` when blank.
    /// Version defaults to the `axvora-host` crate version.
    pub fn openapi_document(
        title: &str,
        descriptors: &[ServiceDescriptor],
    ) -> Result<OpenApiDocument, HostError> {
        openapi_document_with_version(title, env!("CARGO_PKG_VERSION"), descriptors)
    }

    /// Builds the OpenAPI document using an explicit API version.
    pub fn openapi_document_with_version(
        title: &str,
        version: &str,
        descriptors: &[ServiceDescriptor],
    ) -> Result<OpenApiDocument, HostError> {
        openapi_document_inner(title, version, descriptors, true)
    }

    /// Builds an OpenAPI document from declared service route contracts only.
    ///
    /// Unlike [`openapi_document_with_version`], this omits host-owned health
    /// routes. It is intended for manifest/export workflows that describe the
    /// declared service contract inventory rather than a running host.
    pub fn service_contract_document(
        title: &str,
        version: &str,
        descriptors: &[ServiceDescriptor],
    ) -> Result<OpenApiDocument, HostError> {
        openapi_document_inner(title, version, descriptors, false)
    }

    fn openapi_document_inner(
        title: &str,
        version: &str,
        descriptors: &[ServiceDescriptor],
        include_host_health: bool,
    ) -> Result<OpenApiDocument, HostError> {
        let entries = if include_host_health {
            normalized_entries(descriptors)?
        } else {
            normalized_service_entries(descriptors)?
        };
        let mut operation_ids: BTreeSet<String> = BTreeSet::new();
        let mut paths = PathsBuilder::new();

        // group by path
        let mut by_path: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
        for entry in &entries {
            let openapi_path = replace_parameters(&entry.path, |name| {
                format!("{{{}}}", name.strip_prefix('*').unwrap_or(name))
            });
            by_path.entry(openapi_path).or_default().push(entry);
        }

        for (path, items) in by_path {
            let mut item = PathItem::default();
            for entry in items {
                let operation = build_operation(entry, &path, &mut operation_ids)?;
                match entry.method.as_str() {
                    "GET" => item.get = Some(operation),
                    "POST" => item.post = Some(operation),
                    "PUT" => item.put = Some(operation),
                    "PATCH" => item.patch = Some(operation),
                    "DELETE" => item.delete = Some(operation),
                    "HEAD" => item.head = Some(operation),
                    "OPTIONS" => item.options = Some(operation),
                    _ => {}
                }
            }
            paths = paths.path(path, item);
        }

        let doc = OpenApiBuilder::new()
            .info(
                utoipa::openapi::InfoBuilder::new()
                    .title(if title.trim().is_empty() { "AXVORA API" } else { title })
                    .version(version)
                    .description(Some(
                        "Generated from the AXVORA host route inventory. Operations with undeclared contracts are marked incomplete; do not treat absence of a schema as a documented contract."
                            .to_owned(),
                    ))
                    .build(),
            )
            .paths(paths.build())
            .build();
        Ok(doc)
    }

    fn build_operation(
        entry: &RouteEntry,
        openapi_path: &str,
        taken: &mut BTreeSet<String>,
    ) -> Result<utoipa::openapi::path::Operation, HostError> {
        let mut op = OperationBuilder::new();
        let op_id = unique_operation_id(
            &entry.service,
            &entry.method,
            &entry.path,
            entry.route.operation_id.as_deref(),
            taken,
        );
        op = op.operation_id(Some(op_id));
        let tag = entry
            .route
            .tag
            .clone()
            .unwrap_or_else(|| entry.service.to_string());
        op = op.tag(tag);
        if let Some(summary) = &entry.route.summary {
            op = op.summary(Some(summary.clone()));
        }
        if let Some(description) = &entry.route.description {
            op = op.description(Some(description.clone()));
        }

        // parameters
        let mut params = declared_or_derived_params(openapi_path, &entry.route.params);
        // stable order
        params.sort_by(|a, b| {
            a.location
                .cmp(&b.location)
                .then_with(|| a.name.cmp(&b.name))
        });
        for p in params {
            let location = match p.location.to_ascii_lowercase().as_str() {
                "path" => ParameterIn::Path,
                "query" => ParameterIn::Query,
                "header" => ParameterIn::Header,
                _ => ParameterIn::Query,
            };
            let required = p.required || p.location.eq_ignore_ascii_case("path");
            let mut pb = ParameterBuilder::new()
                .name(p.name)
                .parameter_in(location)
                .required(if required {
                    utoipa::openapi::Required::True
                } else {
                    utoipa::openapi::Required::False
                });
            if let Some(desc) = p.description {
                pb = pb.description(Some(desc));
            }
            let schema = p.schema.map(json_schema_to_utoipa).unwrap_or_else(|| {
                RefOr::T(Schema::Object(
                    ObjectBuilder::new()
                        .schema_type(SchemaType::Type(Type::String))
                        .build(),
                ))
            });
            pb = pb.schema(Some(schema));
            op = op.parameter(pb.build());
        }

        // request body
        if let Some(body) = &entry.route.request_body {
            let content_type = body.content_type.as_deref().unwrap_or("application/json");
            let mut content = ContentBuilder::new();
            if let Some(schema) = &body.schema {
                content = content.schema(Some(json_schema_to_utoipa(schema.clone())));
            }
            let mut rb = RequestBodyBuilder::new().required(Some(if body.required {
                utoipa::openapi::Required::True
            } else {
                utoipa::openapi::Required::False
            }));
            if let Some(desc) = &body.description {
                rb = rb.description(Some(desc.clone()));
            }
            rb = rb.content(content_type, content.build());
            op = op.request_body(Some(rb.build()));
        }

        // responses
        let mut responses = utoipa::openapi::ResponsesBuilder::new();
        if entry.route.responses.is_empty() {
            let (status, description, contract) = if entry.is_health {
                ("200", "Health report.".to_owned(), "host-health-v1")
            } else {
                (
                    "default",
                    "Response contract is not declared in the service route contract.".to_owned(),
                    "incomplete",
                )
            };
            responses = responses.response(
                status,
                ResponseBuilder::new().description(description).build(),
            );
            op = op.responses(responses.build());
            let mut operation = op.build();
            add_contract_extension(&mut operation, contract);
            return Ok(operation);
        }

        for response in &entry.route.responses {
            let mut rb = ResponseBuilder::new().description(&response.description);
            if let (Some(ct), Some(schema)) = (&response.content_type, &response.schema) {
                let content = ContentBuilder::new()
                    .schema(Some(json_schema_to_utoipa(schema.clone())))
                    .build();
                rb = rb.content(ct, content);
            } else if let Some(schema) = &response.schema {
                let content = ContentBuilder::new()
                    .schema(Some(json_schema_to_utoipa(schema.clone())))
                    .build();
                rb = rb.content("application/json", content);
            }
            responses = responses.response(response.status.clone(), rb.build());
        }
        op = op.responses(responses.build());
        let mut operation = op.build();
        let contract = contract_kind(&entry.route, entry.is_health);
        add_contract_extension(&mut operation, contract);
        Ok(operation)
    }

    fn contract_kind(route: &RouteContract, is_health: bool) -> &str {
        if is_health {
            return "host-health-v1";
        }
        if let Some(contract) = &route.contract {
            return contract.as_str();
        }
        if route.responses.is_empty() {
            return "incomplete";
        }
        "declared"
    }

    fn add_contract_extension(operation: &mut utoipa::openapi::path::Operation, value: &str) {
        operation.extensions = Some({
            let mut map = operation.extensions.take().unwrap_or_default();
            map.insert(
                "x-axvora-contract".to_owned(),
                serde_json::Value::String(value.to_owned()),
            );
            map
        });
    }

    fn declared_or_derived_params(
        openapi_path: &str,
        declared: &[RouteParamContract],
    ) -> Vec<RouteParamContract> {
        let mut out = declared.to_vec();
        let mut seen: BTreeSet<(String, String)> = out
            .iter()
            .map(|p| (p.location.to_ascii_lowercase(), p.name.clone()))
            .collect();
        let _ = replace_parameters(openapi_path, |raw| {
            let name = raw.strip_prefix('*').unwrap_or(raw).to_owned();
            if seen.insert(("path".to_owned(), name.clone())) {
                out.push(RouteParamContract {
                    name: name.clone(),
                    location: "path".to_owned(),
                    required: true,
                    description: None,
                    schema: Some(serde_json::json!({"type":"string"})),
                });
            }
            format!("{{{name}}}")
        });
        out
    }

    fn json_schema_to_utoipa(value: serde_json::Value) -> RefOr<Schema> {
        // Utoipa schema types are serde-deserializable; fall back to a generic object.
        serde_json::from_value::<RefOr<Schema>>(value)
            .unwrap_or_else(|_| RefOr::T(Schema::Object(ObjectBuilder::new().build())))
    }

    /// Returns route contracts for the `named-resource-v1` convention for `name`.
    ///
    /// Schemas are produced via utoipa schema builders (no hand-written OpenAPI JSON).
    pub fn named_resource_v1_routes(name: &str) -> Result<Vec<RouteContract>, HostError> {
        let service = ServiceId::new(name)
            .map_err(|e| HostError::InvalidRouteContract(name.to_owned(), e.to_string()))?;
        let base = format!("/{service}");
        let item = format!("{base}/{{id}}");

        let int_schema = || {
            serde_json::to_value(Schema::Object(
                ObjectBuilder::new()
                    .schema_type(SchemaType::Type(Type::Integer))
                    .build(),
            ))
            .unwrap_or_else(|_| serde_json::json!({"type":"integer"}))
        };
        let _str_schema = || {
            serde_json::to_value(Schema::Object(
                ObjectBuilder::new()
                    .schema_type(SchemaType::Type(Type::String))
                    .build(),
            ))
            .unwrap_or_else(|_| serde_json::json!({"type":"string"}))
        };
        let record_schema = || {
            let obj = ObjectBuilder::new()
                .schema_type(SchemaType::Type(Type::Object))
                .required("id")
                .required("name")
                .property(
                    "id",
                    RefOr::T(Schema::Object(
                        ObjectBuilder::new()
                            .schema_type(SchemaType::Type(Type::Integer))
                            .build(),
                    )),
                )
                .property(
                    "name",
                    RefOr::T(Schema::Object(
                        ObjectBuilder::new()
                            .schema_type(SchemaType::Type(Type::String))
                            .build(),
                    )),
                )
                .build();
            serde_json::to_value(Schema::Object(obj))
                .unwrap_or_else(|_| serde_json::json!({"type":"object"}))
        };
        let input_schema = || {
            let obj = ObjectBuilder::new()
                .schema_type(SchemaType::Type(Type::Object))
                .required("name")
                .property(
                    "name",
                    RefOr::T(Schema::Object(
                        ObjectBuilder::new()
                            .schema_type(SchemaType::Type(Type::String))
                            .build(),
                    )),
                )
                .build();
            serde_json::to_value(Schema::Object(obj))
                .unwrap_or_else(|_| serde_json::json!({"type":"object"}))
        };
        let list_schema = || {
            let arr = utoipa::openapi::schema::ArrayBuilder::new()
                .items(RefOr::T(
                    serde_json::from_value::<Schema>(record_schema())
                        .unwrap_or_else(|_| Schema::Object(ObjectBuilder::new().build())),
                ))
                .build();
            serde_json::to_value(Schema::Array(arr))
                .unwrap_or_else(|_| serde_json::json!({"type":"array"}))
        };

        let id_param = RouteParamContract {
            name: "id".to_owned(),
            location: "path".to_owned(),
            required: true,
            description: Some("Resource identifier".to_owned()),
            schema: Some(int_schema()),
        };
        let err_400 = axvora_core::RouteResponseContract {
            status: "400".to_owned(),
            description: "Invalid identifier or request body.".to_owned(),
            content_type: None,
            schema: None,
        };
        let err_404 = axvora_core::RouteResponseContract {
            status: "404".to_owned(),
            description: "Record not found.".to_owned(),
            content_type: None,
            schema: None,
        };
        let err_422 = axvora_core::RouteResponseContract {
            status: "422".to_owned(),
            description: "Invalid name.".to_owned(),
            content_type: None,
            schema: None,
        };
        let err_500 = axvora_core::RouteResponseContract {
            status: "500".to_owned(),
            description: "Internal error.".to_owned(),
            content_type: None,
            schema: None,
        };

        let mk = |method: &str,
                  path: String,
                  op: &str,
                  summary: &str,
                  params: Vec<RouteParamContract>,
                  request_body: Option<axvora_core::RouteBodyContract>,
                  responses: Vec<axvora_core::RouteResponseContract>| {
            RouteContract {
                method: method.to_owned(),
                path,
                operation_id: Some(format!("{service}_{op}")),
                summary: Some(summary.to_owned()),
                description: None,
                tag: Some(service.to_string()),
                contract: Some("named-resource-v1".to_owned()),
                params,
                request_body,
                responses,
            }
        };

        Ok(vec![
            mk(
                "GET",
                base.clone(),
                "list",
                "List resources",
                vec![],
                None,
                vec![
                    axvora_core::RouteResponseContract {
                        status: "200".to_owned(),
                        description: "Resource list.".to_owned(),
                        content_type: Some("application/json".to_owned()),
                        schema: Some(list_schema()),
                    },
                    err_500.clone(),
                ],
            ),
            mk(
                "POST",
                base.clone(),
                "create",
                "Create resource",
                vec![],
                Some(axvora_core::RouteBodyContract {
                    required: true,
                    description: Some("Resource input".to_owned()),
                    content_type: Some("application/json".to_owned()),
                    schema: Some(input_schema()),
                }),
                vec![
                    axvora_core::RouteResponseContract {
                        status: "201".to_owned(),
                        description: "Created resource.".to_owned(),
                        content_type: Some("application/json".to_owned()),
                        schema: Some(record_schema()),
                    },
                    err_400.clone(),
                    err_422.clone(),
                    err_500.clone(),
                ],
            ),
            mk(
                "GET",
                item.clone(),
                "read",
                "Read resource",
                vec![id_param.clone()],
                None,
                vec![
                    axvora_core::RouteResponseContract {
                        status: "200".to_owned(),
                        description: "Resource.".to_owned(),
                        content_type: Some("application/json".to_owned()),
                        schema: Some(record_schema()),
                    },
                    err_400.clone(),
                    err_404.clone(),
                    err_500.clone(),
                ],
            ),
            mk(
                "PUT",
                item.clone(),
                "update",
                "Update resource",
                vec![id_param.clone()],
                Some(axvora_core::RouteBodyContract {
                    required: true,
                    description: Some("Resource input".to_owned()),
                    content_type: Some("application/json".to_owned()),
                    schema: Some(input_schema()),
                }),
                vec![
                    axvora_core::RouteResponseContract {
                        status: "200".to_owned(),
                        description: "Updated resource.".to_owned(),
                        content_type: Some("application/json".to_owned()),
                        schema: Some(record_schema()),
                    },
                    err_400.clone(),
                    err_404.clone(),
                    err_422.clone(),
                    err_500.clone(),
                ],
            ),
            mk(
                "DELETE",
                item,
                "delete",
                "Delete resource",
                vec![id_param],
                None,
                vec![
                    axvora_core::RouteResponseContract {
                        status: "204".to_owned(),
                        description: "Deleted.".to_owned(),
                        content_type: None,
                        schema: None,
                    },
                    err_400,
                    err_404,
                    err_500,
                ],
            ),
        ])
    }

    /// Enriches descriptors that declare `named-resource-v1` by replacing plain
    /// route contracts with fully declared operation contracts. The `names` set
    /// contains service ids that declared the named-resource-v1 workbench contract.
    ///
    /// Returns an error when a declared named resource does not expose the
    /// expected five-route surface for its service path.
    pub fn apply_named_resource_contracts(
        descriptors: &mut [ServiceDescriptor],
        names: &BTreeSet<String>,
    ) -> Result<(), HostError> {
        for descriptor in descriptors {
            if !names.contains(descriptor.id.as_str()) {
                continue;
            }
            let expected = named_resource_v1_routes(descriptor.id.as_str())?;
            let mut actual = descriptor
                .routes
                .iter()
                .map(|route| {
                    (
                        route.method.to_ascii_uppercase(),
                        normalize_path(&route.path),
                    )
                })
                .collect::<Vec<_>>();
            actual.sort();
            let mut wanted = expected
                .iter()
                .map(|route| (route.method.to_ascii_uppercase(), route.path.clone()))
                .collect::<Vec<_>>();
            wanted.sort();
            if actual != wanted {
                return Err(HostError::InvalidRouteContract(
                    descriptor.id.to_string(),
                    "named-resource-v1 requires GET/POST /<service> and GET/PUT/DELETE /<service>/{id}".to_owned(),
                ));
            }
            descriptor.routes = expected;
        }
        Ok(())
    }
}

#[cfg(feature = "openapi")]
pub use generated::{
    OpenApiDocument, apply_named_resource_contracts, named_resource_v1_routes, openapi_document,
    openapi_document_with_version, service_contract_document,
};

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
            .map(|(method, path)| RouteContract::new(*method, *path))
            .collect();
        descriptor
    }

    #[test]
    fn validates_conflicts_and_invalid_contracts_without_openapi_feature() {
        let conflicting = vec![
            service("a", &[("GET", "/items")]),
            service("b", &[("get", "/items")]),
        ];
        assert!(matches!(
            validate_route_inventory(&conflicting),
            Err(HostError::RouteConflict { .. })
        ));
        let health_clash = vec![service("a", &[("GET", "/health/live")])];
        assert!(matches!(
            validate_route_inventory(&health_clash),
            Err(HostError::RouteConflict { .. })
        ));
        let bad_method = vec![service("a", &[("FETCH", "/items")])];
        assert!(matches!(
            validate_route_inventory(&bad_method),
            Err(HostError::InvalidRouteContract(..))
        ));
        let bad_path = vec![service("a", &[("GET", "/items?x=1")])];
        assert!(matches!(
            validate_route_inventory(&bad_path),
            Err(HostError::InvalidRouteContract(..))
        ));
    }

    #[test]
    fn normalizes_legacy_param_segments() {
        assert_eq!(normalize_path("/a/:id/:name"), "/a/{id}/{name}");
    }

    #[cfg(feature = "openapi")]
    mod with_openapi {
        use super::*;

        #[test]
        fn generates_deterministic_document_with_health_and_params() {
            let descriptors = vec![
                service(
                    "invoices",
                    &[("GET", "/invoices/{id}"), ("POST", "/invoices")],
                ),
                service("accounts", &[("DELETE", "/accounts/:name")]),
            ];
            let doc = openapi_document("Billing", &descriptors).unwrap_or_else(|e| panic!("{e}"));
            let again = openapi_document("Billing", &descriptors).unwrap_or_else(|e| panic!("{e}"));
            let a = serde_json::to_value(&doc).unwrap_or_else(|e| panic!("{e}"));
            let b = serde_json::to_value(&again).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(a, b);
            assert_eq!(a["info"]["title"], "Billing");
            assert_eq!(a["openapi"], "3.1.0");

            let get_invoice = &a["paths"]["/invoices/{id}"]["get"];
            assert_eq!(get_invoice["x-axvora-contract"], "incomplete");
            assert_eq!(get_invoice["tags"][0], "invoices");
            assert_eq!(get_invoice["parameters"][0]["name"], "id");
            assert_eq!(get_invoice["parameters"][0]["in"], "path");
            assert_eq!(get_invoice["parameters"][0]["required"], true);

            let delete_account = &a["paths"]["/accounts/{name}"]["delete"];
            assert_eq!(delete_account["parameters"][0]["name"], "name");

            for probe in ["/health/live", "/health/ready"] {
                let get = &a["paths"][probe]["get"];
                let head = &a["paths"][probe]["head"];
                assert_eq!(get["x-axvora-contract"], "host-health-v1");
                assert_eq!(head["x-axvora-contract"], "host-health-v1");
                assert!(get["responses"]["200"].is_object());
                assert!(get["responses"]["503"].is_object());
                // no security claim
                assert!(get.get("security").is_none());
            }
        }

        #[test]
        fn blank_title_falls_back_and_version_is_explicit() {
            let doc =
                openapi_document_with_version(" ", "9.9.9", &[]).unwrap_or_else(|e| panic!("{e}"));
            let v = serde_json::to_value(&doc).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(v["info"]["title"], "AXVORA API");
            assert_eq!(v["info"]["version"], "9.9.9");
        }

        #[test]
        fn named_resource_v1_generates_schemas_and_responses() {
            let mut descriptor = service(
                "contacts",
                &[
                    ("GET", "/contacts"),
                    ("POST", "/contacts"),
                    ("GET", "/contacts/{id}"),
                    ("PUT", "/contacts/{id}"),
                    ("DELETE", "/contacts/{id}"),
                ],
            );
            let mut names = BTreeSet::new();
            names.insert("contacts".to_owned());
            apply_named_resource_contracts(std::slice::from_mut(&mut descriptor), &names)
                .unwrap_or_else(|e| panic!("{e}"));
            let doc = openapi_document("App", &[descriptor]).unwrap_or_else(|e| panic!("{e}"));
            let v = serde_json::to_value(&doc).unwrap_or_else(|e| panic!("{e}"));

            let post = &v["paths"]["/contacts"]["post"];
            assert_eq!(post["x-axvora-contract"], "named-resource-v1");
            assert_eq!(post["requestBody"]["required"], true);
            let req_schema = &post["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(req_schema["properties"]["name"]["type"], "string");
            let created = &post["responses"]["201"]["content"]["application/json"]["schema"];
            assert_eq!(created["properties"]["id"]["type"], "integer");

            let get = &v["paths"]["/contacts/{id}"]["get"];
            assert_eq!(get["parameters"][0]["name"], "id");
            assert_eq!(get["parameters"][0]["schema"]["type"], "integer");
            assert!(get["responses"]["404"].is_object());
            let del = &v["paths"]["/contacts/{id}"]["delete"];
            assert!(del["responses"]["204"].is_object());
        }

        #[test]
        fn service_contract_document_omits_host_health_routes() {
            let descriptors = vec![service("items", &[("GET", "/items")])];
            let doc = service_contract_document("App", "1.2.3", &descriptors)
                .unwrap_or_else(|e| panic!("{e}"));
            let v = serde_json::to_value(&doc).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(v["info"]["version"], "1.2.3");
            assert!(v["paths"]["/items"]["get"].is_object());
            assert!(v["paths"].get("/health/live").is_none());
            assert!(v["paths"].get("/health/ready").is_none());
        }

        #[test]
        fn named_resource_v1_rejects_shape_mismatch() {
            let mut descriptor = service(
                "contacts",
                &[
                    ("GET", "/contacts"),
                    ("POST", "/contacts"),
                    ("GET", "/contacts/{id}"),
                    ("PUT", "/contacts/{id}"),
                    ("DELETE", "/contacts/{name}"),
                ],
            );
            let mut names = BTreeSet::new();
            names.insert("contacts".to_owned());
            let result =
                apply_named_resource_contracts(std::slice::from_mut(&mut descriptor), &names);
            assert!(matches!(result, Err(HostError::InvalidRouteContract(..))));
        }
    }
}
