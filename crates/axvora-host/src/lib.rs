//! Application composition, dependency validation, and service lifecycle management.

#[cfg(feature = "ai-config")]
pub mod ai_config;
mod configuration;
#[cfg(any(feature = "csrf", feature = "session"))]
mod cookies;
#[cfg(feature = "csrf")]
mod csrf;
#[cfg(feature = "health")]
pub mod database_health;
#[cfg(feature = "session")]
mod session;
#[cfg(feature = "csrf")]
pub use csrf::{CsrfConfig, SameSite, csrf_middleware};
#[cfg(feature = "session")]
pub use session::{
    CurrentSession, Session, SessionConfig, SessionManager, SessionSameSite, require_session,
    session_middleware, with_cookie,
};
#[cfg(feature = "oidc")]
pub mod oidc_login;
#[cfg(feature = "security")]
pub mod security;

#[cfg(feature = "ai-config")]
pub use ai_config::{
    AiAgentSettings, AiBudgets, AiMcpSettings, AiMcpTransport, AiMemorySettings, AiModelSettings,
    AiPrivacySettings, AiProviderKind, AiProviderSettings, AiRetrievalSettings, AiRoutingSettings,
    AiSettings,
};
pub use configuration::{
    ApplicationConfig, ConfigurationError, ServiceEndpointSettings, ServiceSettings,
};
#[cfg(feature = "health")]
pub use database_health::DatabaseHealthCheck;
#[cfg(feature = "security")]
pub use security::{
    RequestAuthorizer, RequestContext, RequestInfo, SecurityError, SecurityLayer,
    security_middleware,
};

mod application;
mod builder;
#[cfg(feature = "request-debug")]
mod diagnostics;
mod error;
mod http;
mod http_metrics;
pub mod openapi;
mod running;
mod service_graph;
mod shutdown;

pub use application::Axvora;
#[cfg(feature = "request-debug")]
pub use axvora_observability::{RequestHistory, RequestRecord};
pub use builder::{AxvoraBuilder, HttpService};
pub use error::HostError;
pub use http_metrics::HttpMetrics;
#[cfg(feature = "openapi")]
pub use openapi::OpenApiDocument;
pub use running::RunningAxvora;
pub use service_graph::validate_service_graph;

#[cfg(test)]
mod tests;
