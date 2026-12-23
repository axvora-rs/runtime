//! Application configuration loaded at the composition root.

#[cfg(test)]
use std::collections::BTreeMap;
mod defaults;
mod error;
mod integrity;
mod overlay;
mod parse;
mod types;

pub use error::ConfigurationError;
#[cfg(feature = "ai-config")]
pub(super) use error::resolve_environment;
pub use types::{ApplicationConfig, ServiceEndpointSettings, ServiceSettings};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
