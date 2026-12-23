//! Structured logging setup compatible with `tracing-subscriber`.
//!
//! [`init_logging`] installs one process-wide subscriber; [`subscriber`]
//! builds it without installing, which is what tests and embedders use.
//! Formats are JSON (structured, for log pipelines) or compact/prettified
//! human output. Filtering is a default level plus per-target directives, so a
//! noisy dependency can be quieted without hiding the application's own logs.

use std::str::FromStr;
use std::sync::Arc;

use tracing_subscriber::{
    Layer as _,
    filter::{LevelFilter, Targets},
    fmt::{self, MakeWriter},
    layer::SubscriberExt as _,
};

use crate::ObservabilityError;

use pretty::RedactedPretty;

/// Severity understood by the logging setup.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl FromStr for LogLevel {
    type Err = ObservabilityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(ObservabilityError::Logging(format!(
                "unknown log level `{other}`"
            ))),
        }
    }
}

impl LogLevel {
    fn as_tracing(self) -> tracing::Level {
        match self {
            Self::Trace => tracing::Level::TRACE,
            Self::Debug => tracing::Level::DEBUG,
            Self::Info => tracing::Level::INFO,
            Self::Warn => tracing::Level::WARN,
            Self::Error => tracing::Level::ERROR,
        }
    }

    fn as_filter(self) -> LevelFilter {
        LevelFilter::from_level(self.as_tracing())
    }
}

/// Output format.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LogFormat {
    /// One JSON object per event, suitable for log aggregation.
    #[default]
    Json,
    /// Single-line human-readable output.
    Compact,
    /// Multi-line human-readable output.
    Pretty,
}

/// Logging configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    /// ANSI colors. Disable for log files and containers.
    pub ansi: bool,
    /// Include the emitting module target.
    pub include_target: bool,
    /// Per-target overrides such as `axvora_db` at `debug`.
    pub directives: Vec<(String, LogLevel)>,
    /// Additional field-name fragments whose values are redacted on top of the
    /// built-in credential list.
    ///
    /// Fragments are normalized like the built-in list, so `Session-Key`,
    /// `session_key`, and `sessionKey` all match the same fields.
    pub sensitive_keys: Vec<String>,
    /// Optional content scanning for personal or secret data in field values.
    /// Field-name redaction remains active independently.
    pub dlp: Option<axvora_core::DlpPolicy>,
}

impl LogConfig {
    /// Configuration at `INFO` with JSON output and no ANSI colors.
    pub fn new(level: LogLevel) -> Self {
        Self {
            level,
            format: LogFormat::Json,
            ansi: false,
            include_target: true,
            directives: Vec::new(),
            sensitive_keys: Vec::new(),
            dlp: None,
        }
    }

    pub fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    pub fn with_ansi(mut self, ansi: bool) -> Self {
        self.ansi = ansi;
        self
    }

    /// Overrides the level for one target (a crate or module path).
    pub fn with_directive(mut self, target: impl Into<String>, level: LogLevel) -> Self {
        self.directives.push((target.into(), level));
        self
    }

    /// Adds a field-name fragment to redact in addition to the built-in list.
    ///
    /// Empty fragments are ignored. The built-in list is always active, so
    /// adding keys can only widen redaction, never weaken it.
    pub fn with_sensitive_key(mut self, fragment: impl Into<String>) -> Self {
        let fragment = redaction::normalize_fragment(&fragment.into());
        if !fragment.is_empty() {
            self.sensitive_keys.push(fragment);
        }
        self
    }

    /// Enables content-based DLP for logged field values. The policy decides
    /// whether matching values are reported, redacted, or replaced entirely.
    pub fn with_dlp(mut self, policy: axvora_core::DlpPolicy) -> Self {
        self.dlp = Some(policy);
        self
    }

    fn targets(&self) -> Targets {
        Targets::new()
            .with_default(self.level.as_filter())
            .with_targets(
                self.directives
                    .iter()
                    .map(|(target, level)| (target.as_str(), level.as_filter())),
            )
    }
}

/// Builds a subscriber writing to `writer` without installing it.
pub fn subscriber_with_writer<W>(
    config: &LogConfig,
    writer: W,
) -> Result<Box<dyn tracing::Subscriber + Send + Sync>, ObservabilityError>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let filter = config.targets();
    let sensitive: Arc<[String]> = config
        .sensitive_keys
        .iter()
        .map(|key| redaction::normalize_fragment(key))
        .filter(|key| !key.is_empty())
        .collect::<Vec<_>>()
        .into();
    let dlp = config.dlp.clone().map(Arc::new);
    let registry = tracing_subscriber::registry();
    #[cfg(feature = "request-debug")]
    let registry = registry.with(crate::request::QueryLayer.with_filter(
        tracing_subscriber::filter::filter_fn(crate::request::relevant),
    ));
    match config.format {
        LogFormat::Json => {
            let layer = fmt::layer()
                .with_writer(redaction::RedactingMakeWriter::json(
                    writer,
                    Arc::clone(&sensitive),
                    dlp.clone(),
                ))
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_filter(filter);
            Ok(Box::new(registry.with(layer)))
        }
        LogFormat::Compact => {
            let layer = fmt::layer()
                .with_writer(writer)
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .compact()
                .fmt_fields(redaction::Redacting::new(
                    fmt::format::DefaultFields::new(),
                    Arc::clone(&sensitive),
                    dlp.clone(),
                ))
                .with_filter(filter);
            Ok(Box::new(registry.with(layer)))
        }
        LogFormat::Pretty => {
            let layer = fmt::layer()
                .with_writer(writer)
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .pretty()
                .event_format(RedactedPretty {
                    include_target: config.include_target,
                })
                .fmt_fields(redaction::Redacting::new(
                    fmt::format::PrettyFields::new(),
                    sensitive,
                    dlp,
                ))
                .with_filter(filter);
            Ok(Box::new(registry.with(layer)))
        }
    }
}

mod pretty;
mod redaction;

#[cfg(test)]
#[path = "logging/tests.rs"]
mod tests;

/// Builds a subscriber writing to standard error.
pub fn subscriber(
    config: &LogConfig,
) -> Result<Box<dyn tracing::Subscriber + Send + Sync>, ObservabilityError> {
    subscriber_with_writer(config, std::io::stderr)
}

/// Installs the process-wide subscriber.
///
/// Returns an error when a subscriber is already installed, so a second
/// initialization is visible instead of silently ignored.
pub fn init_logging(config: &LogConfig) -> Result<(), ObservabilityError> {
    tracing::subscriber::set_global_default(subscriber(config)?)
        .map_err(|error| ObservabilityError::Logging(error.to_string()))
}
