//! Structured logging setup compatible with `tracing-subscriber`.
//!
//! [`init_logging`] installs one process-wide subscriber; [`subscriber`]
//! builds it without installing, which is what tests and embedders use.
//! Formats are JSON (structured, for log pipelines) or compact/prettified
//! human output. Filtering is a default level plus per-target directives, so a
//! noisy dependency can be quieted without hiding the application's own logs.

use std::str::FromStr;

use tracing_subscriber::{
    Layer as _,
    filter::{LevelFilter, Targets},
    fmt::{self, MakeWriter},
    layer::SubscriberExt as _,
};

use crate::ObservabilityError;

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
    match config.format {
        LogFormat::Json => {
            let layer = fmt::layer()
                .with_writer(writer)
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_filter(filter);
            Ok(Box::new(tracing_subscriber::registry().with(layer)))
        }
        LogFormat::Compact => {
            let layer = fmt::layer()
                .with_writer(writer)
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .compact()
                .with_filter(filter);
            Ok(Box::new(tracing_subscriber::registry().with(layer)))
        }
        LogFormat::Pretty => {
            let layer = fmt::layer()
                .with_writer(writer)
                .with_ansi(config.ansi)
                .with_target(config.include_target)
                .pretty()
                .with_filter(filter);
            Ok(Box::new(tracing_subscriber::registry().with(layer)))
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// In-memory writer shared with the test.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Capture {
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
        }
    }

    impl std::io::Write for Capture {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'w> MakeWriter<'w> for Capture {
        type Writer = Self;

        fn make_writer(&'w self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture(config: &LogConfig, emit: impl FnOnce()) -> String {
        let writer = Capture::default();
        let subscriber = subscriber_with_writer(config, writer.clone())
            .unwrap_or_else(|error| panic!("{error}"));
        tracing::subscriber::with_default(subscriber, emit);
        writer.contents()
    }

    #[test]
    fn json_events_carry_level_target_fields_and_span() {
        let output = capture(&LogConfig::new(LogLevel::Info), || {
            let span = tracing::info_span!("request", route = "/orders");
            let _guard = span.enter();
            tracing::info!(order_id = 7, "processing");
        });
        assert!(output.contains("\"level\":\"INFO\""), "{output}");
        assert!(
            output.contains("\"target\":\"axvora_observability::logging::tests\""),
            "{output}"
        );
        assert!(output.contains("\"message\":\"processing\""), "{output}");
        assert!(output.contains("\"order_id\":7"), "{output}");
        assert!(output.contains("\"request\""), "{output}");
        assert!(output.contains("\"route\":\"/orders\""), "{output}");
    }

    #[test]
    fn default_level_filters_lower_events() {
        let output = capture(&LogConfig::new(LogLevel::Info), || {
            tracing::debug!("hidden");
            tracing::info!("visible");
        });
        assert!(!output.contains("hidden"), "{output}");
        assert!(output.contains("visible"), "{output}");
    }

    #[test]
    fn target_directives_override_the_default() {
        let config =
            LogConfig::new(LogLevel::Error).with_directive("axvora_observability", LogLevel::Info);
        let output = capture(&config, || {
            tracing::info!("from axvora");
            tracing::info!(target: "other_crate", "from other");
        });
        assert!(output.contains("from axvora"), "{output}");
        assert!(!output.contains("from other"), "{output}");
    }

    #[test]
    fn compact_format_is_human_readable() {
        let config = LogConfig::new(LogLevel::Info).with_format(LogFormat::Compact);
        let output = capture(&config, || tracing::warn!(retries = 3, "degraded"));
        assert!(output.contains("WARN"), "{output}");
        assert!(output.contains("degraded"), "{output}");
        assert!(output.contains("retries=3"), "{output}");
    }

    #[test]
    fn levels_parse_case_insensitively() {
        assert_eq!("INFO".parse::<LogLevel>(), Ok(LogLevel::Info));
        assert_eq!("warning".parse::<LogLevel>(), Ok(LogLevel::Warn));
        assert!("verbose".parse::<LogLevel>().is_err());
        assert_eq!(LogLevel::Debug.as_filter(), LevelFilter::DEBUG);
    }

    #[test]
    fn global_initialization_happens_at_most_once() {
        let config = LogConfig::new(LogLevel::Error);
        assert!(init_logging(&config).is_ok());
        assert!(init_logging(&config).is_err());
    }
}
