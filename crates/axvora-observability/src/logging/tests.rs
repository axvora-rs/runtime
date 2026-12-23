use super::*;
use std::sync::{Arc, Mutex};

struct MultilineDebug;

impl std::fmt::Debug for MultilineDebug {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("first line\ncontinued secret value")
    }
}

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
    let subscriber =
        subscriber_with_writer(config, writer.clone()).unwrap_or_else(|error| panic!("{error}"));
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
fn dlp_policy_redacts_content_in_every_format() {
    let policy = axvora_core::DlpPolicy::new(
        axvora_core::DlpAction::Redact,
        [axvora_core::DataClass::Email],
        16,
        4096,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    for format in [LogFormat::Json, LogFormat::Compact, LogFormat::Pretty] {
        let config = LogConfig::new(LogLevel::Info)
            .with_format(format)
            .with_dlp(policy.clone());
        let output = capture(&config, || {
            tracing::info!(contact = "alice@example.test", "mail alice@example.test")
        });
        assert!(
            !output.contains("alice@example.test"),
            "{format:?}: {output}"
        );
        assert!(output.contains("REDACTED"), "{format:?}: {output}");
    }
}

#[test]
fn dlp_block_replaces_the_whole_value() {
    let policy = axvora_core::DlpPolicy::new(
        axvora_core::DlpAction::Block,
        [axvora_core::DataClass::Email],
        16,
        4096,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let output = capture(&LogConfig::new(LogLevel::Info).with_dlp(policy), || {
        tracing::info!(contact = "alice@example.test", "kept")
    });
    assert!(!output.contains("alice@example.test"), "{output}");
    assert!(output.contains("[BLOCKED:dlp]"), "{output}");
    assert!(output.contains("kept"), "{output}");
}

#[test]
fn dlp_inspection_errors_block_instead_of_logging_verbatim() {
    // The value exceeds max_input_bytes, so inspect fails; a failed inspection
    // must not fall back to logging the raw value.
    let policy = axvora_core::DlpPolicy::new(
        axvora_core::DlpAction::Report,
        [axvora_core::DataClass::Email],
        16,
        8,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let oversized = "value longer than the input bound";
    let output = capture(&LogConfig::new(LogLevel::Info).with_dlp(policy), || {
        tracing::info!(note = oversized, "kept")
    });
    assert!(!output.contains(oversized), "{output}");
    assert!(output.contains("[BLOCKED:dlp]"), "{output}");
    assert!(output.contains("kept"), "{output}");
}

#[test]
fn json_output_redacts_sensitive_fields() {
    let output = capture(&LogConfig::new(LogLevel::Info), || {
        tracing::info!(
            authorization = "Bearer super-secret-token",
            password = "hunter2",
            access_token = "abc123",
            user = "alice",
            "login"
        );
    });
    assert!(!output.contains("super-secret-token"), "{output}");
    assert!(!output.contains("hunter2"), "{output}");
    assert!(!output.contains("abc123"), "{output}");
    assert!(output.contains("\"[REDACTED]\""), "{output}");
    assert!(output.contains("\"user\":\"alice\""), "{output}");
}

#[test]
fn oversized_json_records_are_bounded_and_fail_closed() {
    let secret = "super-secret".repeat(6_000);
    let output = capture(&LogConfig::new(LogLevel::Info), || {
        tracing::info!(authorization = %secret, "oversized");
    });
    assert!(!output.contains("super-secret"));
    assert!(output.contains("oversized log record redacted"));
}

#[test]
fn compact_output_redacts_sensitive_fields() {
    let config = LogConfig::new(LogLevel::Info).with_format(LogFormat::Compact);
    let output = capture(&config, || {
        tracing::info!(api_key = "sk-live-123", user = "bob", "request");
    });
    assert!(!output.contains("sk-live-123"), "{output}");
    assert!(output.contains("[REDACTED]"), "{output}");
    assert!(output.contains("api_key"), "{output}");
    assert!(output.contains("bob"), "{output}");
}

#[test]
fn custom_sensitive_keys_extend_default_redaction() {
    let config = LogConfig::new(LogLevel::Info).with_sensitive_key("Session-Key");
    let output = capture(&config, || {
        tracing::info!(session_key = "session-secret", user = "alice", "login");
        tracing::info!(authorization = "Bearer builtin", "builtin");
    });
    assert!(!output.contains("session-secret"), "{output}");
    assert!(!output.contains("Bearer builtin"), "{output}");
    assert!(output.contains("\"user\":\"alice\""), "{output}");
    assert!(output.contains("\"[REDACTED]\""), "{output}");

    let compact = LogConfig::new(LogLevel::Info)
        .with_format(LogFormat::Compact)
        .with_sensitive_key("internal_ref");
    let output = capture(&compact, || tracing::info!(internal_ref = "ref-123", "x"));
    assert!(!output.contains("ref-123"), "{output}");
    assert!(output.contains("[REDACTED]"), "{output}");
}

#[test]
fn pretty_output_redacts_sensitive_fields() {
    let config = LogConfig::new(LogLevel::Info).with_format(LogFormat::Pretty);
    let output = capture(&config, || {
        tracing::info!(
            client_secret = "shhh",
            access_token = "token, with: delimiters",
            user = "alice, password: innocuous",
            "handshake"
        );
        tracing::info!(client_secret = "field-only");
        tracing::info!(client_secret = ?MultilineDebug, "multiline");
        tracing::info!(credentials = ?vec!["first-secret", "second-secret"], "vector");
        tracing::info!(user = "visible", "next event");
    });
    assert!(!output.contains("shhh"), "{output}");
    assert!(!output.contains("field-only"), "{output}");
    assert!(!output.contains("token, with: delimiters"), "{output}");
    assert!(!output.contains("continued secret value"), "{output}");
    assert!(!output.contains("first-secret"), "{output}");
    assert!(!output.contains("second-secret"), "{output}");
    assert!(output.contains("alice, password: innocuous"), "{output}");
    assert!(output.contains("visible"), "{output}");
    assert!(output.contains("[REDACTED]"), "{output}");
}

#[test]
fn pretty_output_redacts_custom_sensitive_keys() {
    let config = LogConfig::new(LogLevel::Info)
        .with_format(LogFormat::Pretty)
        .with_sensitive_key("Session-Key");
    let output = capture(&config, || {
        tracing::info!(
            session_key = "pretty-session-secret",
            user = "alice",
            "login"
        );
    });
    assert!(!output.contains("pretty-session-secret"), "{output}");
    assert!(output.contains("[REDACTED]"), "{output}");
}

#[test]
fn pretty_output_uses_ansi_when_enabled() {
    let config = LogConfig::new(LogLevel::Info)
        .with_format(LogFormat::Pretty)
        .with_ansi(true);
    let output = capture(&config, || tracing::info!("colored"));
    assert!(output.contains("\x1b[32mINFO\x1b[0m"), "{output:?}");
    assert!(output.contains("\x1b[1;32m"), "{output:?}");
}

#[test]
fn sensitive_field_names_are_detected() {
    use super::redaction::is_sensitive;
    for name in [
        "authorization",
        "Authorization",
        "x-api-key",
        "x_api_key",
        "set-cookie",
        "client_secret",
        "refresh_token",
        "private_key",
    ] {
        assert!(is_sensitive(name), "`{name}` should be sensitive");
    }
    for name in ["user", "order_id", "route", "status"] {
        assert!(!is_sensitive(name), "`{name}` should not be sensitive");
    }
}

#[test]
fn log_corpus_never_emits_synthetic_secrets() {
    const SECRETS: [&str; 10] = [
        "corpus-auth-secret",
        "corpus-password-secret",
        "corpus-api-key-secret",
        "corpus-client-secret",
        "corpus-refresh-secret",
        "corpus-private-key-secret",
        "corpus-header-key-secret",
        "corpus-cookie-secret",
        "corpus-session-secret",
        "corpus-credentials-secret",
    ];
    for format in [LogFormat::Json, LogFormat::Compact, LogFormat::Pretty] {
        let output = capture(&LogConfig::new(LogLevel::Info).with_format(format), || {
            tracing::info!(
                authorization = SECRETS[0],
                password = SECRETS[1],
                api_key = SECRETS[2],
                client_secret = SECRETS[3],
                refresh_token = SECRETS[4],
                private_key = SECRETS[5],
                "x-api-key" = SECRETS[6],
                "set-cookie" = SECRETS[7],
                session_key = SECRETS[8],
                credentials = SECRETS[9],
                user = "corpus-user",
                "corpus event"
            );
        });
        for secret in SECRETS {
            assert!(
                !output.contains(secret),
                "{format:?} leaked `{secret}`: {output}"
            );
        }
        assert!(output.contains("corpus-user"), "{format:?}: {output}");
        assert!(output.contains("[REDACTED]"), "{format:?}: {output}");
    }
}

#[test]
fn global_initialization_happens_at_most_once() {
    let config = LogConfig::new(LogLevel::Error);
    assert!(init_logging(&config).is_ok());
    assert!(init_logging(&config).is_err());
}
