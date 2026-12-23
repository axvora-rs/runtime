use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigurationError {
    #[error("invalid application TOML near line {line}, column {column}")]
    InvalidToml { line: usize, column: usize },
    #[error("invalid setting `{setting}`: {reason}")]
    InvalidSetting { setting: String, reason: String },
    #[error("setting `{setting}` references missing environment variable `{variable}`")]
    MissingEnvironmentVariable { setting: String, variable: String },
    #[error("setting `{setting}` contains an unterminated environment reference")]
    UnterminatedEnvironmentReference { setting: String },
    #[error("configuration profile `{profile}` is not defined")]
    MissingProfile { profile: String },
    /// Security-relevant configuration changed after it was validated.
    ///
    /// The message deliberately carries no field values or digests: the
    /// configuration may include credentials, and an error must not become
    /// an oracle for what was tampered with.
    #[error("security configuration integrity check failed")]
    IntegrityMismatch,
}

pub(crate) fn resolve_environment(
    setting: &str,
    value: &str,
    environment: &BTreeMap<String, String>,
) -> Result<String, ConfigurationError> {
    let mut resolved = String::with_capacity(value.len());
    let mut remaining = value;
    while let Some(start) = remaining.find("${") {
        resolved.push_str(&remaining[..start]);
        let reference = &remaining[start + 2..];
        let Some(end) = reference.find('}') else {
            return Err(ConfigurationError::UnterminatedEnvironmentReference {
                setting: setting.into(),
            });
        };
        let variable = &reference[..end];
        if variable.is_empty()
            || !variable
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(ConfigurationError::InvalidSetting {
                setting: setting.into(),
                reason: "invalid environment variable reference; names may contain only \
                         ASCII letters, digits and underscore"
                    .to_owned(),
            });
        }
        let replacement = environment.get(variable).ok_or_else(|| {
            ConfigurationError::MissingEnvironmentVariable {
                setting: setting.into(),
                variable: variable.into(),
            }
        })?;
        resolved.push_str(replacement);
        remaining = &reference[end + 1..];
    }
    resolved.push_str(remaining);
    Ok(resolved)
}
