use super::error::ConfigurationError;

pub(super) fn profile_overlay_key_allowed(key: &str) -> bool {
    matches!(key, "services" | "databases" | "remote_services" | "crypto")
        || (cfg!(feature = "ai-config") && key == "ai")
}

pub(super) fn invalid_toml(source: &str, error: &toml::de::Error) -> ConfigurationError {
    let offset = error
        .span()
        .map(|span| span.start.min(source.len()))
        .unwrap_or(0);
    let prefix = &source[..offset];
    ConfigurationError::InvalidToml {
        line: prefix.bytes().filter(|byte| *byte == b'\n').count() + 1,
        column: prefix.rsplit('\n').next().map_or(1, |line| line.len() + 1),
    }
}

pub(super) fn set_environment(
    config: &mut toml::Value,
    environment: &str,
) -> Result<(), ConfigurationError> {
    let root = config
        .as_table_mut()
        .ok_or_else(|| ConfigurationError::InvalidSetting {
            setting: "application".into(),
            reason: "must be a table".into(),
        })?;
    let application = root
        .entry("application")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let application =
        application
            .as_table_mut()
            .ok_or_else(|| ConfigurationError::InvalidSetting {
                setting: "application".into(),
                reason: "must be a table".into(),
            })?;
    application.insert(
        "environment".into(),
        toml::Value::String(environment.to_owned()),
    );
    Ok(())
}

pub(super) fn merge_tables(target: &mut toml::Value, overlay: toml::Value) {
    let (Some(target), Some(overlay)) = (target.as_table_mut(), overlay.as_table()) else {
        *target = overlay;
        return;
    };
    for (key, value) in overlay {
        match target.get_mut(key) {
            Some(existing) if existing.is_table() && value.is_table() => {
                merge_tables(existing, value.clone());
            }
            _ => {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}
