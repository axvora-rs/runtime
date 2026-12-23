use super::*;

#[test]
fn resolves_database_secrets_without_exposing_them_in_errors() {
    let environment = BTreeMap::from([("USERS_DB_URL".into(), "sqlite::memory:".into())]);
    let config = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[databases.users]\nurl = '${USERS_DB_URL}'\n",
        &environment,
    )
    .unwrap_or_else(|error| panic!("valid application configuration: {error}"));

    assert_eq!(config.name, "shop");
    assert_eq!(config.environment, "development");
    assert_eq!(config.databases.len(), 1);
}

#[test]
fn reports_the_setting_and_missing_environment_variable() {
    let result = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[databases.users]\nurl = '${USERS_DB_URL}'\n",
        &BTreeMap::new(),
    );
    let Err(error) = result else {
        panic!("missing variables must fail early");
    };

    assert_eq!(
        error.to_string(),
        "setting `databases.users.url` references missing environment variable `USERS_DB_URL`"
    );
}

#[test]
fn invalid_environment_reference_does_not_echo_its_content() {
    let result = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[databases.users]\nurl = 'postgres://user:${sk-live-SECRET}@db/app'\n",
        &BTreeMap::new(),
    );
    let Err(error) = result else {
        panic!("invalid references must fail closed");
    };

    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("sk-live-SECRET"), "{rendered}");
    assert!(rendered.contains("invalid environment variable reference"));
}

#[test]
fn resolves_remote_service_urls_and_tokens_without_debug_leaks() {
    let environment = BTreeMap::from([
        (
            "ORDERS_SERVICE_URL".into(),
            "https://orders.internal/".into(),
        ),
        ("ORDERS_SERVICE_TOKEN".into(), "secret-orders-token".into()),
    ]);
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = '${ORDERS_SERVICE_URL}'\ntoken = '${ORDERS_SERVICE_TOKEN}'\nmax_in_flight = 12\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid remote service settings: {error}"));
    let id = axvora_core::ServiceId::new("orders")
        .unwrap_or_else(|error| panic!("valid service id: {error}"));
    let settings = &config.remote_services[&id];
    assert_eq!(settings.url, "https://orders.internal/");
    assert_eq!(settings.bearer_token(), "secret-orders-token");
    assert_eq!(settings.timeout_seconds, 10);
    assert_eq!(settings.max_in_flight, 12);
    assert!(!format!("{settings:?}").contains("secret-orders-token"));
    assert!(format!("{settings:?}").contains("[redacted]"));
}

#[test]
fn remote_service_profiles_deep_merge_endpoint_settings() {
    let environment =
        BTreeMap::from([("ORDERS_SERVICE_TOKEN".into(), "secret-orders-token".into())]);
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\nenvironment = 'production'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = '${ORDERS_SERVICE_TOKEN}'\nmax_in_flight = 8\n[profiles.production.remote_services.orders]\nmax_in_flight = 24\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid remote service profile: {error}"));
    let id = axvora_core::ServiceId::new("orders")
        .unwrap_or_else(|error| panic!("valid service id: {error}"));
    assert_eq!(config.remote_services[&id].max_in_flight, 24);
    assert_eq!(
        config.remote_services[&id].bearer_token(),
        "secret-orders-token"
    );
}

#[test]
fn remote_service_settings_reject_zero_resource_budgets() {
    let result = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = 'token'\nmax_response_bytes = 0\n",
        &BTreeMap::new(),
    );
    assert!(matches!(
        result,
        Err(ConfigurationError::InvalidSetting { setting, .. }) if setting == "remote_services.orders"
    ));
}

#[test]
fn defaults_services_to_enabled_and_rejects_unknown_service_fields() {
    let config = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[services.users]\n",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("valid service configuration: {error}"));
    assert!(config.services["users"].enabled);

    let error = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[services.users]\nenabeld = false\n",
        &BTreeMap::new(),
    );
    assert!(error.is_err());
}

#[test]
fn applies_selected_profile_as_a_deep_overlay() {
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\nenvironment = 'production'\n[services.orders]\ndatabases = ['orders']\n[databases.orders]\nurl = 'sqlite::memory:'\nmax_connections = 5\n[profiles.production.services.orders]\nenabled = false\n[profiles.production.databases.orders]\nmax_connections = 20\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid production profile: {error}"));

    assert_eq!(config.environment, "production");
    assert!(!config.services["orders"].enabled);
    assert_eq!(config.services["orders"].databases, ["orders"]);
    assert_eq!(config.databases[0].max_connections, 20);
}

#[test]
fn explicit_profile_overrides_environment_and_unknown_profiles_fail() {
    let source = "[application]\nname = 'shop'\nenvironment = 'production'\n[services.api]\nenabled = true\n[profiles.production.services.api]\nenabled = false\n[profiles.development.services.api]\nenabled = true\n";
    let config = ApplicationConfig::parse_with_environment_and_profile(
        source,
        &BTreeMap::new(),
        Some("development"),
    )
    .unwrap_or_else(|error| panic!("valid profile override: {error}"));
    assert_eq!(config.environment, "development");
    assert!(config.services["api"].enabled);

    assert!(matches!(
        ApplicationConfig::parse_with_environment_and_profile(
            source,
            &BTreeMap::new(),
            Some("staging")
        ),
        Err(ConfigurationError::MissingProfile { profile }) if profile == "staging"
    ));
}

#[test]
fn validates_unknown_fields_in_unselected_profiles() {
    let error = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[profiles.production.services.api]\nenabeld = false\n",
        &BTreeMap::new(),
    );
    assert!(matches!(
        error,
        Err(ConfigurationError::InvalidSetting { setting, .. })
            if setting == "profiles.production"
    ));
}

#[test]
fn validates_service_database_references_and_redacts_parse_errors() {
    let valid = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[services.orders]\ndatabases = ['orders']\n[databases.orders]\nurl = 'sqlite::memory:'\n",
        &BTreeMap::new(),
    );
    assert!(valid.is_ok());

    let missing = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'shop'\n[services.orders]\ndatabases = ['missing']\n",
        &BTreeMap::new(),
    );
    assert!(matches!(
        missing,
        Err(ConfigurationError::InvalidSetting { setting, .. })
            if setting == "services.orders.databases"
    ));

    let secret = "postgres://user:db-secret@example.test/orders";
    let malformed = format!(
        "[application]\nname = 'shop'\n[databases.orders]\nurl = '{secret}'\nmax_connections = '{secret}'\n"
    );
    let error = match ApplicationConfig::parse_with_environment(&malformed, &BTreeMap::new()) {
        Err(error) => error,
        Ok(_) => panic!("wrong config types should fail"),
    };
    assert!(!error.to_string().contains(secret));
}

#[cfg(feature = "crypto")]
#[test]
fn loads_versioned_crypto_policy_and_rejects_expired_exceptions() {
    let valid = "[application]\nname = 'shop'\n[crypto]\nversion = 'v1'\nprofile = 'standard'\nexceptions = []\n[crypto.transport]\nminimum_version = 'tls13'\nallowed_key_exchange_groups = ['X25519']\nrequire_hybrid_key_exchange = false\nallow_session_resumption = true\nallow_early_data = false\n[crypto.authentication]\nrequire_peer_certificate = false\naccepted_trust_domains = []\n[crypto.signatures]\nallowed_algorithms = ['EdDSA']\ndeprecated_after_unix_seconds = {}\n[crypto.storage]\nallowed_algorithms = ['AES-256-GCM']\ndeprecated_after_unix_seconds = {}\n";
    let config = ApplicationConfig::parse_with_environment(valid, &BTreeMap::new())
        .unwrap_or_else(|error| panic!("valid crypto configuration: {error}"));
    assert!(config.crypto.is_some());

    let expired = valid.replace(
            "exceptions = []",
            "exceptions = [{ id = 'legacy', owner = 'security', rationale = 'migration', expires_at_unix_seconds = 1 }]",
        );
    assert!(matches!(
        ApplicationConfig::parse_with_environment(&expired, &BTreeMap::new()),
        Err(ConfigurationError::InvalidSetting { setting, .. }) if setting == "crypto"
    ));
}

fn security_config(token: &str, url: &str) -> ApplicationConfig {
    let environment = BTreeMap::from([("ORDERS_TOKEN".into(), token.into())]);
    ApplicationConfig::parse_with_environment(
        &format!(
            "[application]\nname = 'shop'\n[services.orders]\ndatabases = ['orders-db']\n[databases.orders-db]\nurl = 'sqlite::memory:'\ntls_mode = 'verify_identity'\n[remote_services.orders]\nurl = '{url}'\ntoken = '${{ORDERS_TOKEN}}'\nmax_in_flight = 8\n"
        ),
        &environment,
    )
    .unwrap_or_else(|error| panic!("valid security configuration: {error}"))
}

fn orders_endpoint(config: &mut ApplicationConfig) -> &mut ServiceEndpointSettings {
    let id = axvora_core::ServiceId::new("orders")
        .unwrap_or_else(|error| panic!("valid service id: {error}"));
    config
        .remote_services
        .get_mut(&id)
        .unwrap_or_else(|| panic!("orders endpoint must be configured"))
}

#[test]
fn unchanged_configuration_passes_integrity_check() {
    let config = security_config("token", "https://orders.internal/");
    assert!(config.verify_integrity().is_ok());
    assert_eq!(config.security_digest().len(), 64);
}

#[test]
fn reseal_accepts_intentional_test_isolation_mutations() {
    let mut config = security_config("token", "https://orders.internal/");
    config.environment = "test".into();
    config.databases[0].url = "sqlite://isolated.db?mode=rwc".into();
    assert!(matches!(
        config.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));
    config.reseal_integrity();
    assert!(config.verify_integrity().is_ok());
}

#[test]
fn mutated_security_fields_fail_closed() {
    let mut tls = security_config("token", "https://orders.internal/");
    tls.databases[0].tls_mode = axvora_db::DatabaseTlsMode::Disabled;
    assert!(matches!(
        tls.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));

    let mut limits = security_config("token", "https://orders.internal/");
    orders_endpoint(&mut limits).max_in_flight = 512;
    assert!(matches!(
        limits.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));

    let mut auth = security_config("token", "https://orders.internal/");
    auth.services
        .get_mut("orders")
        .unwrap_or_else(|| panic!("orders service must be configured"))
        .enabled = false;
    assert!(matches!(
        auth.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));

    let mut environment = security_config("token", "https://orders.internal/");
    environment.environment = "production".into();
    assert!(matches!(
        environment.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));
}

#[test]
fn display_fields_cannot_mask_security_changes() {
    let mut config = security_config("token", "https://orders.internal/");
    // `name` is display-only and intentionally outside the digest.
    config.name = "renamed".into();
    assert!(config.verify_integrity().is_ok());

    // Changing a display field alongside a security field must not hide it.
    config.databases[0].tls_mode = axvora_db::DatabaseTlsMode::Disabled;
    config.name = "renamed-again".into();
    assert!(matches!(
        config.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));
}

#[test]
fn tampered_digest_is_rejected() {
    let mut config = security_config("token", "https://orders.internal/");
    config.integrity.corrupt();
    assert!(matches!(
        config.verify_integrity(),
        Err(ConfigurationError::IntegrityMismatch)
    ));
}

#[test]
fn secrets_are_excluded_from_the_digest_and_error_output() {
    let first = security_config(
        "first-secret",
        "https://alice:first-secret@orders.internal/",
    );
    let second = security_config(
        "second-secret",
        "https://bob:second-secret@orders.internal/",
    );
    // Credentials and URL userinfo never enter the digest input.
    assert_eq!(first.security_digest(), second.security_digest());

    let mut tampered = first;
    tampered.databases[0].max_connections = 99;
    let Err(error) = tampered.verify_integrity() else {
        panic!("tampered configuration must be rejected");
    };
    let rendered = format!("{error} {error:?} {}", tampered.security_digest());
    assert!(!rendered.contains("first-secret"));
    assert!(rendered.contains("integrity check failed"));
}
