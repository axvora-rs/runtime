use super::*;
use axvora_observability::HealthStatus;

#[cfg(feature = "crypto")]
#[tokio::test]
async fn crypto_policy_is_validated_and_injected_only_for_declared_services() {
    let received_policy = Arc::new(AtomicBool::new(false));
    let mut descriptor = ServiceDescriptor::new(valid_id("secure-service"), "0.1.0");
    descriptor
        .required_capabilities
        .push("crypto.policy".to_owned());
    let service = CryptoAwareService {
        descriptor,
        received_policy: received_policy.clone(),
    };
    let app = AxvoraBuilder::new()
        .crypto_policy(test_crypto_policy())
        .unwrap_or_else(|error| panic!("valid crypto policy should register: {error}"))
        .register(service)
        .build()
        .unwrap_or_else(|error| panic!("declared crypto policy should compose: {error}"));
    let running = app
        .start()
        .await
        .unwrap_or_else(|error| panic!("service with crypto policy should start: {error}"));

    assert!(received_policy.load(Ordering::Relaxed));
    running
        .shutdown()
        .await
        .unwrap_or_else(|error| panic!("service should stop: {error}"));
}

#[cfg(feature = "crypto")]
#[test]
fn required_crypto_policy_cannot_be_faked_by_a_capability_name() {
    let mut descriptor = ServiceDescriptor::new(valid_id("secure-service"), "0.1.0");
    descriptor
        .required_capabilities
        .push("crypto.policy".to_owned());
    let result = AxvoraBuilder::new()
        .provide("crypto.policy")
        .register(CryptoAwareService {
            descriptor,
            received_policy: Arc::new(AtomicBool::new(false)),
        })
        .build();

    assert!(matches!(result, Err(HostError::MissingCryptoPolicy)));
}

#[test]
fn starts_dependencies_before_dependents() {
    let mut dependent = service("orders");
    dependent
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let app = AxvoraBuilder::new()
        .register_http(dependent)
        .register_http(service("users"))
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));
    assert_eq!(app.order, [1, 0]);
}

#[test]
fn reports_missing_required_services() {
    let mut dependent = service("orders");
    dependent
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let result = AxvoraBuilder::new().register_http(dependent).build();
    assert!(matches!(result, Err(HostError::MissingService { .. })));
}

#[test]
fn reports_duplicate_service_identifiers() {
    let result = AxvoraBuilder::new()
        .register(service("users"))
        .register(service("users"))
        .build();
    assert!(matches!(result, Err(HostError::DuplicateService(_))));
}

#[test]
fn reports_missing_required_capabilities() {
    let mut dependent = service("orders");
    dependent
        .descriptor
        .required_capabilities
        .push("payments.provider".to_owned());
    let result = AxvoraBuilder::new().register(dependent).build();
    assert!(matches!(result, Err(HostError::MissingCapability { .. })));
}

#[cfg(feature = "service-communication")]
#[test]
fn required_service_client_capability_requires_a_configured_provider() {
    let mut service = service("orders");
    service
        .descriptor
        .required_capabilities
        .push(SERVICE_CLIENT_CAPABILITY.to_owned());
    assert!(matches!(
        AxvoraBuilder::new()
            .provide(SERVICE_CLIENT_CAPABILITY)
            .register(service)
            .build(),
        Err(HostError::MissingServiceClient { .. })
    ));
}

#[cfg(feature = "service-communication")]
#[tokio::test]
async fn injects_service_client_only_for_declared_capability() {
    let received_client = Arc::new(AtomicBool::new(false));
    let mut descriptor = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    descriptor
        .required_capabilities
        .push(SERVICE_CLIENT_CAPABILITY.to_owned());
    let service = CommunicationAwareService {
        descriptor,
        received_client: received_client.clone(),
    };
    let app = AxvoraBuilder::new()
        .service_client(axvora_communication::ServiceClient::new(
            MockServiceTransport,
        ))
        .register(service)
        .build()
        .unwrap_or_else(|error| panic!("service client should compose: {error}"));
    let running = app
        .start()
        .await
        .unwrap_or_else(|error| panic!("service client should inject: {error}"));
    running
        .shutdown()
        .await
        .unwrap_or_else(|error| panic!("service shutdown succeeds: {error}"));
    assert!(received_client.load(Ordering::Relaxed));
}

#[cfg(feature = "service-communication")]
#[tokio::test]
async fn dispatches_host_registered_in_process_operations() {
    let app = AxvoraBuilder::new()
        .in_process_operation::<LocalEchoCall, _, _>(|call| async move { call.value })
        .and_then(|builder| builder.build())
        .unwrap_or_else(|error| panic!("local operation should configure: {error}"));

    let response = app
        .service_client
        .as_ref()
        .unwrap_or_else(|| panic!("local operations provide the service client capability"))
        .call(&LocalEchoCall {
            value: "round-trip".into(),
        })
        .await
        .unwrap_or_else(|error| panic!("local operation should dispatch: {error}"));

    assert_eq!(response, "round-trip");
}

#[cfg(feature = "service-communication")]
#[tokio::test]
async fn composes_local_handlers_with_remote_fallback_without_hiding_local_errors() {
    let remote_calls = Arc::new(AtomicUsize::new(0));
    let app = AxvoraBuilder::new()
        .service_client(axvora_communication::ServiceClient::new(
            RemoteFallbackTransport(remote_calls.clone()),
        ))
        .in_process_operation::<LocalEchoCall, _, _>(|call| async move { call.value })
        .and_then(|builder| builder.build())
        .unwrap_or_else(|error| panic!("hybrid transports should compose: {error}"));
    let client = app
        .service_client
        .as_ref()
        .unwrap_or_else(|| panic!("hybrid transports provide the client"));

    let local = client
        .call(&LocalEchoCall {
            value: "local".into(),
        })
        .await
        .unwrap_or_else(|error| panic!("local handler should be selected: {error}"));
    assert_eq!(local, "local");

    let remote = client
        .call(&RemoteEchoCall)
        .await
        .unwrap_or_else(|error| panic!("remote fallback should be selected: {error}"));
    assert_eq!(remote, "remote");

    assert!(matches!(
        client
            .call(&MissingLocalOperation {
                value: "must not fall through".into(),
            })
            .await,
        Err(axvora_communication::ServiceCallError::Transport(
            axvora_communication::TransportError::UnknownOperation { .. }
        ))
    ));
    assert_eq!(remote_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn reports_dependency_cycles() {
    let mut users = service("users");
    users
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("orders")));
    let mut orders = service("orders");
    orders
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let mut reports = service("reports");
    reports
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let result = AxvoraBuilder::new()
        .register_http(users)
        .register_http(orders)
        .register_http(reports)
        .build();
    let Err(HostError::DependencyCycle(cycle)) = result else {
        panic!("expected a dependency-cycle error");
    };
    let cycle_services = cycle.split(" -> ").collect::<Vec<_>>();
    assert_eq!(cycle_services.first(), cycle_services.last());
    assert!(!cycle_services.contains(&"reports"));
}

#[test]
fn application_configuration_controls_active_services() {
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'commerce'\n[services.notifications]\nenabled = false\n[services.users]\ndatabases = ['users-db']\n[databases.users-db]\nurl = 'sqlite::memory:'\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid test configuration: {error}"));
    let app = AxvoraBuilder::new()
        .configuration(config)
        .unwrap_or_else(|error| panic!("configuration should apply: {error}"))
        .register(service("notifications"))
        .register(service("users"))
        .build()
        .unwrap_or_else(|error| panic!("configured services should compose: {error}"));

    assert_eq!(app.application_name, "commerce");
    assert_eq!(app.descriptors.len(), 1);
    assert_eq!(app.descriptors[0].id.as_str(), "users");
    assert_eq!(app.descriptors[0].databases.len(), 1);
    assert_eq!(app.descriptors[0].databases[0].database, "users-db");
}

#[test]
fn application_configuration_rejects_unregistered_services() {
    let config = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'commerce'\n[services.orders]\nenabled = true\n",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("valid test configuration: {error}"));
    let result = AxvoraBuilder::new()
        .configuration(config)
        .and_then(|builder| builder.register(service("users")).build().map(|_| ()));

    assert!(matches!(result, Err(HostError::UnknownConfiguredService(name)) if name == "orders"));
}

#[test]
fn application_configuration_rejects_tampered_security_settings() {
    let mut config = ApplicationConfig::parse_with_environment(
        "[application]\nname = 'commerce'\n[databases.users-db]\nurl = 'sqlite::memory:'\ntls_mode = 'verify_identity'\n",
        &BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("valid test configuration: {error}"));
    config.databases[0].tls_mode = axvora_db::DatabaseTlsMode::Disabled;

    assert!(matches!(
        AxvoraBuilder::new().configuration(config),
        Err(HostError::Configuration(
            crate::ConfigurationError::IntegrityMismatch
        ))
    ));
}

#[test]
fn application_configuration_cannot_be_applied_twice() {
    let parse_config = || {
        ApplicationConfig::parse_with_environment(
            "[application]\nname = 'commerce'\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid test configuration: {error}"))
    };
    let result = AxvoraBuilder::new()
        .configuration(parse_config())
        .and_then(|builder| builder.configuration(parse_config()));

    assert!(matches!(
        result,
        Err(HostError::DuplicateApplicationConfiguration)
    ));
}

#[cfg(feature = "service-http")]
#[test]
fn application_configuration_builds_the_http_service_client() {
    let environment = BTreeMap::from([("ORDERS_TOKEN".into(), "test-token".into())]);
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'http://127.0.0.1:3001/'\ntoken = '${ORDERS_TOKEN}'\n",
            &environment,
        )
        .unwrap_or_else(|error| panic!("valid endpoint configuration: {error}"));
    let builder = AxvoraBuilder::new()
        .configuration(config)
        .unwrap_or_else(|error| panic!("HTTP service client should configure: {error}"));
    let mut dependent = service("orders");
    dependent
        .descriptor
        .required_capabilities
        .push(SERVICE_CLIENT_CAPABILITY.to_owned());
    assert!(builder.register(dependent).build().is_ok());
}

#[cfg(not(feature = "service-http"))]
#[test]
fn remote_service_configuration_requires_the_http_feature() {
    let config = ApplicationConfig::parse_with_environment(
            "[application]\nname = 'shop'\n[remote_services.orders]\nurl = 'https://orders.internal/'\ntoken = 'test-token'\n",
            &BTreeMap::new(),
        )
        .unwrap_or_else(|error| panic!("valid endpoint configuration: {error}"));
    assert!(matches!(
        AxvoraBuilder::new().configuration(config),
        Err(HostError::Configuration(ConfigurationError::InvalidSetting { setting, .. })) if setting == "remote_services.orders"
    ));
}

#[test]
fn reports_route_conflicts() {
    let mut users = service("users");
    users.descriptor.routes.push(RouteContract {
        method: "GET".into(),
        path: "/items".into(),
    });
    let mut orders = service("orders");
    orders.descriptor.routes.push(RouteContract {
        method: "get".into(),
        path: "/items".into(),
    });
    let result = AxvoraBuilder::new()
        .register_http(users)
        .register_http(orders)
        .build();
    assert!(matches!(
        result,
        Err(HostError::RouteConflict {
            method,
            path,
            first,
            second,
        }) if method == "get"
            && path == "/items"
            && first.as_str() == "orders"
            && second.as_str() == "users"
    ));
}

#[tokio::test]
async fn opens_only_referenced_databases_injects_scoped_handles_and_closes_them() {
    let connects = Arc::new(AtomicUsize::new(0));
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let received_database = Arc::new(AtomicBool::new(false));
    let mut descriptor = ServiceDescriptor::new(valid_id("users-service"), "0.1.0");
    descriptor
        .databases
        .push(ServiceDatabaseDependency::required("users"));
    descriptor
        .databases
        .push(ServiceDatabaseDependency::optional("missing"));
    let mut users = DatabaseConfig::new(
        DatabaseId::new("users").unwrap_or_else(|error| panic!("valid test id: {error}")),
        "mock://users",
    )
    .unwrap_or_else(|error| panic!("valid test config: {error}"));
    users.driver = Some("mock".to_owned());
    let mut unused = DatabaseConfig::new(
        DatabaseId::new("orders").unwrap_or_else(|error| panic!("valid test id: {error}")),
        "mock://orders",
    )
    .unwrap_or_else(|error| panic!("valid test config: {error}"));
    unused.driver = Some("mock".to_owned());

    let app = AxvoraBuilder::new()
        .register_database_provider(MockProvider {
            connects: connects.clone(),
            shutdowns: shutdowns.clone(),
        })
        .unwrap_or_else(|error| panic!("provider should register: {error}"))
        .register_database(users)
        .unwrap_or_else(|error| panic!("database should register: {error}"))
        .register_database(unused)
        .unwrap_or_else(|error| panic!("database should register: {error}"))
        .register(DatabaseAwareService {
            descriptor,
            received_database: received_database.clone(),
        })
        .build()
        .unwrap_or_else(|error| panic!("application should build: {error}"));
    let health = app.health_registry();

    let running = app
        .start()
        .await
        .unwrap_or_else(|error| panic!("application should start: {error}"));
    assert!(received_database.load(Ordering::Relaxed));
    assert_eq!(connects.load(Ordering::Relaxed), 1);
    let ready = health
        .readiness()
        .unwrap_or_else(|error| panic!("read database readiness: {error}"));
    assert!(ready.is_ready());
    assert_eq!(
        ready.components.get("users").map(|(status, _)| *status),
        Some(HealthStatus::Healthy)
    );
    running
        .shutdown()
        .await
        .unwrap_or_else(|error| panic!("shutdown should succeed: {error}"));
    assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
    let stopped = health
        .readiness()
        .unwrap_or_else(|error| panic!("read stopped database readiness: {error}"));
    assert_eq!(stopped.status, HealthStatus::Unhealthy);
    assert!(!stopped.components.contains_key("users"));
}

#[test]
fn allows_optional_dependencies_to_be_absent() {
    let mut orders = service("orders");
    orders
        .descriptor
        .dependencies
        .push(ServiceDependency::optional(valid_id("billing")));
    orders
        .descriptor
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let app = AxvoraBuilder::new()
        .register_http(orders)
        .register_http(service("users"))
        .build()
        .unwrap_or_else(|error| panic!("optional absence must preserve required deps: {error}"));
    assert_eq!(app.order, [1, 0]);
}
