use super::*;

#[tokio::test]
async fn starts_and_stops_services_in_dependency_order() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let host = AxvoraBuilder::new()
        .register(HookService {
            descriptor: orders,
            events: events.clone(),
            fail_start: false,
            fail_shutdown: false,
        })
        .register(HookService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            events: events.clone(),
            fail_start: false,
            fail_shutdown: false,
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));

    let running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("test services should start: {error}"));
    running
        .shutdown()
        .await
        .unwrap_or_else(|error| panic!("test services should stop: {error}"));

    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders", "stop:orders", "stop:users"]
    );
}

#[tokio::test]
async fn startup_timeout_cleans_up_a_partially_started_service() {
    use tokio::time::{Duration, timeout};

    let events = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(Notify::new());
    let stopped = Arc::new(Notify::new());
    let mut host = AxvoraBuilder::new()
        .startup_timeout(Duration::from_millis(50))
        .register(BlockingStartService {
            descriptor: ServiceDescriptor::new(valid_id("worker"), "0.1.0"),
            events: events.clone(),
            entered: entered.clone(),
            stopped: stopped.clone(),
            fail_shutdown: false,
        })
        .build()
        .unwrap_or_else(|error| panic!("test service should compose: {error}"));

    let result = timeout(Duration::from_secs(1), host.start_borrowed())
        .await
        .unwrap_or_else(|error| panic!("startup should respect its budget: {error}"));

    let Err(HostError::StartupTimeout { operation, .. }) = result else {
        panic!("blocked service startup should time out");
    };
    assert!(operation.contains("service"));
    stopped.notified().await;
    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:worker", "stop:worker"]
    );
}

#[tokio::test]
async fn startup_timeout_cancels_and_cleans_up_a_blocked_provider_connect() {
    use tokio::time::{Duration, timeout};

    let entered = Arc::new(Notify::new());
    let cancelled = Arc::new(AtomicUsize::new(0));
    let mut descriptor = ServiceDescriptor::new(valid_id("worker"), "0.1.0");
    descriptor
        .databases
        .push(ServiceDatabaseDependency::required("primary"));
    let mut database = DatabaseConfig::new(
        DatabaseId::new("primary").unwrap_or_else(|error| panic!("valid test id: {error}")),
        "blocking-connect://primary",
    )
    .unwrap_or_else(|error| panic!("valid test config: {error}"));
    database.driver = Some("blocking-connect".to_owned());
    let mut host = AxvoraBuilder::new()
        .startup_timeout(Duration::from_millis(50))
        .register_database_provider(BlockingConnectProvider {
            entered: entered.clone(),
            cancelled: cancelled.clone(),
        })
        .unwrap_or_else(|error| panic!("provider should register: {error}"))
        .register_database(database)
        .unwrap_or_else(|error| panic!("database should register: {error}"))
        .register(HookService {
            descriptor,
            events: Arc::new(Mutex::new(Vec::new())),
            fail_start: false,
            fail_shutdown: false,
        })
        .build()
        .unwrap_or_else(|error| panic!("test service should compose: {error}"));

    let result = timeout(Duration::from_secs(1), host.start_borrowed())
        .await
        .unwrap_or_else(|error| panic!("provider startup should respect its budget: {error}"));

    assert!(matches!(result, Err(HostError::StartupTimeout { .. })));
    assert_eq!(cancelled.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn failed_start_shuts_down_the_partial_service_and_prior_dependencies() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let host = AxvoraBuilder::new()
        .register(HookService {
            descriptor: orders,
            events: events.clone(),
            fail_start: true,
            fail_shutdown: false,
        })
        .register(HookService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            events: events.clone(),
            fail_start: false,
            fail_shutdown: false,
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));

    assert!(matches!(host.start().await, Err(HostError::Start { .. })));
    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders", "stop:orders", "stop:users"]
    );
}

#[tokio::test]
async fn cancelling_start_retains_state_for_explicit_shutdown() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(Notify::new());
    let stopped = Arc::new(Notify::new());
    let connects = Arc::new(AtomicUsize::new(0));
    let database_shutdowns = Arc::new(AtomicUsize::new(0));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    orders
        .databases
        .push(ServiceDatabaseDependency::required("users-db"));
    let mut database = DatabaseConfig::new(
        DatabaseId::new("users-db").unwrap_or_else(|error| panic!("valid test id: {error}")),
        "mock://users",
    )
    .unwrap_or_else(|error| panic!("valid test config: {error}"));
    database.driver = Some("mock".to_owned());
    let host = AxvoraBuilder::new()
        .register_database_provider(MockProvider {
            connects: connects.clone(),
            shutdowns: database_shutdowns.clone(),
        })
        .unwrap_or_else(|error| panic!("provider should register: {error}"))
        .register_database(database)
        .unwrap_or_else(|error| panic!("database should register: {error}"))
        .register(HookService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            events: events.clone(),
            fail_start: false,
            fail_shutdown: false,
        })
        .register(BlockingStartService {
            descriptor: orders,
            events: events.clone(),
            entered: entered.clone(),
            stopped: stopped.clone(),
            fail_shutdown: true,
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));

    let host = Arc::new(tokio::sync::Mutex::new(host));
    let startup_host = Arc::clone(&host);
    let startup = tokio::spawn(async move { startup_host.lock().await.start_borrowed().await });
    entered.notified().await;
    startup.abort();
    assert!(startup.await.is_err());
    let cleanup = host.lock().await.shutdown().await;
    let Err(HostError::ShutdownFailures(message)) = cleanup else {
        panic!("cleanup failure should be returned to the caller");
    };
    assert!(message.contains("orders: expected cancellation cleanup error"));
    stopped.notified().await;

    assert_eq!(connects.load(Ordering::Relaxed), 1);
    assert_eq!(database_shutdowns.load(Ordering::Relaxed), 1);
    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders", "stop:orders", "stop:users"]
    );
}
