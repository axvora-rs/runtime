use super::*;
use crate::shutdown::{serve_with_graceful_shutdown, shutdown_signal};

#[tokio::test]
async fn graceful_server_drain_obeys_the_shutdown_budget() {
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::{Duration, timeout},
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|error| panic!("test listener should bind: {error}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("test listener should have an address: {error}"));
    let request_started = Arc::new(Notify::new());
    let handler_started = request_started.clone();
    let router = Router::new().route(
        "/block",
        get(move || {
            let handler_started = handler_started.clone();
            async move {
                handler_started.notify_one();
                std::future::pending::<&'static str>().await
            }
        }),
    );
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(serve_with_graceful_shutdown(
        listener,
        router,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_millis(100),
    ));

    let mut client = TcpStream::connect(address)
        .await
        .unwrap_or_else(|error| panic!("test request should connect: {error}"));
    client
        .write_all(b"GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap_or_else(|error| panic!("test request should be sent: {error}"));
    timeout(Duration::from_secs(1), request_started.notified())
        .await
        .unwrap_or_else(|error| panic!("request handler should start: {error}"));

    shutdown_tx
        .send(())
        .unwrap_or_else(|()| panic!("server shutdown signal should be received"));
    let (result, deadline) = timeout(Duration::from_secs(1), server)
        .await
        .unwrap_or_else(|error| panic!("server drain should be bounded: {error}"))
        .unwrap_or_else(|error| panic!("server task should complete: {error}"));

    assert!(matches!(
        result,
        Err(HostError::Server(error))
            if error.kind() == std::io::ErrorKind::TimedOut
                && error.to_string().contains("50ms")
    ));
    assert!(deadline.is_some_and(|deadline| deadline > tokio::time::Instant::now()));
}

#[cfg(unix)]
#[test]
fn shutdown_signal_observes_sigterm() {
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    const CHILD_ENV: &str = "AXVORA_HOST_SIGTERM_TEST_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|error| panic!("test runtime should build: {error}"));
        let mut shutdown = Box::pin(shutdown_signal());
        runtime.block_on(std::future::poll_fn(|context| {
            assert!(shutdown.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        }));
        println!("AXVORA_SIGNAL_READY");
        std::io::stdout()
            .flush()
            .unwrap_or_else(|error| panic!("child readiness should flush: {error}"));
        runtime.block_on(shutdown);
        return;
    }

    let executable = std::env::current_exe()
        .unwrap_or_else(|error| panic!("test executable should be available: {error}"));
    let mut child = Command::new(executable)
        .args([
            "--exact",
            "tests::shutdown::shutdown_signal_observes_sigterm",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|error| panic!("signal test child should start: {error}"));
    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("signal test child stdout should be piped"));
    let (ready_tx, ready_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut ready_sent = false;
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) if line == "AXVORA_SIGNAL_READY" && !ready_sent => {
                    let _ = ready_tx.send(());
                    ready_sent = true;
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    });

    if ready_rx.recv_timeout(Duration::from_secs(10)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("signal test child did not install its handler");
    }

    let pid = child.id().to_string();
    let signal = Command::new("kill")
        .arg("-TERM")
        .arg(&pid)
        .status()
        .unwrap_or_else(|error| panic!("SIGTERM should be sendable: {error}"));
    if !signal.success() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("SIGTERM command should succeed");
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child
            .try_wait()
            .unwrap_or_else(|error| panic!("signal test child should be waitable: {error}"))
        {
            Some(status) => {
                assert!(
                    status.success(),
                    "SIGTERM child should exit cleanly: {status}"
                );
                break;
            }
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("shutdown signal did not stop the child after SIGTERM");
            }
        }
    }
}

#[tokio::test]
async fn database_shutdown_obeys_the_shared_cleanup_budget() {
    use tokio::time::{Duration, timeout};

    let shutdowns = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let mut descriptor = ServiceDescriptor::new(valid_id("users-service"), "0.1.0");
    descriptor
        .databases
        .push(ServiceDatabaseDependency::required("users"));
    let mut database = DatabaseConfig::new(
        DatabaseId::new("users").unwrap_or_else(|error| panic!("valid test id: {error}")),
        "blocking-mock://users",
    )
    .unwrap_or_else(|error| panic!("valid test config: {error}"));
    database.driver = Some("blocking-mock".to_owned());
    let host = AxvoraBuilder::new()
        .shutdown_timeout(Duration::from_millis(50))
        .register_database_provider(BlockingShutdownProvider {
            shutdowns: shutdowns.clone(),
            entered: entered.clone(),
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
        .unwrap_or_else(|error| panic!("application should build: {error}"));
    let running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("application should start: {error}"));
    let result = timeout(Duration::from_secs(1), running.shutdown())
        .await
        .unwrap_or_else(|error| panic!("database shutdown should be bounded: {error}"));

    let Err(HostError::ShutdownFailures(message)) = result else {
        panic!("timed-out database shutdown should be reported");
    };
    assert!(message.contains("database blocking-mock: shutdown timed out"));
    assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn cancelling_shutdown_preserves_prior_cleanup_errors() {
    let entered = Arc::new(Notify::new());
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let host = AxvoraBuilder::new()
        .register(HookService {
            descriptor: orders,
            events: Arc::new(Mutex::new(Vec::new())),
            fail_start: false,
            fail_shutdown: true,
        })
        .register(BlockingShutdownService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            entered: entered.clone(),
            shutdowns: shutdowns.clone(),
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));
    let mut running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("test services should start: {error}"));

    {
        let shutdown = running.shutdown_borrowed();
        tokio::pin!(shutdown);
        tokio::select! {
            _ = &mut shutdown => panic!("first shutdown attempt should remain pending"),
            _ = entered.notified() => {},
        }
    }

    let Err(HostError::ShutdownFailures(message)) = running.shutdown_borrowed().await else {
        panic!("cancelled shutdown should report the earlier hook failure");
    };
    assert!(message.contains("orders: expected test shutdown error"));
    assert_eq!(shutdowns.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cancelling_run_on_retains_state_for_explicit_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::oneshot,
        time::timeout,
    };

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
        .build()?;

    // Keep ownership of the ephemeral port from bind through the first request.
    let (bound, address) = oneshot::channel();
    let host = Arc::new(tokio::sync::Mutex::new(host));
    let serving_host = Arc::clone(&host);
    let serving = tokio::spawn(async move {
        serving_host
            .lock()
            .await
            .run_on_with_bind_hook(([127, 0, 0, 1], 0).into(), |listener| {
                let _ = bound.send(listener.local_addr());
            })
            .await
    });
    timeout(Duration::from_secs(2), async {
        let address = address.await??;
        let mut client = TcpStream::connect(address).await?;
        client
            .write_all(b"GET /health/live HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut status = [0; b"HTTP/1.1 200".len()];
        client.read_exact(&mut status).await?;
        assert_eq!(&status, b"HTTP/1.1 200");
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await??;

    serving.abort();
    let result = serving.await;
    assert!(
        matches!(&result, Err(error) if error.is_cancelled()),
        "expected the serving task to be cancelled, got {result:?}"
    );

    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders"]
    );
    host.lock().await.shutdown().await?;
    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders", "stop:orders", "stop:users"]
    );
    Ok(())
}

#[tokio::test]
async fn shutdown_continues_after_a_service_hook_fails() {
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
            fail_shutdown: true,
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));
    let running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("test services should start: {error}"));

    let result = running.shutdown().await;

    assert!(matches!(result, Err(HostError::ShutdownFailures(_))));
    assert_eq!(
        *events
            .lock()
            .unwrap_or_else(|error| panic!("test mutex should not be poisoned: {error}")),
        ["start:users", "start:orders", "stop:orders", "stop:users"]
    );
}

#[tokio::test]
async fn cancelling_running_shutdown_retains_remaining_cleanup_state() {
    let entered = Arc::new(Notify::new());
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let host = AxvoraBuilder::new()
        .register(BlockingShutdownService {
            descriptor: orders,
            entered: entered.clone(),
            shutdowns: shutdowns.clone(),
        })
        .register(HookService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            events: Arc::new(Mutex::new(Vec::new())),
            fail_start: false,
            fail_shutdown: false,
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));
    let mut running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("test services should start: {error}"));

    {
        let shutdown = running.shutdown_borrowed();
        tokio::pin!(shutdown);
        tokio::select! {
            _ = &mut shutdown => panic!("first shutdown attempt should remain pending"),
            _ = entered.notified() => {},
        }
    }

    running
        .shutdown()
        .await
        .unwrap_or_else(|error| panic!("retry should finish shutdown: {error}"));
    assert_eq!(shutdowns.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn shutdown_timeout_reports_blocked_hook_and_continues_cleanup() {
    use tokio::time::{Duration, timeout};

    let entered = Arc::new(Notify::new());
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let dependent_shutdowns = Arc::new(AtomicUsize::new(0));
    let mut orders = ServiceDescriptor::new(valid_id("orders"), "0.1.0");
    orders
        .dependencies
        .push(ServiceDependency::required(valid_id("users")));
    let host = AxvoraBuilder::new()
        .shutdown_timeout(Duration::from_millis(50))
        .register(BlockingShutdownService {
            descriptor: orders,
            entered: entered.clone(),
            shutdowns: shutdowns.clone(),
        })
        .register(BlockingShutdownService {
            descriptor: ServiceDescriptor::new(valid_id("users"), "0.1.0"),
            entered: entered.clone(),
            shutdowns: dependent_shutdowns.clone(),
        })
        .build()
        .unwrap_or_else(|error| panic!("test services should compose: {error}"));
    let running = host
        .start()
        .await
        .unwrap_or_else(|error| panic!("test services should start: {error}"));

    let result = timeout(Duration::from_secs(1), running.shutdown())
        .await
        .unwrap_or_else(|error| panic!("shutdown should respect its budget: {error}"));

    let Err(HostError::ShutdownFailures(message)) = result else {
        panic!("timed-out service shutdown should be reported");
    };
    assert!(message.contains("orders: shutdown timed out"));
    assert!(message.contains("users: shutdown timed out"));
    assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
    assert_eq!(dependent_shutdowns.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn shutdown_timeout_caps_unrepresentable_durations() {
    let mut host = AxvoraBuilder::new()
        .shutdown_timeout(Duration::MAX)
        .startup_timeout(Duration::MAX)
        .build()
        .unwrap_or_else(|error| panic!("empty application should build: {error}"));

    assert_eq!(host.shutdown_timeout, MAX_SHUTDOWN_TIMEOUT);
    assert_eq!(host.startup_timeout, MAX_STARTUP_TIMEOUT);
    host.shutdown()
        .await
        .unwrap_or_else(|error| panic!("empty host should shut down: {error}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_drains_many_in_flight_requests() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::{Duration, timeout},
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|error| panic!("test listener should bind: {error}"));
    let address = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("test listener should have an address: {error}"));
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let handler_started = Arc::clone(&started);
    let handler_completed = Arc::clone(&completed);
    let router = Router::new().route(
        "/work",
        get(move || {
            let started = Arc::clone(&handler_started);
            let completed = Arc::clone(&handler_completed);
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                completed.fetch_add(1, Ordering::SeqCst);
                "done"
            }
        }),
    );
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(serve_with_graceful_shutdown(
        listener,
        router,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(2),
    ));

    let mut clients = Vec::new();
    for _ in 0..64 {
        clients.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await?;
            stream
                .write_all(b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            Ok::<_, std::io::Error>(())
        }));
    }
    timeout(Duration::from_secs(2), async {
        while started.load(Ordering::SeqCst) < 64 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|error| panic!("all requests should reach the handler: {error}"));

    shutdown_tx
        .send(())
        .unwrap_or_else(|()| panic!("server shutdown signal should be received"));
    let (result, _) = timeout(Duration::from_secs(3), server)
        .await
        .unwrap_or_else(|error| panic!("server drain should be bounded: {error}"))
        .unwrap_or_else(|error| panic!("server task should complete: {error}"));
    assert!(result.is_ok(), "in-flight requests should drain cleanly");
    assert_eq!(completed.load(Ordering::SeqCst), 64);
    for client in clients {
        let _ = client.await;
    }
}
