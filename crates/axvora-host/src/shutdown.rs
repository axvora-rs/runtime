use std::{future::Future, sync::Arc, time::Duration};

use axum::Router;
use axvora_core::ServiceDescriptor;
use axvora_db::DatabaseEngine;
use tokio::time::{Instant, timeout_at};

use crate::builder::RegisteredService;
use crate::error::HostError;

pub(crate) async fn shutdown_resources(
    services: &mut [RegisteredService],
    descriptors: &[ServiceDescriptor],
    started: &mut Vec<usize>,
    failures: &mut Vec<String>,
    databases: &mut Vec<Arc<dyn DatabaseEngine>>,
    deadline: Instant,
) {
    while let Some(index) = started.last().copied() {
        match timeout_at(deadline, services[index].service.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failures.push(format!("{}: {error}", descriptors[index].id)),
            Err(_) => failures.push(format!("{}: shutdown timed out", descriptors[index].id)),
        }
        started.pop();
    }
    while let Some(database) = databases.last().cloned() {
        if timeout_at(deadline, database.shutdown()).await.is_err() {
            failures.push(format!(
                "database {}: shutdown timed out",
                database.provider_id()
            ));
        }
        databases.pop();
    }
}

pub(crate) async fn serve_with_graceful_shutdown<F>(
    listener: tokio::net::TcpListener,
    router: Router,
    signal: F,
    shutdown_timeout: Duration,
) -> (Result<(), HostError>, Option<Instant>)
where
    F: Future<Output = ()> + Send + 'static,
{
    let (signal_tx, mut signal_rx) = tokio::sync::oneshot::channel();
    let shutdown_signal = async move {
        signal.await;
        let _ = signal_tx.send(Instant::now());
    };
    let mut server = Box::pin(
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal)
            .into_future(),
    );

    tokio::select! {
        biased;
        signaled = &mut signal_rx => {
            let signaled_at = signaled.unwrap_or_else(|_| Instant::now());
            let deadline = signaled_at + shutdown_timeout;
            let drain_deadline = signaled_at + shutdown_timeout / 2;
            match timeout_at(drain_deadline, &mut server).await {
                Ok(result) => (result.map_err(HostError::Server), Some(deadline)),
                Err(_) => (
                    Err(HostError::Server(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "HTTP server did not drain within {:?}",
                            shutdown_timeout / 2
                        ),
                    ))),
                    Some(deadline),
                ),
            }
        }
        result = &mut server => (result.map_err(HostError::Server), None),
    }
}

pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
