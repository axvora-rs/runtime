//! Request-local, allowlisted measurements for development hosts.
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Instant,
};

use tracing::{Instrument, instrument::WithSubscriber};
use tracing_subscriber::{Layer, layer::SubscriberExt, registry::LookupSpan};

/// Query completion offsets and elapsed times, in microseconds. Never contains SQL.
#[derive(Default, Debug)]
pub struct Queries {
    pub timings: Vec<(u64, u64)>,
    pub omitted: u32,
}

#[derive(Clone)]
struct Capture {
    start: Instant,
    queries: Arc<Mutex<Queries>>,
}

tokio::task_local! {
    static QUERIES: Capture;
}

pub(crate) fn relevant(metadata: &tracing::Metadata<'_>) -> bool {
    metadata.target() == "sqlx::query" || metadata.target() == module_path!()
}

pub(crate) struct QueryLayer;

struct Elapsed(Option<u64>);

impl tracing::field::Visit for Elapsed {
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        if field.name() == "elapsed_secs" && value.is_finite() && value >= 0.0 {
            self.0 = Some((value * 1_000_000.0) as u64);
        }
    }

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> Layer<S> for QueryLayer {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attrs.metadata().name() == "http.request"
            && attrs.metadata().target() == module_path!()
            && let Some(span) = ctx.span(id)
            && let Ok(capture) = QUERIES.try_with(Clone::clone)
        {
            span.extensions_mut().insert(capture);
        }
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        // SQLx moves the active span to SQLite's worker thread.
        let Some(mut scope) = ctx.event_scope(event) else {
            return;
        };
        let Some(capture) = scope.find_map(|span| span.extensions().get::<Capture>().cloned())
        else {
            return;
        };
        let mut duration = Elapsed(None);
        event.record(&mut duration);
        let Some(us) = duration.0 else { return };
        let mut queries = capture.queries.lock().unwrap_or_else(|e| e.into_inner());
        if queries.timings.len() < 16 {
            queries
                .timings
                .push((capture.start.elapsed().as_micros() as u64, us));
        } else {
            queries.omitted = queries.omitted.saturating_add(1);
        }
    }
}

/// Preserve an installed subscriber. Without one, scope a metadata-only layer to this future.
pub async fn observe<T>(id: &str, start: Instant, future: impl Future<Output = T>) -> (T, Queries) {
    observe_trace(id, start, None, None, future).await
}

/// Preserve a W3C trace context in the request tracing span while collecting
/// development-only SQL timings.
pub async fn observe_trace<T>(
    id: &str,
    start: Instant,
    traceparent: Option<&str>,
    tracestate: Option<&str>,
    future: impl Future<Output = T>,
) -> (T, Queries) {
    let queries = Arc::new(Mutex::new(Queries::default()));
    let capture = Capture {
        start,
        queries: queries.clone(),
    };
    let work = QUERIES.scope(capture, async {
        future
            .instrument(tracing::info_span!(
                "http.request",
                request_id = id,
                traceparent = traceparent,
                tracestate = tracestate,
            ))
            .await
    });
    let result =
        if tracing::dispatcher::get_default(|d| d.is::<tracing::subscriber::NoSubscriber>()) {
            work.with_subscriber(
                tracing_subscriber::registry()
                    .with(QueryLayer.with_filter(tracing_subscriber::filter::filter_fn(relevant))),
            )
            .await
        } else {
            work.await
        };
    (
        result,
        std::mem::take(&mut *queries.lock().unwrap_or_else(|e| e.into_inner())),
    )
}

/// Nest service execution under the current request span.
pub async fn service<T>(name: &str, future: impl Future<Output = T>) -> T {
    service_trace(name, None, None, future).await
}

/// Nest service execution under the current request span while carrying the
/// validated W3C traceparent and tracestate fields.
pub async fn service_trace<T>(
    name: &str,
    traceparent: Option<&str>,
    tracestate: Option<&str>,
    future: impl Future<Output = T>,
) -> T {
    future
        .instrument(tracing::info_span!(
            "http.service",
            service = name,
            traceparent = traceparent,
            tracestate = tracestate,
        ))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_queries_are_isolated_and_bounded() {
        async fn run(id: &str, n: usize) -> Queries {
            observe(id, Instant::now(), async {
                for _ in 0..n {
                    tokio::task::yield_now().await;
                    tracing::debug!(target:"sqlx::query", elapsed_secs = 0.002_f64, statement = "private");
                }
            }).await.1
        }
        let (a, b) = tokio::join!(run("1", 19), run("2", 1));
        assert_eq!((a.timings.len(), a.omitted), (16, 3));
        assert_eq!(b.timings.len(), 1);
        assert_eq!(b.timings[0].1, 2000);
    }
}
