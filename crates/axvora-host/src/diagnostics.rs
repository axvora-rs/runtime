//! Development-only request measurements and inspection history.
//!
//! Attached only for loopback development hosts. Every measured request
//! leaves one redacted [`RequestRecord`] in the shared bounded
//! [`RequestHistory`] (method, path without query, status, duration,
//! service attribution, query/checkpoint counts — never headers, bodies,
//! query strings, or SQL). The correlated `x-axvora-debug` header report
//! is still emitted only for requests carrying a valid debug id.
use std::{net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    Router,
    extract::{MatchedPath, Request, State},
    middleware::{self, Next},
    response::Response,
};
use axvora_api::TraceContext;
use axvora_core::ServiceId;
use axvora_observability::{RequestHistory, RequestRecord, request};

#[derive(Clone)]
struct DebugState {
    level: Detail,
    history: Arc<RequestHistory>,
}

#[derive(Clone, Copy)]
enum Detail {
    Summary,
    Queries,
}

#[derive(Clone)]
struct Invocation {
    id: ServiceId,
    start: Instant,
    end: Instant,
}

fn detail(env: Option<&str>, setting: Option<&str>) -> Option<Detail> {
    if !cfg!(debug_assertions) || env != Some("development") {
        return None;
    }
    match setting {
        Some("summary") => Some(Detail::Summary),
        Some("queries") => Some(Detail::Queries),
        _ => None,
    }
}

fn configured() -> Option<Detail> {
    detail(
        std::env::var("AXVORA_ENV").ok().as_deref(),
        std::env::var("AXVORA_REQUEST_DEBUG").ok().as_deref(),
    )
}

pub(super) fn service(router: Router, id: &ServiceId) -> Router {
    if configured().is_none() {
        return router;
    }
    router.layer(middleware::from_fn_with_state(id.clone(), invoke))
}

#[derive(Clone)]
struct Capture {
    start: Instant,
    events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    traceparent: Option<String>,
    tracestate: Option<String>,
}

#[cfg(any(feature = "security", feature = "csrf", feature = "session"))]
#[track_caller]
pub(super) fn checkpoint(request: &Request, stage: &'static str) {
    if let Some(capture) = request.extensions().get::<Capture>() {
        let mut events = capture.events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() < 8 {
            events.push(format!(
                " m:{stage}:{}:{}",
                capture.start.elapsed().as_micros(),
                std::panic::Location::caller().line()
            ));
        }
    }
}

async fn invoke(State(id): State<ServiceId>, req: Request, next: Next) -> Response {
    if req.extensions().get::<Capture>().is_none() {
        return next.run(req).await;
    }
    let start = Instant::now();
    let capture = req.extensions().get::<Capture>().cloned();
    let (traceparent, tracestate) = match &capture {
        Some(capture) => (
            capture.traceparent.as_deref(),
            capture.tracestate.as_deref(),
        ),
        None => (None, None),
    };
    let mut response =
        request::service_trace(id.as_str(), traceparent, tracestate, next.run(req)).await;
    response.extensions_mut().insert(Invocation {
        id,
        start,
        end: Instant::now(),
    });
    response
}

pub(super) fn attach(router: Router, address: SocketAddr, history: Arc<RequestHistory>) -> Router {
    match configured() {
        Some(level) if address.ip().is_loopback() => router.layer(middleware::from_fn_with_state(
            DebugState { level, history },
            measure,
        )),
        _ => router,
    }
}

fn valid_debug_id(req: &mut Request) -> Option<String> {
    let value = req.headers_mut().remove("x-axvora-debug-id")?;
    let id = value.to_str().ok()?;
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return None;
    }
    Some(id.to_owned())
}

async fn measure(State(state): State<DebugState>, mut req: Request, next: Next) -> Response {
    let level = state.level;
    let debug_id = valid_debug_id(&mut req);
    let start = Instant::now();
    let trace_context = match TraceContext::from_headers(req.headers()) {
        Some(Ok(context)) => Some(context),
        _ => None,
    };
    if let Some(context) = &trace_context {
        req.extensions_mut().insert(context.clone());
    }
    let capture = Capture {
        start,
        events: Default::default(),
        traceparent: trace_context
            .as_ref()
            .map(|context| context.traceparent().to_owned()),
        tracestate: trace_context
            .as_ref()
            .and_then(|context| context.tracestate().map(str::to_owned)),
    };
    req.extensions_mut().insert(capture.clone());
    let method = req.method().to_string();
    // Keep only Axum's matched route template. Concrete path segments can
    // contain reset tokens, email addresses, or other user data.
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str())
        .unwrap_or("/<unmatched>")
        .to_owned();
    let (mut response, queries) = match level {
        Detail::Queries => {
            request::observe_trace(
                debug_id.as_deref().unwrap_or("history"),
                start,
                capture.traceparent.as_deref(),
                capture.tracestate.as_deref(),
                next.run(req),
            )
            .await
        }
        Detail::Summary => (next.run(req).await, request::Queries::default()),
    };
    let total = capture.start.elapsed().as_micros();
    let invocation = response.extensions_mut().remove::<Invocation>();
    let checkpoints = u32::try_from(
        capture
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
    )
    .unwrap_or(u32::MAX);
    if let Ok(record) = RequestRecord::new(
        method,
        path,
        response.status().as_u16(),
        u64::try_from(total).unwrap_or(u64::MAX),
        invocation.as_ref().map(|call| call.id.to_string()),
        u32::try_from(queries.timings.len()).unwrap_or(u32::MAX),
        queries.omitted,
        checkpoints,
    ) {
        state.history.record(record);
    }
    let Some(id) = debug_id else {
        return response;
    };
    let mut report = format!("v1 {id} {total}");
    if let Some(call) = &invocation {
        report.push_str(&format!(
            " {} {} {}",
            call.id,
            (call.start - start).as_micros(),
            (call.end - start).as_micros()
        ));
    } else {
        report.push_str(" - 0 0");
    }
    for event in capture
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
    {
        report.push_str(event);
    }
    if matches!(level, Detail::Queries) && !queries.timings.is_empty() {
        report.push_str(&format!(" {}", queries.omitted));
        for (offset, duration) in queries.timings {
            report.push_str(&format!(" {offset}:{duration}"));
        }
    }
    if let Ok(header) = report.parse() {
        response.headers_mut().insert("x-axvora-debug", header);
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, extract::Extension, routing::get};
    use tower::ServiceExt;

    fn test_state(level: Detail) -> DebugState {
        DebugState {
            level,
            history: Arc::new(RequestHistory::default()),
        }
    }

    #[tokio::test]
    async fn history_records_redacted_request_without_debug_header() {
        let history = Arc::new(RequestHistory::default());
        let app = Router::new().route("/items", get(|| async { "ok" })).layer(
            middleware::from_fn_with_state(
                DebugState {
                    level: Detail::Summary,
                    history: Arc::clone(&history),
                },
                measure,
            ),
        );
        let req = Request::builder()
            .uri("/items?token=secret")
            .header("authorization", "Bearer private-token")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        let response = app.oneshot(req).await.unwrap_or_else(|e| match e {});
        assert_eq!(response.status(), 200);
        assert!(!response.headers().contains_key("x-axvora-debug"));
        let snapshot = history.snapshot(0);
        assert_eq!(snapshot.len(), 1);
        let record = &snapshot[0];
        assert_eq!(record.method, "GET");
        assert_eq!(record.path, "/items");
        assert_eq!(record.status, 200);
        assert_eq!(record.service, None);
        let rendered = format!("{record:?}");
        assert!(!rendered.contains("secret") && !rendered.contains("private-token"));
    }

    #[tokio::test]
    async fn valid_trace_context_reaches_handlers_and_invalid_context_is_absent() {
        async fn traced(Extension(context): Extension<TraceContext>) -> String {
            context.traceparent().to_owned()
        }
        async fn no_context() -> &'static str {
            "no-context"
        }

        let valid_app =
            Router::new()
                .route("/", get(traced))
                .layer(middleware::from_fn_with_state(
                    test_state(Detail::Summary),
                    measure,
                ));
        let valid = valid_app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .header("tracestate", "vendor=opaque")
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .await
            .unwrap_or_else(|e| match e {});
        let valid_body = axum::body::to_bytes(valid.into_body(), 1024)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            valid_body.as_ref(),
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );

        let invalid_app =
            Router::new()
                .route("/", get(no_context))
                .layer(middleware::from_fn_with_state(
                    test_state(Detail::Summary),
                    measure,
                ));
        let invalid = invalid_app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("traceparent", "bad")
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .await
            .unwrap_or_else(|e| match e {});
        assert_eq!(invalid.status(), 200);
    }

    #[cfg(feature = "csrf")]
    #[tokio::test]
    async fn csrf_denial_stops_before_service_and_hides_credentials() {
        let app = Router::new()
            .route("/", axum::routing::post(|| async { "must not run" }))
            .layer(middleware::from_fn_with_state(
                std::sync::Arc::new(crate::CsrfConfig::default()),
                crate::csrf_middleware,
            ))
            .layer(middleware::from_fn_with_state(
                test_state(Detail::Summary),
                measure,
            ));
        let req = Request::builder()
            .method("POST")
            .uri("/")
            .header("x-axvora-debug-id", "42")
            .header("cookie", "__Host-axvora-csrf=private-token")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        let response = app.oneshot(req).await.unwrap_or_else(|e| match e {});
        assert_eq!(response.status(), 403);
        let report = response.headers()["x-axvora-debug"]
            .to_str()
            .unwrap_or_default();
        assert!(report.contains(" - 0 0 m:csrf.enter:") && report.contains(" m:csrf.denied:"));
        assert!(!report.contains("private-token"));
    }

    #[test]
    fn production_and_unknown_settings_fail_closed() {
        assert!(detail(Some("production"), Some("queries")).is_none());
        assert!(detail(None, Some("summary")).is_none());
        assert!(detail(Some("development"), Some("yes")).is_none());
    }

    #[tokio::test]
    async fn only_correlated_calls_receive_service_metadata() {
        let id = ServiceId::new("accounts").unwrap_or_else(|e| panic!("{e}"));
        let app = Router::new()
            .route(
                "/",
                get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "private") }),
            )
            .layer(middleware::from_fn_with_state(id, invoke))
            .layer(middleware::from_fn_with_state(
                test_state(Detail::Summary),
                measure,
            ));
        for value in ["secret", "123-4"] {
            let req = Request::builder()
                .uri("/?secret=yes")
                .header("x-axvora-debug-id", value)
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}"));
            let res = app
                .clone()
                .oneshot(req)
                .await
                .unwrap_or_else(|e| match e {});
            assert_eq!(res.status(), 500);
            if value == "secret" {
                assert!(!res.headers().contains_key("x-axvora-debug"));
                continue;
            }
            let report = res.headers()["x-axvora-debug"].to_str().unwrap_or_default();
            assert!(report.starts_with("v1 123-4 ") && report.contains(" accounts "));
            assert!(!report.contains("secret") && !report.contains("private"));
        }
    }
}
