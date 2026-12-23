use super::*;
use crate::ObservabilityError;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn resource() -> Resource {
    Resource::new("orders-api")
        .unwrap_or_else(|error| panic!("{error}"))
        .with_attribute("deployment.environment", "test")
}

fn span(name: &str) -> Span {
    Span::new(name)
        .unwrap_or_else(|error| panic!("{error}"))
        .with_kind(SpanKind::Server)
        .with_attribute("http.request.method", "GET")
        .with_attribute("http.response.status_code", 200i64)
        .with_status(SpanStatus::Ok)
        .finish()
}

#[test]
fn encodes_spans_with_the_otlp_json_mapping() {
    let span = span("GET /orders");
    let document = encode_export(&resource(), std::slice::from_ref(&span));
    let encoded = &document["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(encoded["traceId"].as_str().map(str::len), Some(32));
    assert_eq!(encoded["spanId"].as_str().map(str::len), Some(16));
    assert_eq!(encoded["name"], json!("GET /orders"));
    assert_eq!(encoded["kind"], json!("SPAN_KIND_SERVER"));
    assert!(encoded["startTimeUnixNano"].is_string());
    assert!(encoded["endTimeUnixNano"].is_string());
    assert_eq!(encoded["status"]["code"], json!("STATUS_CODE_OK"));
    assert!(encoded.get("parentSpanId").is_none());
    let attributes = encoded["attributes"]
        .as_array()
        .unwrap_or_else(|| panic!("attributes must be an array"));
    let status = attributes
        .iter()
        .find(|attribute| attribute["key"] == json!("http.response.status_code"))
        .unwrap_or_else(|| panic!("missing status attribute"));
    assert_eq!(status["value"]["intValue"], json!("200"));

    let resource_attributes = &document["resourceSpans"][0]["resource"]["attributes"];
    assert_eq!(resource_attributes[0]["key"], json!("service.name"));
    assert_eq!(
        resource_attributes[0]["value"]["stringValue"],
        json!("orders-api")
    );
    assert_eq!(
        document["resourceSpans"][0]["scopeSpans"][0]["scope"]["name"],
        json!("axvora-observability")
    );
}

#[test]
fn child_spans_share_the_trace_and_carry_the_parent() {
    let parent = span("parent");
    let child = Span::child("child", &parent)
        .unwrap_or_else(|error| panic!("{error}"))
        .finish();
    assert_eq!(child.trace_id, parent.trace_id);
    assert_eq!(child.parent_span_id, Some(parent.span_id));
    let encoded = encode_span(&child);
    assert_eq!(encoded["parentSpanId"], json!(parent.span_id.to_hex()));
}

#[test]
fn remote_traceparent_links_a_child_span_across_processes() {
    let parent = span("client");
    let traceparent = parent.traceparent();
    let child = Span::remote_child("server", &traceparent)
        .unwrap_or_else(|error| panic!("{error}"))
        .finish();
    assert_eq!(child.trace_id, parent.trace_id);
    assert_eq!(child.parent_span_id, Some(parent.span_id));
    // The child continues the same trace with a fresh span id of its own.
    assert_ne!(child.span_id, parent.span_id);
    assert_eq!(
        encode_span(&child)["traceId"],
        json!(parent.trace_id.to_hex())
    );
    assert_eq!(
        encode_span(&child)["parentSpanId"],
        json!(parent.span_id.to_hex())
    );
    assert!(traceparent.starts_with("00-") && traceparent.ends_with("-01"));
    assert_eq!(traceparent.len(), 55);
}

#[test]
fn remote_traceparent_is_strictly_bounded() {
    let valid = span("client").traceparent();
    let cases = [
        String::new(),
        "00".to_owned(),
        valid.replace("00-", "01-"),
        valid.to_uppercase(),
        valid.replace('-', ""),
        valid.replace("00-", "ff-"),
        format!("{valid}-extra"),
        format!("{valid}{}", "0".repeat(4096)),
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01".to_owned(),
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01".to_owned(),
    ];
    for case in cases {
        let error = Span::remote_child("server", &case)
            .err()
            .unwrap_or_else(|| panic!("accepted invalid traceparent of {} bytes", case.len()));
        assert_eq!(
            error,
            ObservabilityError::InvalidSpanId("[REDACTED]".to_owned())
        );
    }
}

#[test]
fn encodes_events_errors_and_attribute_types() {
    let span = Span::new("eventful")
        .unwrap_or_else(|error| panic!("{error}"))
        .with_attribute("ratio", AttributeValue::Double(0.5))
        .with_attribute("cached", true)
        .with_attribute(
            "tags",
            AttributeValue::StrArray(vec!["a".to_owned(), "b".to_owned()]),
        )
        .add_event(
            "cache.miss",
            BTreeMap::from([("key".to_owned(), AttributeValue::Str("k1".to_owned()))]),
        )
        .with_status(SpanStatus::Error(Some("boom".to_owned())))
        .finish();
    let encoded = encode_span(&span);
    assert_eq!(encoded["status"]["code"], json!("STATUS_CODE_ERROR"));
    assert_eq!(encoded["status"]["message"], json!("boom"));
    assert!(encoded["events"][0]["timeUnixNano"].is_string());
    assert_eq!(encoded["events"][0]["name"], json!("cache.miss"));
    let attributes = encoded["attributes"]
        .as_array()
        .unwrap_or_else(|| panic!("attributes must be an array"));
    assert!(
        attributes
            .iter()
            .any(|a| a["value"]["doubleValue"] == json!(0.5))
    );
    assert!(
        attributes
            .iter()
            .any(|a| a["value"]["boolValue"] == json!(true))
    );
    assert!(
        attributes
            .iter()
            .any(|a| a["value"]["arrayValue"]["values"][0]["stringValue"] == json!("a"))
    );
}

#[test]
fn ids_are_hex_validated_and_non_zero() {
    let trace = TraceId::generate().unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(TraceId::from_hex(&trace.to_hex()), Ok(trace));
    assert!(TraceId::from_hex("00").is_err());
    assert!(TraceId::from_hex(&"0".repeat(32)).is_err());
    assert!(TraceId::from_hex(&"z".repeat(32)).is_err());
    let span = SpanId::generate().unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(SpanId::from_hex(&span.to_hex()), Ok(span));
    assert!(SpanId::from_hex(&"0".repeat(16)).is_err());
}

#[test]
fn endpoints_require_https_unless_loopback_is_explicit() {
    assert!(OtlpHttpExporter::new("https://collector.example.test:4318", resource()).is_ok());
    assert!(OtlpHttpExporter::new("http://collector.example.test:4318", resource()).is_err());
    assert!(OtlpHttpExporter::new("http://127.0.0.1:4318", resource()).is_err());
    assert!(OtlpHttpExporter::insecure_loopback("http://127.0.0.1:4318", resource()).is_ok());
    assert!(
        OtlpHttpExporter::insecure_loopback("http://collector.example.test:4318", resource())
            .is_err(),
        "the loopback opt-in must not weaken remote endpoints"
    );
    assert!(OtlpHttpExporter::new("ftp://collector", resource()).is_err());
    assert!(Resource::new("  ").is_err());
    let exporter = OtlpHttpExporter::new("https://collector.example.test:4318", resource())
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        exporter.traces_url(),
        "https://collector.example.test:4318/v1/traces"
    );
}

/// Minimal HTTP/1.1 collector that records one request.
async fn serve(listener: TcpListener, captured: Arc<Mutex<Option<(String, String)>>>) {
    let (stream, _) = listener
        .accept()
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let mut content_length = 0usize;
    let mut content_type = String::new();
    loop {
        let mut header = String::new();
        reader
            .read_line(&mut header)
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
            if name.eq_ignore_ascii_case("content-type") {
                content_type = value.trim().to_owned();
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader
        .read_exact(&mut body)
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    *captured.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((request_line.trim().to_owned(), content_type));
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    writer
        .write_all(response.as_bytes())
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    writer
        .flush()
        .await
        .unwrap_or_else(|error| panic!("{error}"));

    // Expose the captured body through the same slot for assertions.
    let body = String::from_utf8_lossy(&body).into_owned();
    if let Some(captured) = captured.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        captured.1.push_str(&format!("\n{body}"));
    }
}

#[tokio::test]
async fn exports_a_batch_to_an_in_process_collector() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|error| panic!("{error}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|error| panic!("{error}"))
        .port();
    let captured = Arc::new(Mutex::new(None));
    let server = tokio::spawn(serve(listener, Arc::clone(&captured)));

    let exporter =
        OtlpHttpExporter::insecure_loopback(format!("http://127.0.0.1:{port}"), resource())
            .unwrap_or_else(|error| panic!("{error}"));
    let processor =
        BatchSpanProcessor::new(exporter, 16, 8).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(processor.add(span("one")), AddOutcome::Queued);
    assert_eq!(processor.add(span("two")), AddOutcome::Queued);
    assert_eq!(
        processor
            .flush()
            .await
            .unwrap_or_else(|error| panic!("{error}")),
        2
    );
    server.await.unwrap_or_else(|error| panic!("{error}"));

    let captured = captured.lock().unwrap_or_else(|e| e.into_inner());
    let (request_line, captured) = captured.as_ref().unwrap_or_else(|| panic!("no request"));
    assert_eq!(request_line, "POST /v1/traces HTTP/1.1");
    let (content_type, body) = captured.split_once('\n').unwrap_or_default();
    assert_eq!(content_type, "application/json");
    let document: Value = serde_json::from_str(body).unwrap_or_else(|error| panic!("{error}"));
    let spans = document["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap_or_else(|| panic!("spans must be an array"));
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0]["name"], json!("one"));
}

#[tokio::test]
async fn queue_is_bounded_and_failed_flushes_are_retained() {
    let exporter = OtlpHttpExporter::new("https://collector.example.test:4318", resource())
        .unwrap_or_else(|error| panic!("{error}"));
    let processor =
        BatchSpanProcessor::new(exporter, 2, 4).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(processor.add(span("a")), AddOutcome::Queued);
    assert_eq!(processor.add(span("b")), AddOutcome::Queued);
    assert_eq!(processor.add(span("c")), AddOutcome::Dropped);
    assert_eq!(processor.dropped(), 1);
    assert_eq!(processor.queued(), 2);

    // The collector host cannot be reached, so the batch must stay queued.
    assert!(processor.flush().await.is_err());
    assert_eq!(processor.queued(), 2);

    assert!(
        BatchSpanProcessor::new(
            OtlpHttpExporter::new("https://collector.example.test:4318", resource())
                .unwrap_or_else(|error| panic!("{error}")),
            0,
            1
        )
        .is_err()
    );
}

#[test]
fn exporter_timeout_is_configurable_and_clamped() {
    let exporter = OtlpHttpExporter::new("https://collector.example.test:4318", resource())
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(exporter.timeout(), DEFAULT_EXPORT_TIMEOUT);

    let clamped_low = exporter
        .clone()
        .with_timeout(Duration::from_millis(1))
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(clamped_low.timeout(), MIN_EXPORT_TIMEOUT);

    let clamped_high = exporter
        .clone()
        .with_timeout(Duration::from_secs(3600))
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(clamped_high.timeout(), MAX_EXPORT_TIMEOUT);

    let exact = exporter
        .with_timeout(Duration::from_secs(30))
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(exact.timeout(), Duration::from_secs(30));
}
