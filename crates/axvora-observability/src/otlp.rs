//! OTLP/HTTP trace export.
//!
//! Spans are encoded with the OTLP JSON mapping (protobuf JSON encoding) and
//! posted to a collector's `/v1/traces` endpoint. The exporter is deliberately
//! small: [`Span`] is a data record, [`Resource`] carries service identity,
//! [`OtlpHttpExporter`] performs one export call, and [`BatchSpanProcessor`]
//! bounds memory and batches spans.
//!
//! Protocol details that matter for interoperability:
//!
//! - `traceId` and `spanId` are lowercase hex strings.
//! - 64-bit nanosecond timestamps are JSON strings, as proto3 JSON requires.
//! - Enums use their canonical names (`SPAN_KIND_SERVER`, `STATUS_CODE_ERROR`).
//! - A collector's partial success is recorded but never retried, because the
//!   accepted spans would otherwise be duplicated.
//!
//! Exporting is best-effort by design: a failed flush keeps the batch queued
//! for the next attempt and never blocks application work.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use url::Url;

use crate::ObservabilityError;

/// Default OTLP/HTTP traces path.
pub const OTLP_TRACES_PATH: &str = "/v1/traces";

const INSTRUMENTATION_NAME: &str = "axvora-observability";

/// 16-byte trace identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TraceId([u8; 16]);

impl TraceId {
    /// Generates a random, non-zero trace id.
    pub fn generate() -> Result<Self, ObservabilityError> {
        loop {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| ObservabilityError::Entropy)?;
            if bytes.iter().any(|byte| *byte != 0) {
                return Ok(Self(bytes));
            }
        }
    }

    /// Parses a 32-character hex trace id, rejecting the all-zero value.
    pub fn from_hex(value: &str) -> Result<Self, ObservabilityError> {
        let bytes = decode_hex::<16>(value)?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(ObservabilityError::InvalidSpanId(value.to_owned()));
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// 8-byte span identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// Generates a random, non-zero span id.
    pub fn generate() -> Result<Self, ObservabilityError> {
        loop {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).map_err(|_| ObservabilityError::Entropy)?;
            if bytes.iter().any(|byte| *byte != 0) {
                return Ok(Self(bytes));
            }
        }
    }

    /// Parses a 16-character hex span id, rejecting the all-zero value.
    pub fn from_hex(value: &str) -> Result<Self, ObservabilityError> {
        let bytes = decode_hex::<8>(value)?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(ObservabilityError::InvalidSpanId(value.to_owned()));
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], ObservabilityError> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ObservabilityError::InvalidSpanId(value.to_owned()));
    }
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| ObservabilityError::InvalidSpanId(value.to_owned()))?;
    }
    Ok(bytes)
}

/// OTLP span kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SpanKind {
    #[default]
    Internal,
    Server,
    Client,
    Producer,
    Consumer,
}

impl SpanKind {
    fn as_otlp(self) -> &'static str {
        match self {
            Self::Internal => "SPAN_KIND_INTERNAL",
            Self::Server => "SPAN_KIND_SERVER",
            Self::Client => "SPAN_KIND_CLIENT",
            Self::Producer => "SPAN_KIND_PRODUCER",
            Self::Consumer => "SPAN_KIND_CONSUMER",
        }
    }
}

/// OTLP span status.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SpanStatus {
    #[default]
    Unset,
    Ok,
    Error(Option<String>),
}

/// A typed span attribute.
#[derive(Clone, Debug, PartialEq)]
pub enum AttributeValue {
    Str(String),
    Int(i64),
    Double(f64),
    Bool(bool),
    StrArray(Vec<String>),
}

impl From<&str> for AttributeValue {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}

impl From<String> for AttributeValue {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<i64> for AttributeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for AttributeValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// A timestamped span event.
#[derive(Clone, Debug, PartialEq)]
pub struct SpanEvent {
    pub name: String,
    pub time: Timestamp,
    pub attributes: BTreeMap<String, AttributeValue>,
}

/// One completed or in-progress span.
#[derive(Clone, Debug, PartialEq)]
pub struct Span {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub parent_span_id: Option<SpanId>,
    pub name: String,
    pub kind: SpanKind,
    pub start: Timestamp,
    pub end: Timestamp,
    pub attributes: BTreeMap<String, AttributeValue>,
    pub events: Vec<SpanEvent>,
    pub status: SpanStatus,
}

impl Span {
    /// Starts a span now; call [`Span::finish`] when the work ends.
    pub fn new(name: impl Into<String>) -> Result<Self, ObservabilityError> {
        let now = Timestamp::now();
        Ok(Self {
            trace_id: TraceId::generate()?,
            span_id: SpanId::generate()?,
            parent_span_id: None,
            name: name.into(),
            kind: SpanKind::Internal,
            start: now,
            end: now,
            attributes: BTreeMap::new(),
            events: Vec::new(),
            status: SpanStatus::Unset,
        })
    }

    /// Joins an existing trace under `parent`.
    pub fn child(name: impl Into<String>, parent: &Span) -> Result<Self, ObservabilityError> {
        let mut span = Self::new(name)?;
        span.trace_id = parent.trace_id;
        span.parent_span_id = Some(parent.span_id);
        Ok(span)
    }

    pub fn with_kind(mut self, kind: SpanKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn with_attribute(
        mut self,
        name: impl Into<String>,
        value: impl Into<AttributeValue>,
    ) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }

    pub fn with_status(mut self, status: SpanStatus) -> Self {
        self.status = status;
        self
    }

    pub fn add_event(
        mut self,
        name: impl Into<String>,
        attributes: BTreeMap<String, AttributeValue>,
    ) -> Self {
        self.events.push(SpanEvent {
            name: name.into(),
            time: Timestamp::now(),
            attributes,
        });
        self
    }

    /// Marks the span as ended now.
    pub fn finish(mut self) -> Self {
        self.end = Timestamp::now();
        self
    }
}

/// Attributes shared by every span in an export.
#[derive(Clone, Debug, PartialEq)]
pub struct Resource {
    service_name: String,
    attributes: BTreeMap<String, AttributeValue>,
}

impl Resource {
    /// Creates a resource for one service. `service.name` is required by the
    /// OpenTelemetry semantic conventions and must not be empty.
    pub fn new(service_name: impl Into<String>) -> Result<Self, ObservabilityError> {
        let service_name = service_name.into();
        if service_name.trim().is_empty() {
            return Err(ObservabilityError::InvalidResource(
                "service.name must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            service_name,
            attributes: BTreeMap::new(),
        })
    }

    pub fn with_attribute(
        mut self,
        name: impl Into<String>,
        value: impl Into<AttributeValue>,
    ) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }

    fn encode(&self) -> Value {
        let mut attributes = vec![encode_attribute(
            "service.name",
            &AttributeValue::Str(self.service_name.clone()),
        )];
        attributes.extend(
            self.attributes
                .iter()
                .map(|(name, value)| encode_attribute(name, value)),
        );
        json!({ "attributes": attributes })
    }
}

fn encode_attribute(name: &str, value: &AttributeValue) -> Value {
    json!({ "key": name, "value": encode_value(value) })
}

fn encode_value(value: &AttributeValue) -> Value {
    match value {
        AttributeValue::Str(value) => json!({ "stringValue": value }),
        // proto3 JSON encodes 64-bit integers as strings.
        AttributeValue::Int(value) => json!({ "intValue": value.to_string() }),
        AttributeValue::Double(value) => json!({ "doubleValue": value }),
        AttributeValue::Bool(value) => json!({ "boolValue": value }),
        AttributeValue::StrArray(values) => json!({
            "arrayValue": {
                "values": values
                    .iter()
                    .map(|value| json!({ "stringValue": value }))
                    .collect::<Vec<_>>()
            }
        }),
    }
}

fn encode_attributes(attributes: &BTreeMap<String, AttributeValue>) -> Vec<Value> {
    attributes
        .iter()
        .map(|(name, value)| encode_attribute(name, value))
        .collect()
}

/// Encodes one span using the OTLP JSON mapping.
pub fn encode_span(span: &Span) -> Value {
    let mut encoded = json!({
        "traceId": span.trace_id.to_hex(),
        "spanId": span.span_id.to_hex(),
        "name": span.name,
        "kind": span.kind.as_otlp(),
        "startTimeUnixNano": span.start.as_nanosecond().to_string(),
        "endTimeUnixNano": span.end.as_nanosecond().to_string(),
        "attributes": encode_attributes(&span.attributes),
    });
    if let Some(parent) = span.parent_span_id {
        encoded["parentSpanId"] = json!(parent.to_hex());
    }
    if !span.events.is_empty() {
        encoded["events"] = json!(
            span.events
                .iter()
                .map(|event| json!({
                    "timeUnixNano": event.time.as_nanosecond().to_string(),
                    "name": event.name,
                    "attributes": encode_attributes(&event.attributes),
                }))
                .collect::<Vec<_>>()
        );
    }
    match &span.status {
        SpanStatus::Unset => {}
        SpanStatus::Ok => encoded["status"] = json!({ "code": "STATUS_CODE_OK" }),
        SpanStatus::Error(message) => {
            let mut status = json!({ "code": "STATUS_CODE_ERROR" });
            if let Some(message) = message {
                status["message"] = json!(message);
            }
            encoded["status"] = status;
        }
    }
    encoded
}

/// Encodes a batch into an `ExportTraceServiceRequest` JSON document.
pub fn encode_export(resource: &Resource, spans: &[Span]) -> Value {
    json!({
        "resourceSpans": [{
            "resource": resource.encode(),
            "scopeSpans": [{
                "scope": {
                    "name": INSTRUMENTATION_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "spans": spans.iter().map(encode_span).collect::<Vec<_>>(),
            }],
        }],
    })
}

/// Posts OTLP/JSON trace payloads to a collector.
#[derive(Clone, Debug)]
pub struct OtlpHttpExporter {
    traces_url: String,
    resource: Resource,
    client: reqwest::Client,
    rejected: std::sync::Arc<AtomicU64>,
}

impl OtlpHttpExporter {
    /// Creates an exporter. The endpoint must use HTTPS.
    pub fn new(
        endpoint: impl Into<String>,
        resource: Resource,
    ) -> Result<Self, ObservabilityError> {
        Self::build(endpoint.into(), resource, false)
    }

    /// Creates an exporter for a plain-HTTP loopback collector (tests and
    /// local development only). Any non-loopback host is rejected.
    pub fn insecure_loopback(
        endpoint: impl Into<String>,
        resource: Resource,
    ) -> Result<Self, ObservabilityError> {
        Self::build(endpoint.into(), resource, true)
    }

    fn build(
        endpoint: String,
        resource: Resource,
        allow_loopback_http: bool,
    ) -> Result<Self, ObservabilityError> {
        let traces_url = if endpoint.ends_with(OTLP_TRACES_PATH) {
            endpoint
        } else {
            format!("{}{OTLP_TRACES_PATH}", endpoint.trim_end_matches('/'))
        };
        validate_endpoint(&traces_url, allow_loopback_http)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|error| ObservabilityError::Export(error.to_string()))?;
        Ok(Self {
            traces_url,
            resource,
            client,
            rejected: std::sync::Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn traces_url(&self) -> &str {
        &self.traces_url
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    /// Spans the collector reported as rejected (partial success). They are
    /// counted, never retried.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Encodes and sends one batch.
    pub async fn export(&self, spans: &[Span]) -> Result<(), ObservabilityError> {
        if spans.is_empty() {
            return Ok(());
        }
        let body = encode_export(&self.resource, spans);
        let response = self
            .client
            .post(&self.traces_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|error| ObservabilityError::Export(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ObservabilityError::Export(format!(
                "collector returned HTTP {status}"
            )));
        }
        let text = response.text().await.unwrap_or_default();
        if let Some(rejected) = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| value.pointer("/partialSuccess/rejectedSpans").cloned())
        {
            let rejected = rejected
                .as_u64()
                .or_else(|| rejected.as_str().and_then(|value| value.parse().ok()))
                .unwrap_or_default();
            self.rejected.fetch_add(rejected, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn validate_endpoint(endpoint: &str, allow_loopback_http: bool) -> Result<(), ObservabilityError> {
    let url = Url::parse(endpoint)
        .map_err(|_| ObservabilityError::InvalidEndpoint(endpoint.to_owned()))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback && allow_loopback_http => Ok(()),
        _ => Err(ObservabilityError::InvalidEndpoint(endpoint.to_owned())),
    }
}

/// Outcome of queueing a span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddOutcome {
    Queued,
    /// The queue was full; the span was discarded and counted.
    Dropped,
}

/// Bounded batching queue in front of an [`OtlpHttpExporter`].
#[derive(Debug)]
pub struct BatchSpanProcessor {
    exporter: OtlpHttpExporter,
    queue: Mutex<VecDeque<Span>>,
    max_queue: usize,
    max_batch: usize,
    dropped: AtomicU64,
}

impl BatchSpanProcessor {
    pub fn new(
        exporter: OtlpHttpExporter,
        max_queue: usize,
        max_batch: usize,
    ) -> Result<Self, ObservabilityError> {
        if max_queue == 0 || max_batch == 0 {
            return Err(ObservabilityError::InvalidResource(
                "batch sizes must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            exporter,
            queue: Mutex::new(VecDeque::new()),
            max_queue,
            max_batch,
            dropped: AtomicU64::new(0),
        })
    }

    pub fn exporter(&self) -> &OtlpHttpExporter {
        &self.exporter
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn queued(&self) -> usize {
        self.queue.lock().map(|queue| queue.len()).unwrap_or(0)
    }

    /// Queues a span, dropping it (and counting the drop) when full.
    pub fn add(&self, span: Span) -> AddOutcome {
        let Ok(mut queue) = self.queue.lock() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return AddOutcome::Dropped;
        };
        if queue.len() >= self.max_queue {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return AddOutcome::Dropped;
        }
        queue.push_back(span);
        AddOutcome::Queued
    }

    /// Exports one batch. On failure the spans stay queued for a retry.
    pub async fn flush(&self) -> Result<usize, ObservabilityError> {
        let batch: Vec<Span> = {
            let Ok(mut queue) = self.queue.lock() else {
                return Err(ObservabilityError::Poisoned);
            };
            let count = queue.len().min(self.max_batch);
            queue.drain(..count).collect()
        };
        if batch.is_empty() {
            return Ok(0);
        }
        match self.exporter.export(&batch).await {
            Ok(()) => Ok(batch.len()),
            Err(error) => {
                if let Ok(mut queue) = self.queue.lock() {
                    for span in batch.into_iter().rev() {
                        queue.push_front(span);
                    }
                    // Never let a failing collector grow the queue past its bound.
                    while queue.len() > self.max_queue {
                        queue.pop_back();
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(error)
            }
        }
    }

    /// Flushes until the queue is empty or a flush fails.
    pub async fn drain(&self) -> Result<usize, ObservabilityError> {
        let mut exported = 0;
        while self.queued() > 0 {
            exported += self.flush().await?;
        }
        Ok(exported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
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
}
