use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::{ObservabilityError, sensitive};

const INSTRUMENTATION_NAME: &str = "axvora-observability";

/// W3C Trace Context version emitted in `traceparent` headers.
const TRACE_CONTEXT_VERSION: &str = "00";

/// Sampled flag emitted in `traceparent` headers.
const TRACE_CONTEXT_FLAGS: &str = "01";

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

/// Splits a version-00 `traceparent` into its trace and parent span ids.
///
/// Errors never echo the input: a header is remote, untrusted data and may be
/// arbitrarily long.
fn parse_traceparent(value: &str) -> Result<(TraceId, SpanId), ObservabilityError> {
    let bytes = value.as_bytes();
    let invalid = || ObservabilityError::InvalidSpanId("[REDACTED]".to_owned());
    if bytes.len() != 55
        || &bytes[..3] != b"00-"
        || bytes[35] != b'-'
        || bytes[52] != b'-'
        || !bytes[3..35].iter().all(is_lower_hex)
        || !bytes[36..52].iter().all(is_lower_hex)
        || !bytes[53..55].iter().all(is_lower_hex)
    {
        return Err(invalid());
    }
    let trace_id = TraceId::from_hex(&value[3..35]).map_err(|_| invalid())?;
    let parent_span_id = SpanId::from_hex(&value[36..52]).map_err(|_| invalid())?;
    Ok((trace_id, parent_span_id))
}

fn is_lower_hex(byte: &u8) -> bool {
    matches!(*byte, b'0'..=b'9' | b'a'..=b'f')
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

    /// Joins a trace received from another process through a W3C
    /// `traceparent` header value.
    ///
    /// The new span keeps the remote trace id and records the remote span id
    /// as its parent, so a collector can link spans emitted by different
    /// services. Only the exact 55-byte version-00 form is accepted: the value
    /// is validated as a whole and rejected, never truncated, so an oversized
    /// or malformed header cannot grow the span or smuggle arbitrary text into
    /// it. `tracestate` is opaque vendor data and stays with the caller.
    pub fn remote_child(
        name: impl Into<String>,
        traceparent: &str,
    ) -> Result<Self, ObservabilityError> {
        let (trace_id, parent_span_id) = parse_traceparent(traceparent)?;
        let mut span = Self::new(name)?;
        span.trace_id = trace_id;
        span.parent_span_id = Some(parent_span_id);
        Ok(span)
    }

    /// Renders this span as a W3C `traceparent` header value for a downstream
    /// request. The receiving service uses [`Span::remote_child`] to continue
    /// the trace.
    pub fn traceparent(&self) -> String {
        format!(
            "{TRACE_CONTEXT_VERSION}-{}-{}-{TRACE_CONTEXT_FLAGS}",
            self.trace_id.to_hex(),
            self.span_id.to_hex()
        )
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

    pub(super) fn estimated_encoded_size(&self) -> usize {
        estimated_span_size(self, false)
    }

    pub(super) fn estimated_memory_size(&self) -> usize {
        estimated_span_size(self, true)
    }
}

fn estimated_span_size(span: &Span, use_capacity: bool) -> usize {
    let mut size = 512usize
        .saturating_add(escaped_size(&span.name, use_capacity))
        .saturating_add(estimated_attributes_size(&span.attributes, use_capacity));
    size = size.saturating_add(
        span.events
            .len()
            .max(if use_capacity {
                span.events.capacity()
            } else {
                0
            })
            .saturating_mul(96),
    );
    for event in &span.events {
        size = size
            .saturating_add(escaped_size(&event.name, use_capacity))
            .saturating_add(estimated_attributes_size(&event.attributes, use_capacity));
    }
    if let SpanStatus::Error(Some(message)) = &span.status {
        size = size
            .saturating_add(32)
            .saturating_add(escaped_size(message, use_capacity));
    }
    size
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

    pub(super) fn estimated_encoded_size(&self) -> usize {
        256usize
            .saturating_add(escaped_size(&self.service_name, false))
            .saturating_add(estimated_attributes_size(&self.attributes, false))
    }

    pub(super) fn estimated_memory_size(&self) -> usize {
        256usize
            .saturating_add(escaped_size(&self.service_name, true))
            .saturating_add(estimated_attributes_size(&self.attributes, true))
    }
}

fn escaped_size(value: &String, use_capacity: bool) -> usize {
    let bytes = if use_capacity {
        value.capacity()
    } else {
        value.len()
    };
    bytes.saturating_mul(6)
}

fn estimated_attributes_size(
    attributes: &BTreeMap<String, AttributeValue>,
    use_capacity: bool,
) -> usize {
    let node_allowance = if use_capacity && !attributes.is_empty() {
        512usize
    } else {
        0
    };
    attributes
        .iter()
        .fold(node_allowance, |size, (name, value)| {
            size.saturating_add(if use_capacity { 128 } else { 64 })
                .saturating_add(escaped_size(name, use_capacity))
                .saturating_add(estimated_value_size(value, use_capacity))
        })
}

fn estimated_value_size(value: &AttributeValue, use_capacity: bool) -> usize {
    match value {
        AttributeValue::Str(value) => 16usize.saturating_add(escaped_size(value, use_capacity)),
        AttributeValue::Int(_) | AttributeValue::Double(_) => 32,
        AttributeValue::Bool(_) => 16,
        AttributeValue::StrArray(values) => {
            let count = if use_capacity {
                values.capacity()
            } else {
                values.len()
            };
            values.iter().fold(
                32usize.saturating_add(count.saturating_mul(24)),
                |size, value| size.saturating_add(escaped_size(value, use_capacity)),
            )
        }
    }
}

fn encode_attribute(name: &str, value: &AttributeValue) -> Value {
    let encoded_value = if sensitive::is_sensitive(name, &[]) {
        encode_value(&AttributeValue::Str(sensitive::REDACTED.to_owned()))
    } else {
        encode_value(value)
    };
    json!({ "key": name, "value": encoded_value })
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
