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
//! - Credential-like resource, span, and event attribute values are replaced
//!   with `[REDACTED]` before encoding.
//! - [`Span::traceparent`] injects and [`Span::remote_child`] extracts the W3C
//!   Trace Context header, so spans link across process boundaries without a
//!   vendor SDK.
//!
//! Exporting is best-effort by design: a failed flush keeps the batch queued
//! for the next attempt and never blocks application work.

mod exporter;
mod model;
mod processor;

pub use exporter::{
    DEFAULT_EXPORT_TIMEOUT, MAX_EXPORT_TIMEOUT, MIN_EXPORT_TIMEOUT, OTLP_TRACES_PATH,
    OtlpHttpExporter,
};
pub use model::{
    AttributeValue, Resource, Span, SpanEvent, SpanId, SpanKind, SpanStatus, TraceId,
    encode_export, encode_span,
};
pub use processor::{AddOutcome, BatchSpanProcessor};

#[cfg(test)]
mod tests;
