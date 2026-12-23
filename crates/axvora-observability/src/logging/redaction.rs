//! Field-level redaction for known-sensitive keys.
//!
//! The wrapper sits between the event/span and the format-specific field
//! formatter, so the JSON, compact, and pretty layouts stay intact and only
//! the value changes. Redaction is always on: a field that looks like a
//! credential is replaced with [`redaction::REDACTED`] before any formatter
//! sees it.
//!
//! This guards structured fields. Secrets interpolated into a message string
//! (`info!("token={token}")`) are still the caller's responsibility.

use std::fmt;
use std::io;
use std::sync::Arc;

use axvora_core::{DlpDecision, DlpPolicy};
use tracing::field::Field;
use tracing_subscriber::field::{MakeVisitor, Visit, VisitFmt, VisitOutput};
use tracing_subscriber::fmt::MakeWriter;

use crate::sensitive::is_sensitive as matches_sensitive;

/// Replacement emitted in place of a sensitive value.
pub(super) use crate::sensitive::REDACTED;

/// Normalizes a field name or fragment for delimiter-insensitive matching.
///
/// Alphanumeric runs are lowercased and every other run of characters
/// collapses to a single `_`, so `Session-Key`, `session_key`, and
/// `sessionKey` normalize to `session_key`.
pub(super) fn normalize_fragment(value: &str) -> String {
    crate::sensitive::normalize_fragment(value)
}

/// Returns `true` when a field name denotes secret material.
#[cfg(test)]
pub(super) fn is_sensitive(field_name: &str) -> bool {
    is_sensitive_with(field_name, &[])
}

/// Returns `true` when a field name matches the built-in list or one of
/// the caller-supplied fragments.
pub(super) fn is_sensitive_with(field_name: &str, extra: &[String]) -> bool {
    matches_sensitive(field_name, extra)
}

/// Value written when DLP blocks a field.
const DLP_BLOCKED: &str = "[BLOCKED:dlp]";

/// Applies a DLP policy to one value. Returns `None` when the value is allowed.
fn dlp_value(policy: &DlpPolicy, value: &str) -> Option<String> {
    // A failed inspection (for example an oversized value) must never log the
    // value verbatim: treat any error as a block.
    let inspection = match policy.inspect(value) {
        Ok(inspection) => inspection,
        Err(_) => return Some(DLP_BLOCKED.to_owned()),
    };
    match inspection.decision(policy) {
        DlpDecision::Allow => None,
        DlpDecision::Redact => Some(
            inspection
                .redact(policy, value)
                .unwrap_or_else(|_| DLP_BLOCKED.to_owned()),
        ),
        DlpDecision::Block => Some(DLP_BLOCKED.to_owned()),
    }
}

/// [`MakeVisitor`] wrapper that redacts sensitive fields before delegation.
pub(super) struct Redacting<M> {
    inner: M,
    sensitive: Arc<[String]>,
    dlp: Option<Arc<DlpPolicy>>,
}

impl<M> Redacting<M> {
    pub(super) fn new(inner: M, sensitive: Arc<[String]>, dlp: Option<Arc<DlpPolicy>>) -> Self {
        Self {
            inner,
            sensitive,
            dlp,
        }
    }
}

impl<T, M> MakeVisitor<T> for Redacting<M>
where
    M: MakeVisitor<T>,
{
    type Visitor = RedactingVisitor<M::Visitor>;

    fn make_visitor(&self, target: T) -> Self::Visitor {
        RedactingVisitor {
            inner: self.inner.make_visitor(target),
            sensitive: Arc::clone(&self.sensitive),
            dlp: self.dlp.clone(),
        }
    }
}

/// Visitor wrapper that replaces sensitive values with [`REDACTED`].
pub(super) struct RedactingVisitor<V> {
    inner: V,
    sensitive: Arc<[String]>,
    dlp: Option<Arc<DlpPolicy>>,
}

impl<V> RedactingVisitor<V> {
    /// Records the placeholder instead of the real value.
    fn redact(&mut self, field: &Field)
    where
        V: Visit,
    {
        self.inner.record_str(field, REDACTED);
    }

    fn sensitive(&self, field: &Field) -> bool {
        is_sensitive_with(field.name(), &self.sensitive)
    }
}

impl<V: Visit> Visit for RedactingVisitor<V> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_f64(field, value);
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_i64(field, value);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_u64(field, value);
        }
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_i128(field, value);
        }
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_u128(field, value);
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_bool(field, value);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if self.sensitive(field) {
            self.redact(field);
        } else if let Some(dlp) = &self.dlp
            && let Some(redacted) = dlp_value(dlp, value)
        {
            self.inner.record_str(field, &redacted);
        } else {
            self.inner.record_str(field, value);
        }
    }

    fn record_bytes(&mut self, field: &Field, value: &[u8]) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_bytes(field, value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if self.sensitive(field) {
            self.redact(field);
        } else {
            self.inner.record_error(field, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.sensitive(field) {
            self.redact(field);
        } else if let Some(dlp) = &self.dlp {
            let rendered = format!("{value:?}");
            match dlp_value(dlp, &rendered) {
                Some(redacted) => self.inner.record_str(field, &redacted),
                None => self.inner.record_debug(field, value),
            }
        } else {
            self.inner.record_debug(field, value);
        }
    }
}

impl<V, Out> VisitOutput<Out> for RedactingVisitor<V>
where
    V: VisitOutput<Out>,
{
    fn finish(self) -> Out {
        self.inner.finish()
    }
}

impl<V: VisitFmt> VisitFmt for RedactingVisitor<V> {
    fn writer(&mut self) -> &mut dyn fmt::Write {
        self.inner.writer()
    }
}

/// Bounds the per-record allocation used to sanitize JSON output.
const MAX_LOG_RECORD_BYTES: usize = 64 * 1024;
const OVERSIZED_JSON_RECORD: &[u8] = b"{\"error\":\"oversized log record redacted\"}\n";
const INVALID_JSON_RECORD: &[u8] = b"{\"error\":\"invalid log record redacted\"}\n";

/// [`MakeWriter`] wrapper that redacts newline-delimited JSON records.
pub(super) struct RedactingMakeWriter<W> {
    inner: W,
    sensitive: Arc<[String]>,
    dlp: Option<Arc<DlpPolicy>>,
}

impl<W> RedactingMakeWriter<W> {
    /// Redacts one JSON object per line.
    pub(super) fn json(inner: W, sensitive: Arc<[String]>, dlp: Option<Arc<DlpPolicy>>) -> Self {
        Self {
            inner,
            sensitive,
            dlp,
        }
    }
}

impl<'w, W> MakeWriter<'w> for RedactingMakeWriter<W>
where
    W: MakeWriter<'w>,
{
    type Writer = RedactingWriter<W::Writer>;

    fn make_writer(&'w self) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer(),
            buffer: Vec::new(),
            sensitive: Arc::clone(&self.sensitive),
            dlp: self.dlp.clone(),
            discarding_oversized_record: false,
        }
    }
}

/// Line-buffering writer that rewrites complete records.
pub(super) struct RedactingWriter<W> {
    inner: W,
    buffer: Vec<u8>,
    sensitive: Arc<[String]>,
    dlp: Option<Arc<DlpPolicy>>,
    discarding_oversized_record: bool,
}

impl<W: io::Write> RedactingWriter<W> {
    fn drain_lines(&mut self) -> io::Result<()> {
        while let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=end).collect();
            self.write_redacted_line(&line)?;
        }
        Ok(())
    }

    fn write_redacted_line(&mut self, line: &[u8]) -> io::Result<()> {
        self.inner.write_all(&redact_json_line(
            line,
            &self.sensitive,
            self.dlp.as_deref(),
        ))
    }
}

impl<W: io::Write> io::Write for RedactingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let input_len = buffer.len();
        let mut remaining = buffer;
        while !remaining.is_empty() {
            if self.discarding_oversized_record {
                if let Some(end) = remaining.iter().position(|byte| *byte == b'\n') {
                    self.inner.write_all(OVERSIZED_JSON_RECORD)?;
                    self.discarding_oversized_record = false;
                    remaining = &remaining[end + 1..];
                    continue;
                }
                return Ok(input_len);
            }

            if let Some(end) = remaining.iter().position(|byte| *byte == b'\n') {
                let record_len = end + 1;
                if self.buffer.len() + record_len > MAX_LOG_RECORD_BYTES {
                    self.buffer.clear();
                    self.inner.write_all(OVERSIZED_JSON_RECORD)?;
                } else {
                    self.buffer.extend_from_slice(&remaining[..record_len]);
                    self.drain_lines()?;
                }
                remaining = &remaining[record_len..];
            } else {
                if self.buffer.len() + remaining.len() > MAX_LOG_RECORD_BYTES {
                    self.buffer.clear();
                    self.discarding_oversized_record = true;
                } else {
                    self.buffer.extend_from_slice(remaining);
                }
                break;
            }
        }
        Ok(input_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.discarding_oversized_record {
            self.inner.write_all(OVERSIZED_JSON_RECORD)?;
            self.discarding_oversized_record = false;
        } else if !self.buffer.is_empty() {
            let remainder = std::mem::take(&mut self.buffer);
            self.write_redacted_line(&remainder)?;
        }
        self.inner.flush()
    }
}

/// Redacts a single newline-terminated JSON record, preserving the newline.
fn redact_json_line(line: &[u8], sensitive: &[String], dlp: Option<&DlpPolicy>) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(line) else {
        return INVALID_JSON_RECORD.to_vec();
    };
    let Ok(mut value) = serde_json::from_str(text.trim_end_matches('\n')) else {
        return INVALID_JSON_RECORD.to_vec();
    };
    redact_value(&mut value, sensitive);
    if let Some(dlp) = dlp {
        redact_dlp_value(&mut value, dlp);
    }
    match serde_json::to_string(&value) {
        Ok(mut rendered) => {
            rendered.push('\n');
            rendered.into_bytes()
        }
        Err(_) => INVALID_JSON_RECORD.to_vec(),
    }
}

/// Recursively applies content DLP to string values.
fn redact_dlp_value(value: &mut serde_json::Value, dlp: &DlpPolicy) {
    match value {
        serde_json::Value::String(text) => {
            if let Some(redacted) = dlp_value(dlp, text) {
                *text = redacted;
            }
        }
        serde_json::Value::Object(map) => {
            for child in map.values_mut() {
                redact_dlp_value(child, dlp);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_dlp_value(item, dlp);
            }
        }
        _ => {}
    }
}

/// Recursively replaces the values of sensitive object keys.
fn redact_value(value: &mut serde_json::Value, sensitive: &[String]) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_sensitive_with(key, sensitive) {
                    *child = serde_json::Value::String(REDACTED.to_owned());
                } else {
                    redact_value(child, sensitive);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_value(item, sensitive);
            }
        }
        _ => {}
    }
}
