use std::collections::VecDeque;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use crate::ObservabilityError;

use super::{
    exporter::{MAX_BATCH_BYTES, MAX_EXPORT_ENVELOPE_BYTES, MAX_SPAN_BYTES, OtlpHttpExporter},
    model::Span,
};

const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct QueuedSpan {
    span: Span,
    estimated_bytes: usize,
    estimated_memory_bytes: usize,
}

#[derive(Debug, Default)]
struct SpanQueue {
    spans: VecDeque<QueuedSpan>,
    estimated_memory_bytes: usize,
}

struct PendingBatch<'a> {
    queue: &'a Mutex<SpanQueue>,
    dropped: &'a AtomicU64,
    max_queue: usize,
    spans: Option<Vec<QueuedSpan>>,
}

impl PendingBatch<'_> {
    fn export_spans(&self) -> Vec<Span> {
        self.spans
            .as_ref()
            .map(|spans| spans.iter().map(|queued| queued.span.clone()).collect())
            .unwrap_or_default()
    }

    fn len(&self) -> usize {
        self.spans.as_ref().map_or(0, Vec::len)
    }

    fn commit(&mut self) {
        self.spans = None;
    }
}

impl Drop for PendingBatch<'_> {
    fn drop(&mut self) {
        let Some(spans) = self.spans.take() else {
            return;
        };
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for span in spans.into_iter().rev() {
            queue.estimated_memory_bytes = queue
                .estimated_memory_bytes
                .saturating_add(span.estimated_memory_bytes);
            queue.spans.push_front(span);
        }
        while queue.spans.len() > self.max_queue || queue.estimated_memory_bytes > MAX_QUEUE_BYTES {
            if let Some(span) = queue.spans.pop_back() {
                queue.estimated_memory_bytes -= span.estimated_memory_bytes;
            }
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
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
///
/// The processor drops spans estimated above 1 MiB, limits each export batch
/// including resource metadata and the request envelope to 4 MiB, and caps
/// queued span memory at an estimated 16 MiB in addition to `max_queue` and
/// `max_batch`. Export and memory limits use conservative estimates. Export
/// calls are serialized so failed batches retain their queue order. If an
/// export is canceled after the collector accepts it, retrying may duplicate
/// spans because the outcome is ambiguous.
#[derive(Debug)]
pub struct BatchSpanProcessor {
    exporter: OtlpHttpExporter,
    queue: Mutex<SpanQueue>,
    flush_lock: tokio::sync::Mutex<()>,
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
            queue: Mutex::new(SpanQueue::default()),
            flush_lock: tokio::sync::Mutex::new(()),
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
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .spans
            .len()
    }

    /// Queues a span, dropping and counting it when a count or byte limit is
    /// reached, or when the span is estimated above 1 MiB.
    pub fn add(&self, span: Span) -> AddOutcome {
        let estimated_bytes = span.estimated_encoded_size();
        let estimated_memory_bytes = span.estimated_memory_size();
        if estimated_bytes > MAX_SPAN_BYTES || estimated_memory_bytes > MAX_SPAN_BYTES {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return AddOutcome::Dropped;
        }
        let Ok(mut queue) = self.queue.lock() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return AddOutcome::Dropped;
        };
        if queue.spans.len() >= self.max_queue
            || queue
                .estimated_memory_bytes
                .saturating_add(estimated_memory_bytes)
                > MAX_QUEUE_BYTES
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return AddOutcome::Dropped;
        }
        queue.estimated_memory_bytes += estimated_memory_bytes;
        queue.spans.push_back(QueuedSpan {
            span,
            estimated_bytes,
            estimated_memory_bytes,
        });
        AddOutcome::Queued
    }

    /// Exports one batch. On failure or cancellation, spans are restored for a
    /// retry. A collector may already have accepted a request whose outcome is
    /// ambiguous, so retries provide at-least-once delivery and can duplicate
    /// spans.
    pub async fn flush(&self) -> Result<usize, ObservabilityError> {
        let _flush_guard = self.flush_lock.lock().await;
        let max_span_batch_bytes = MAX_BATCH_BYTES
            .saturating_sub(self.exporter.resource().estimated_encoded_size())
            .saturating_sub(MAX_EXPORT_ENVELOPE_BYTES);
        let mut batch = {
            let Ok(mut queue) = self.queue.lock() else {
                return Err(ObservabilityError::Poisoned);
            };
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            while batch.len() < self.max_batch {
                let Some(next) = queue.spans.front() else {
                    break;
                };
                if batch_bytes.saturating_add(next.estimated_bytes) > max_span_batch_bytes {
                    break;
                }
                let Some(next) = queue.spans.pop_front() else {
                    break;
                };
                batch_bytes += next.estimated_bytes;
                queue.estimated_memory_bytes -= next.estimated_memory_bytes;
                batch.push(next);
            }
            PendingBatch {
                queue: &self.queue,
                dropped: &self.dropped,
                max_queue: self.max_queue,
                spans: Some(batch),
            }
        };
        if batch.len() == 0 {
            return Ok(0);
        }
        let spans = batch.export_spans();
        match self.exporter.export(&spans).await {
            Ok(()) => {
                let exported = batch.len();
                batch.commit();
                Ok(exported)
            }
            Err(error) => Err(error),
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
