use std::time::Duration;
use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::Value;
use url::Url;

use crate::ObservabilityError;

use super::model::{Resource, Span, encode_export};

/// Default OTLP/HTTP traces path.
pub const OTLP_TRACES_PATH: &str = "/v1/traces";

/// Default per-request export timeout.
pub const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Lowest timeout accepted by [`OtlpHttpExporter::with_timeout`]. Shorter
/// deadlines cannot complete a TLS handshake reliably.
pub const MIN_EXPORT_TIMEOUT: Duration = Duration::from_millis(100);

/// Highest timeout accepted by [`OtlpHttpExporter::with_timeout`]. Bounds how
/// long a stalled collector can hold an export task.
pub const MAX_EXPORT_TIMEOUT: Duration = Duration::from_secs(300);

const MAX_PARTIAL_SUCCESS_RESPONSE_BYTES: usize = 64 * 1024;
pub(super) const MAX_SPAN_BYTES: usize = 1024 * 1024;
pub(super) const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_EXPORT_ENVELOPE_BYTES: usize = 1024;
const MAX_RESOURCE_BYTES: usize = 1024 * 1024;

/// Posts OTLP/JSON trace payloads to a collector.
#[derive(Clone)]
pub struct OtlpHttpExporter {
    traces_url: String,
    resource: Resource,
    client: reqwest::Client,
    timeout: Duration,
    rejected: std::sync::Arc<AtomicU64>,
}

impl fmt::Debug for OtlpHttpExporter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpHttpExporter")
            .field("traces_url", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("rejected", &self.rejected())
            .finish_non_exhaustive()
    }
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
        if resource.estimated_encoded_size() > MAX_RESOURCE_BYTES
            || resource.estimated_memory_size() > MAX_RESOURCE_BYTES
        {
            return Err(ObservabilityError::InvalidResource(
                "resource exceeds the 1 MiB OTLP export limit".to_owned(),
            ));
        }
        let traces_url = if endpoint.ends_with(OTLP_TRACES_PATH) {
            endpoint
        } else {
            format!("{}{OTLP_TRACES_PATH}", endpoint.trim_end_matches('/'))
        };
        validate_endpoint(&traces_url, allow_loopback_http)?;
        let client = build_client(DEFAULT_EXPORT_TIMEOUT)?;
        Ok(Self {
            traces_url,
            resource,
            client,
            timeout: DEFAULT_EXPORT_TIMEOUT,
            rejected: std::sync::Arc::new(AtomicU64::new(0)),
        })
    }

    /// Overrides the per-request timeout, clamped to
    /// [`MIN_EXPORT_TIMEOUT`]..=[`MAX_EXPORT_TIMEOUT`].
    ///
    /// Clamping keeps a misconfigured deadline from either making every export
    /// fail or letting a stalled collector hold a task indefinitely.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, ObservabilityError> {
        let timeout = timeout.clamp(MIN_EXPORT_TIMEOUT, MAX_EXPORT_TIMEOUT);
        self.client = build_client(timeout)?;
        self.timeout = timeout;
        Ok(self)
    }

    /// Active per-request timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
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
        let mut estimated_bytes = self
            .resource
            .estimated_encoded_size()
            .saturating_add(MAX_EXPORT_ENVELOPE_BYTES);
        for span in spans {
            let span_bytes = span.estimated_encoded_size();
            if span_bytes > MAX_SPAN_BYTES {
                return Err(ObservabilityError::Export(
                    "span exceeds the 1 MiB OTLP export limit".to_owned(),
                ));
            }
            estimated_bytes = estimated_bytes.saturating_add(span_bytes);
            if estimated_bytes > MAX_BATCH_BYTES {
                return Err(ObservabilityError::Export(
                    "batch exceeds the 4 MiB OTLP export limit".to_owned(),
                ));
            }
        }
        let body = encode_export(&self.resource, spans);
        let mut response = self
            .client
            .post(&self.traces_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| ObservabilityError::Export("request failed".to_owned()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ObservabilityError::Export(format!(
                "collector returned HTTP {status}"
            )));
        }

        // A successful status means the collector accepted the export. Never
        // turn a response-body problem into a retry: that could duplicate spans.
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PARTIAL_SUCCESS_RESPONSE_BYTES as u64)
        {
            return Ok(());
        }
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            if chunk.len() > MAX_PARTIAL_SUCCESS_RESPONSE_BYTES - body.len() {
                return Ok(());
            }
            body.extend_from_slice(&chunk);
        }
        if let Some(rejected) = serde_json::from_slice::<Value>(&body)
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

fn build_client(timeout: Duration) -> Result<reqwest::Client, ObservabilityError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|error| ObservabilityError::Export(error.to_string()))
}

fn validate_endpoint(endpoint: &str, allow_loopback_http: bool) -> Result<(), ObservabilityError> {
    let url = Url::parse(endpoint)
        .map_err(|_| ObservabilityError::InvalidEndpoint("[REDACTED]".to_owned()))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ObservabilityError::InvalidEndpoint("[REDACTED]".to_owned()));
    }
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback && allow_loopback_http => Ok(()),
        _ => Err(ObservabilityError::InvalidEndpoint("[REDACTED]".to_owned())),
    }
}
