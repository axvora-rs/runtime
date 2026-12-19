//! Bounded, redacted in-process history of recent requests.
//!
//! Development hosts record one [`RequestRecord`] per request so dashboards
//! and operators can inspect recent traffic without a CLI round-trip.
//! Records never carry headers, bodies, query strings, or SQL text: only the
//! validated method, matched route template, status, duration, owning service,
//! and bounded query-timing counts. Capacity is hard-bounded; the oldest
//! records are evicted first.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use crate::error::ObservabilityError;

/// Default number of retained request records.
pub const DEFAULT_REQUEST_HISTORY_CAPACITY: usize = 128;
/// Maximum accepted capacity. Development inspection never needs more.
pub const MAX_REQUEST_HISTORY_CAPACITY: usize = 1024;

const MAX_METHOD_LEN: usize = 16;
const MAX_PATH_LEN: usize = 256;
const MAX_SERVICE_LEN: usize = 64;

/// One redacted request observation. Construct via
/// [`RequestRecord::new`], which validates every retained field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestRecord {
    pub method: String,
    /// Matched route template, starting with `/` and carrying no query string
    /// or fragment. Concrete path parameters must not be stored here.
    pub path: String,
    pub status: u16,
    pub duration_us: u64,
    /// Service that handled the request, when attribution is available.
    pub service: Option<String>,
    /// Number of timed database queries observed for this request.
    pub queries: u32,
    /// Timed queries dropped by the per-request capture bound.
    pub queries_omitted: u32,
    /// Development middleware checkpoints reached (for example `csrf.denied`).
    pub checkpoints: u32,
}

type Result<T> = std::result::Result<T, ObservabilityError>;

fn invalid(reason: &str) -> ObservabilityError {
    ObservabilityError::InvalidRequestRecord(reason.to_owned())
}

impl RequestRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        method: impl Into<String>,
        path: impl Into<String>,
        status: u16,
        duration_us: u64,
        service: Option<String>,
        queries: u32,
        queries_omitted: u32,
        checkpoints: u32,
    ) -> Result<Self> {
        let method = method.into();
        if method.is_empty()
            || method.len() > MAX_METHOD_LEN
            || !method
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(invalid("method must be 1-16 uppercase token characters"));
        }
        let path = path.into();
        if !path.starts_with('/')
            || path.len() > MAX_PATH_LEN
            || path.contains(['?', '#', ' ', '\t', '\n', '\r'])
            || path.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(invalid(
                "path must start with /, be at most 256 bytes, and carry no query, fragment, or controls",
            ));
        }
        if !(100..=599).contains(&status) {
            return Err(invalid("status must be an HTTP status code"));
        }
        if let Some(service) = &service
            && (service.is_empty()
                || service.len() > MAX_SERVICE_LEN
                || !service
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
        {
            return Err(invalid("service must be 1-64 [A-Za-z0-9._-] characters"));
        }
        Ok(Self {
            method,
            path,
            status,
            duration_us,
            service,
            queries,
            queries_omitted,
            checkpoints,
        })
    }
}

struct Inner {
    capacity: usize,
    records: VecDeque<RequestRecord>,
}

/// Cloneable bounded ring buffer of [`RequestRecord`]s.
///
/// Clones share one buffer, so a host can hand a clone to its diagnostics
/// layer while retaining its own handle for inspection.
#[derive(Clone)]
pub struct RequestHistory {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for RequestHistory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestHistory")
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .finish()
    }
}

impl Default for RequestHistory {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                capacity: DEFAULT_REQUEST_HISTORY_CAPACITY,
                records: VecDeque::new(),
            })),
        }
    }
}

impl RequestHistory {
    /// Creates an empty history retaining at most `capacity` records.
    /// Capacities outside `1..=1024` are refused.
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 || capacity > MAX_REQUEST_HISTORY_CAPACITY {
            return Err(invalid("capacity must be between 1 and 1024"));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                capacity,
                records: VecDeque::with_capacity(capacity),
            })),
        })
    }

    pub fn capacity(&self) -> usize {
        self.lock().capacity
    }

    pub fn len(&self) -> usize {
        self.lock().records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends one record, evicting the oldest record when full.
    /// Lock poisoning is recovered from (the buffer stays usable) rather
    /// than failing the request path.
    pub fn record(&self, record: RequestRecord) {
        let mut inner = self.lock();
        if inner.records.len() >= inner.capacity {
            inner.records.pop_front();
        }
        inner.records.push_back(record);
    }

    /// The most recent retained records, returned oldest first. `limit` is
    /// clamped to the buffer capacity; `0` returns everything retained.
    pub fn snapshot(&self, limit: usize) -> Vec<RequestRecord> {
        let inner = self.lock();
        let take = if limit == 0 {
            inner.records.len()
        } else {
            limit.min(inner.capacity).min(inner.records.len())
        };
        inner
            .records
            .iter()
            .skip(inner.records.len() - take)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        self.lock().records.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &str) -> RequestRecord {
        RequestRecord::new("GET", path, 200, 42, Some("accounts".to_owned()), 1, 0, 2)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn evicts_oldest_and_snapshots_chronologically() {
        let history = RequestHistory::new(3).unwrap_or_else(|error| panic!("{error}"));
        for path in ["/a", "/b", "/c", "/d"] {
            history.record(record(path));
        }
        assert_eq!(history.len(), 3);
        let all = history.snapshot(0);
        let paths: Vec<&str> = all.iter().map(|record| record.path.as_str()).collect();
        assert_eq!(paths, ["/b", "/c", "/d"]);
        let last_two = history.snapshot(2);
        let latest: Vec<&str> = last_two.iter().map(|record| record.path.as_str()).collect();
        assert_eq!(latest, ["/c", "/d"]);
        assert_eq!(history.snapshot(99).len(), 3);
    }

    #[test]
    fn clones_share_one_buffer() {
        let history = RequestHistory::new(2).unwrap_or_else(|error| panic!("{error}"));
        let clone = history.clone();
        clone.record(record("/x"));
        assert_eq!(history.len(), 1);
        history.clear();
        assert!(clone.is_empty());
    }

    #[test]
    fn invalid_capacity_and_records_are_refused() {
        assert!(RequestHistory::new(0).is_err());
        assert!(RequestHistory::new(MAX_REQUEST_HISTORY_CAPACITY + 1).is_err());
        assert!(
            RequestRecord::new("get", "/", 200, 1, None, 0, 0, 0).is_err(),
            "lowercase method must not be retained"
        );
        assert!(
            RequestRecord::new("GET", "/a?token=secret", 200, 1, None, 0, 0, 0).is_err(),
            "query strings must never enter history"
        );
        assert!(RequestRecord::new("GET", "relative", 200, 1, None, 0, 0, 0).is_err());
        assert!(RequestRecord::new("GET", "/", 99, 1, None, 0, 0, 0).is_err());
        assert!(
            RequestRecord::new("GET", "/", 200, 1, Some("has space".to_owned()), 0, 0, 0).is_err()
        );
    }
}
