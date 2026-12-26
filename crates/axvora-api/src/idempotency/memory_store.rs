use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::http::StatusCode;

use super::types::IdempotencyKey;

const DEFAULT_MAX_ENTRIES: usize = 4096;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_IN_FLIGHT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_STORE_ENTRIES: usize = 1_000_000;
const MAX_STORE_RESPONSE_BYTES: usize = 1024 * 1024 * 1024;
const MAX_RETENTION: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// A fully buffered response that can be replayed.
#[derive(Clone, Eq, PartialEq)]
pub struct StoredResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for StoredResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The result of claiming an idempotency key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BeginOutcome {
    /// First use: execute the request and complete the key afterwards.
    Proceed,
    /// The same request is still running.
    InFlight,
    /// The same request already completed: replay this response.
    Replay(StoredResponse),
    /// The key was reused with a different request.
    Conflict,
    /// The store has reached its configured entry capacity.
    Full,
    /// The operation ran, but its response could not be safely retained.
    Unreplayable,
}

/// Durable or in-memory storage for idempotency records.
pub trait IdempotencyStore: Send + Sync {
    /// Claims a key for `fingerprint`, returning what the caller should do.
    fn begin(&self, key: &IdempotencyKey, fingerprint: &str) -> BeginOutcome;
    /// Stores the response for a key previously claimed with [`Self::begin`].
    fn complete(&self, key: &IdempotencyKey, response: StoredResponse);
    /// Stores replay-safe headers alongside a response. Existing stores remain
    /// source-compatible and may ignore headers until they implement replay.
    fn complete_with_headers(
        &self,
        key: &IdempotencyKey,
        response: StoredResponse,
        headers: Vec<(String, String)>,
    ) {
        let _ = headers;
        self.complete(key, response);
    }
    /// Returns headers stored with a completed response. Defaults to no extra
    /// headers for stores that only implement the original response contract.
    fn replay_headers(&self, _key: &IdempotencyKey, _fingerprint: &str) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Releases a claimed key without storing a response.
    fn abandon(&self, key: &IdempotencyKey);

    /// Marks an in-flight operation as unsafe to retry after its outcome could
    /// not be retained. The default caches a stable conflict response so older
    /// store implementations also avoid silently re-executing the operation.
    fn mark_unreplayable(&self, key: &IdempotencyKey) {
        self.complete(
            key,
            StoredResponse {
                status: StatusCode::CONFLICT.as_u16(),
                content_type: Some("application/problem+json".to_owned()),
                body: b"{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,\"detail\":\"The request outcome could not be retained. Reconcile it before retrying.\"}".to_vec(),
            },
        );
    }

    /// Reports whether a completed response is available for this exact
    /// scoped key and fingerprint. Existing implementations remain compatible.
    fn is_replayable(&self, _key: &IdempotencyKey, _fingerprint: &str) -> bool {
        true
    }
}

enum Entry {
    InFlight {
        fingerprint: String,
        expires_at: Instant,
    },
    Completed {
        fingerprint: String,
        response: StoredResponse,
        headers: Vec<(String, String)>,
        expires_at: Instant,
    },
    Unreplayable {
        fingerprint: String,
        expires_at: Instant,
    },
}

impl Entry {
    #[allow(dead_code)]
    fn expires_at(&self) -> Instant {
        match self {
            Self::InFlight { expires_at, .. }
            | Self::Completed { expires_at, .. }
            | Self::Unreplayable { expires_at, .. } => *expires_at,
        }
    }
}

#[derive(Default)]
struct MemoryStoreState {
    entries: BTreeMap<Arc<str>, Entry>,
    // Exactly one deadline per terminal entry. Equal deadlines must not coalesce.
    expirations: BTreeSet<(Instant, Arc<str>)>,
    response_bytes: usize,
}

/// In-memory idempotency store with bounded entries, response storage, and TTL.
///
/// Defaults allow 4,096 entries, 64 MiB of retained response bytes, retain
/// completed records for 24 hours, and mark in-flight claims unreplayable after
/// 10 minutes. Capacity exhaustion rejects new keyed requests with `503`;
/// responses that cannot fit become unreplayable tombstones until expiry, so
/// retries do not execute the handler again.
pub struct MemoryIdempotencyStore {
    state: Mutex<MemoryStoreState>,
    max_entries: usize,
    max_response_bytes: usize,
    retention: Duration,
    in_flight_ttl: Duration,
}

impl fmt::Debug for MemoryIdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryIdempotencyStore")
            .field("max_entries", &self.max_entries)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("retention", &self.retention)
            .field("in_flight_ttl", &self.in_flight_ttl)
            .finish_non_exhaustive()
    }
}

impl MemoryIdempotencyStore {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MemoryStoreState::default()),
            max_entries: DEFAULT_MAX_ENTRIES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            retention: DEFAULT_RETENTION,
            in_flight_ttl: DEFAULT_IN_FLIGHT_TTL,
        }
    }

    /// Creates a store with explicit hard limits. In-flight entries count
    /// toward `max_entries`; completed responses expire after `retention`, and
    /// in-flight claims become unreplayable after a 10-minute safety TTL.
    /// Maximum supported settings are 1,000,000 entries, 1 GiB of response
    /// bytes, and 365 days of retention.
    pub fn with_limits(
        max_entries: usize,
        max_response_bytes: usize,
        retention: Duration,
    ) -> Result<Self, IdempotencyStoreConfigError> {
        Self::with_limits_and_in_flight_ttl(
            max_entries,
            max_response_bytes,
            retention,
            DEFAULT_IN_FLIGHT_TTL,
        )
    }

    /// Creates a store with explicit hard limits and an in-flight safety TTL.
    ///
    /// In-flight entries expire as unreplayable tombstones (never as
    /// `Proceed`) so a stuck or lost handler cannot leak capacity or allow a
    /// duplicate execution after its outcome is unknown.
    pub fn with_limits_and_in_flight_ttl(
        max_entries: usize,
        max_response_bytes: usize,
        retention: Duration,
        in_flight_ttl: Duration,
    ) -> Result<Self, IdempotencyStoreConfigError> {
        if max_entries == 0
            || max_entries > MAX_STORE_ENTRIES
            || max_response_bytes == 0
            || max_response_bytes > MAX_STORE_RESPONSE_BYTES
            || retention.is_zero()
            || retention > MAX_RETENTION
            || in_flight_ttl.is_zero()
            || in_flight_ttl > MAX_RETENTION
        {
            return Err(IdempotencyStoreConfigError);
        }
        Ok(Self {
            state: Mutex::new(MemoryStoreState::default()),
            max_entries,
            max_response_bytes,
            retention,
            in_flight_ttl,
        })
    }

    fn state(&self) -> MutexGuard<'_, MemoryStoreState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn len(&self) -> usize {
        self.state().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn begin_at(
        &self,
        key: &IdempotencyKey,
        fingerprint: &str,
        now: Instant,
    ) -> BeginOutcome {
        let fingerprint_key = fingerprint;
        let mut state = self.state();
        state.prune_expired(now);
        match state.entries.get(key.as_str()) {
            None if state.entries.len() >= self.max_entries => BeginOutcome::Full,
            None => {
                let expires_at = now + self.in_flight_ttl;
                let key = Arc::from(key.as_str());
                state.expirations.insert((expires_at, Arc::clone(&key)));
                state.entries.insert(
                    key,
                    Entry::InFlight {
                        fingerprint: fingerprint.to_owned(),
                        expires_at,
                    },
                );
                BeginOutcome::Proceed
            }
            Some(Entry::InFlight {
                fingerprint: active,
                ..
            }) => {
                if active == fingerprint {
                    BeginOutcome::InFlight
                } else {
                    BeginOutcome::Conflict
                }
            }
            Some(Entry::Unreplayable {
                fingerprint: active,
                ..
            }) => {
                if active == fingerprint {
                    BeginOutcome::Unreplayable
                } else {
                    BeginOutcome::Conflict
                }
            }
            Some(Entry::Completed {
                fingerprint,
                response,
                ..
            }) => {
                if fingerprint == fingerprint_key {
                    BeginOutcome::Replay(response.clone())
                } else {
                    BeginOutcome::Conflict
                }
            }
        }
    }

    pub(super) fn complete_at(&self, key: &IdempotencyKey, response: StoredResponse, now: Instant) {
        self.complete_with_headers_at(key, response, Vec::new(), now);
    }

    pub(super) fn complete_with_headers_at(
        &self,
        key: &IdempotencyKey,
        response: StoredResponse,
        headers: Vec<(String, String)>,
        now: Instant,
    ) {
        let response_bytes = stored_response_bytes(&response, &headers);
        let mut state = self.state();
        state.prune_expired(now);
        let fits = response_bytes <= self.max_response_bytes.saturating_sub(state.response_bytes);
        let completed = state.finish(key, now + self.retention, |fingerprint| {
            if fits {
                Entry::Completed {
                    fingerprint,
                    expires_at: Instant::now() + self.retention,
                    response,
                    headers,
                }
            } else {
                Entry::Unreplayable {
                    fingerprint,
                    expires_at: Instant::now() + self.retention,
                }
            }
        });
        if completed && fits {
            state.response_bytes += response_bytes;
        }
    }
}

impl Default for MemoryIdempotencyStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Invalid memory-store capacity or retention settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("idempotency store limits or retention are outside the supported bounds")]
pub struct IdempotencyStoreConfigError;

fn stored_response_bytes(response: &StoredResponse, headers: &[(String, String)]) -> usize {
    response
        .body
        .len()
        .saturating_add(response.content_type.as_ref().map_or(0, String::len))
        .saturating_add(headers.iter().fold(0usize, |total, (name, value)| {
            total.saturating_add(name.len()).saturating_add(value.len())
        }))
}

impl MemoryStoreState {
    fn finish(
        &mut self,
        key: &IdempotencyKey,
        deadline: Instant,
        build: impl FnOnce(String) -> Entry,
    ) -> bool {
        let Some((key, Entry::InFlight { fingerprint, .. })) =
            self.entries.get_key_value(key.as_str())
        else {
            return false;
        };
        let key = Arc::clone(key);
        let entry = build(fingerprint.clone());
        self.expirations.insert((deadline, Arc::clone(&key)));
        self.entries.insert(key, entry);
        true
    }

    fn prune_expired(&mut self, now: Instant) {
        while self
            .expirations
            .first()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let Some((_, key)) = self.expirations.pop_first() else {
                break;
            };
            if let Some(Entry::Completed {
                response, headers, ..
            }) = self.entries.remove(&key)
            {
                self.response_bytes -= stored_response_bytes(&response, &headers);
            }
        }
    }
}

impl IdempotencyStore for MemoryIdempotencyStore {
    fn begin(&self, key: &IdempotencyKey, fingerprint: &str) -> BeginOutcome {
        self.begin_at(key, fingerprint, Instant::now())
    }

    fn complete(&self, key: &IdempotencyKey, response: StoredResponse) {
        self.complete_at(key, response, Instant::now());
    }

    fn complete_with_headers(
        &self,
        key: &IdempotencyKey,
        response: StoredResponse,
        headers: Vec<(String, String)>,
    ) {
        self.complete_with_headers_at(key, response, headers, Instant::now());
    }

    fn replay_headers(&self, key: &IdempotencyKey, fingerprint: &str) -> Vec<(String, String)> {
        let mut state = self.state();
        state.prune_expired(Instant::now());
        let fingerprint_key = fingerprint;
        match state.entries.get(key.as_str()) {
            Some(Entry::Completed {
                fingerprint,
                headers,
                ..
            }) if fingerprint == fingerprint_key => headers.clone(),
            _ => Vec::new(),
        }
    }

    fn abandon(&self, key: &IdempotencyKey) {
        let mut state = self.state();
        if matches!(
            state.entries.get(key.as_str()),
            Some(Entry::InFlight { .. })
        ) {
            state.entries.remove(key.as_str());
        }
    }

    fn mark_unreplayable(&self, key: &IdempotencyKey) {
        let mut state = self.state();
        state.finish(key, Instant::now() + self.retention, |fingerprint| {
            Entry::Unreplayable {
                fingerprint,
                expires_at: Instant::now() + self.retention,
            }
        });
    }

    fn is_replayable(&self, key: &IdempotencyKey, fingerprint: &str) -> bool {
        let mut state = self.state();
        state.prune_expired(Instant::now());
        let fingerprint_key = fingerprint;
        matches!(
            state.entries.get(key.as_str()),
            Some(Entry::Completed { fingerprint, .. }) if fingerprint == fingerprint_key
        )
    }
}
