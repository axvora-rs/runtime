use std::time::{Duration, Instant};

use super::*;

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::parse(value).unwrap_or_else(|error| panic!("{error}"))
}

fn response(size: usize) -> StoredResponse {
    StoredResponse {
        status: 201,
        content_type: None,
        body: vec![73; size],
    }
}

#[test]
fn diagnostics_hide_request_keys_fingerprints_and_retained_content() {
    let store = MemoryIdempotencyStore::new();
    let key = key("private-key");
    let mut value = response(3);
    value.content_type = Some("private-type".to_owned());
    assert_eq!(
        store.begin(&key, "private-fingerprint"),
        BeginOutcome::Proceed
    );
    store.complete_with_headers(
        &key,
        value.clone(),
        vec![("location".to_owned(), "private-location".to_owned())],
    );
    let replay = store.begin(&key, "private-fingerprint");
    assert_eq!(replay, BeginOutcome::Replay(value));
    for output in [
        format!("{store:?} {key:?} {replay:?}"),
        format!("{store:#?} {key:#?} {replay:#?}"),
    ] {
        assert!(!output.contains("private-"));
        assert!(!output.contains("73"));
    }
}

#[test]
fn simultaneous_expiry_releases_headers_body_and_oversize_tombstone_only() {
    let ttl = Duration::from_secs(30);
    let store =
        MemoryIdempotencyStore::with_limits(4, 8, ttl).unwrap_or_else(|error| panic!("{error}"));
    let start = Instant::now();
    let [held, late, first, second] = ["held", "late", "first", "second"].map(key);
    for key in [&held, &late, &first, &second] {
        assert_eq!(store.begin_at(key, "a", start), BeginOutcome::Proceed);
    }
    // A caller can sample time before another thread wins the store lock.
    store.complete_at(&late, response(1), start + Duration::from_secs(1));
    store.complete_with_headers_at(
        &first,
        response(2),
        vec![("etag".to_owned(), "x".to_owned())],
        start,
    );
    store.complete_at(&second, response(1), start);
    assert_eq!(
        store.begin_at(&second, "a", start),
        BeginOutcome::Unreplayable
    );
    let expiry = start + ttl;
    assert_eq!(store.begin_at(&held, "a", expiry), BeginOutcome::InFlight);
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.begin_at(&late, "a", expiry),
        BeginOutcome::Replay(response(1))
    );
    assert_eq!(store.begin_at(&first, "b", expiry), BeginOutcome::Proceed);
    store.complete_at(&first, response(7), expiry);
    assert_eq!(
        store.begin_at(&first, "b", expiry),
        BeginOutcome::Replay(response(7))
    );
    assert_eq!(store.begin_at(&second, "b", expiry), BeginOutcome::Proceed);
}

#[test]
fn cancelled_operation_expires_without_releasing_an_active_claim() {
    let ttl = Duration::from_secs(30);
    let store =
        MemoryIdempotencyStore::with_limits(1, 8, ttl).unwrap_or_else(|error| panic!("{error}"));
    let key = key("operation");
    assert_eq!(store.begin(&key, "a"), BeginOutcome::Proceed);
    store.mark_unreplayable(&key);
    assert_eq!(store.begin(&key, "a"), BeginOutcome::Unreplayable);
    let later = Instant::now() + ttl;
    assert_eq!(store.begin_at(&key, "b", later), BeginOutcome::Proceed);
    assert_eq!(
        store.begin_at(&key, "b", later + ttl),
        BeginOutcome::InFlight
    );
}

#[test]
fn duplicate_completion_cannot_expire_a_reused_key() {
    let ttl = Duration::from_secs(30);
    let store =
        MemoryIdempotencyStore::with_limits(1, 8, ttl).unwrap_or_else(|error| panic!("{error}"));
    let key = key("operation");
    let start = Instant::now();
    assert_eq!(store.begin_at(&key, "a", start), BeginOutcome::Proceed);
    store.complete_at(&key, response(8), start);
    store.complete_at(&key, response(2), start + Duration::from_secs(1));
    assert_eq!(
        store.begin_at(&key, "a", start),
        BeginOutcome::Replay(response(8))
    );
    assert_eq!(
        store.begin_at(&key, "b", start + ttl),
        BeginOutcome::Proceed
    );
    store.complete_at(&key, response(8), start + ttl);
    assert_eq!(
        store.begin_at(&key, "b", start + ttl + Duration::from_secs(1)),
        BeginOutcome::Replay(response(8))
    );
}

#[test]
fn churn_expires_completed_entries_and_reclaims_capacity_deterministically() {
    let ttl = Duration::from_secs(10);
    let max_entries = 32usize;
    let store = MemoryIdempotencyStore::with_limits(max_entries, max_entries * 8, ttl)
        .unwrap_or_else(|error| panic!("{error}"));
    let start = Instant::now();

    for round in 0..8u32 {
        let base = start + Duration::from_secs(u64::from(round) * 20);
        for i in 0..max_entries {
            let k = key(&format!("k-{round}-{i}"));
            assert_eq!(store.begin_at(&k, "fp", base), BeginOutcome::Proceed);
            store.complete_at(&k, response(1), base);
            assert_eq!(
                store.begin_at(&k, "fp", base),
                BeginOutcome::Replay(response(1))
            );
        }
        assert_eq!(store.len(), max_entries);

        let after_ttl = base + ttl;
        // First old-key access after TTL should be treated as expired and reclaimable.
        let probe = key(&format!("k-{round}-0"));
        assert_eq!(
            store.begin_at(&probe, "fp2", after_ttl),
            BeginOutcome::Proceed
        );
        store.complete_at(&probe, response(2), after_ttl);
        assert_eq!(
            store.begin_at(&probe, "fp2", after_ttl),
            BeginOutcome::Replay(response(2))
        );
        // Store remains bounded by max_entries (expired entries pruned on access/insert).
        assert!(store.len() <= max_entries);
    }
}

#[test]
fn bounded_store_reports_full_instead_of_silent_eviction() {
    let ttl = Duration::from_secs(30);
    let store =
        MemoryIdempotencyStore::with_limits(2, 64, ttl).unwrap_or_else(|error| panic!("{error}"));
    let start = Instant::now();
    let k1 = key("k1");
    let k2 = key("k2");
    let k3 = key("k3");

    assert_eq!(store.begin_at(&k1, "fp", start), BeginOutcome::Proceed);
    store.complete_at(&k1, response(1), start);
    assert_eq!(store.begin_at(&k2, "fp", start), BeginOutcome::Proceed);
    store.complete_at(&k2, response(1), start);
    assert_eq!(store.len(), 2);

    // At capacity with no expired entries: must signal backpressure, not evict.
    assert_eq!(store.begin_at(&k3, "fp", start), BeginOutcome::Full);
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.begin_at(&k1, "fp", start),
        BeginOutcome::Replay(response(1))
    );
}

#[test]
fn abandon_releases_inflight_claim_without_poisoning_key() {
    let ttl = Duration::from_secs(30);
    let store =
        MemoryIdempotencyStore::with_limits(4, 64, ttl).unwrap_or_else(|error| panic!("{error}"));
    let k = key("cancel-me");
    let start = Instant::now();

    assert_eq!(store.begin_at(&k, "fp-a", start), BeginOutcome::Proceed);
    assert_eq!(store.begin_at(&k, "fp-a", start), BeginOutcome::InFlight);
    store.abandon(&k);

    // After abandon, a new attempt may proceed (not stuck in-flight/unreplayable).
    assert_eq!(store.begin_at(&k, "fp-a", start), BeginOutcome::Proceed);
    store.complete_at(&k, response(1), start);
    assert_eq!(
        store.begin_at(&k, "fp-a", start),
        BeginOutcome::Replay(response(1))
    );
    // Different fingerprint after completion is still a conflict.
    assert_eq!(store.begin_at(&k, "fp-b", start), BeginOutcome::Conflict);
}
