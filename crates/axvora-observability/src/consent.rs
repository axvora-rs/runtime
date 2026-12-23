//! Consent evidence for telemetry, with a fail-closed decision.
//!
//! Telemetry is grouped into a closed set of [`ConsentCategory`] values.
//! [`ConsentRegistry`] records grants and withdrawals for one
//! [`ConsentScope`] (a tenant, a subject, or both), keeping the timestamp and
//! a monotonically increasing version of every transition. [`ConsentGate`]
//! binds a scope to a registry and is the only way telemetry asks whether it
//! may be emitted.
//!
//! The decision is fail-closed: [`ConsentCategory::Essential`] is always
//! allowed, and every other category is denied unless a live grant exists.
//! A missing record, a withdrawal, or a poisoned registry lock all deny.
//!
//! Consent-gated telemetry can only carry [`TelemetryLabel`] values, a closed
//! enum with no variant for a path, query, header, body, tenant, or principal.
//! Scope identifiers are evidence kept in the registry; they are redacted from
//! `Debug` output and never reach a telemetry label.

mod category;
mod record;
mod registry;
mod telemetry;

pub use category::{ConsentCategory, ConsentScope, ConsentStatus, MAX_SUBJECT_ID_BYTES, SubjectId};
pub use record::ConsentRecord;
pub use registry::{ConsentDecision, ConsentRegistry};
pub use telemetry::{ConsentGate, Emission, TelemetryLabel};

#[cfg(test)]
#[path = "consent/tests.rs"]
mod tests;
