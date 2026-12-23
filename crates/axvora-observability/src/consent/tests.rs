use std::collections::BTreeSet;
use std::sync::Arc;

use axvora_tenancy::TenantId;

use crate::{Metrics, ObservabilityError, Severity, SignalKind};

use super::*;

fn tenant(value: &str) -> TenantId {
    TenantId::new(value).unwrap_or_else(|error| panic!("{error}"))
}

fn subject(value: &str) -> SubjectId {
    SubjectId::new(value).unwrap_or_else(|error| panic!("{error}"))
}

fn registry() -> Arc<ConsentRegistry> {
    Arc::new(ConsentRegistry::new())
}

fn rendered(metrics: &Metrics) -> String {
    metrics
        .render_prometheus()
        .unwrap_or_else(|error| panic!("{error}"))
}

#[test]
fn categories_are_closed_and_labelled() {
    let labels: BTreeSet<&str> = ConsentCategory::ALL
        .iter()
        .map(|category| category.label())
        .collect();
    assert_eq!(
        labels,
        BTreeSet::from(["essential", "analytics", "operational"])
    );
    assert_eq!(
        ConsentCategory::ALL
            .iter()
            .filter(|category| category.is_essential())
            .count(),
        1
    );
    let registry = ConsentRegistry::new();
    let scope = ConsentScope::tenant(tenant("acme"));
    assert!(
        registry
            .decision(&scope, ConsentCategory::Essential)
            .is_allowed()
    );
    assert!(ConsentCategory::Operational.requires_consent());
    assert!(ConsentCategory::Analytics.requires_consent());
}

#[test]
fn telemetry_labels_are_closed() {
    let labels = [
        TelemetryLabel::Status(200),
        TelemetryLabel::Signal(SignalKind::Error),
        TelemetryLabel::Severity(Severity::Warning),
        TelemetryLabel::Category(ConsentCategory::Analytics),
        TelemetryLabel::Decision(ConsentDecision::Denied),
    ];
    let keys: BTreeSet<&str> = labels.iter().map(|label| label.key()).collect();
    assert_eq!(
        keys,
        BTreeSet::from(["status", "signal", "severity", "category", "decision"])
    );

    let pairs = TelemetryLabel::pairs(&labels);
    let values: BTreeSet<&str> = pairs.iter().map(|(_, value)| value.as_str()).collect();
    for value in &values {
        assert!(
            ["200", "error", "warning", "analytics", "denied"].contains(value),
            "`{value}` is not a closed label value"
        );
    }
}

#[test]
fn request_data_never_reaches_labels() {
    let scope = ConsentScope::tenant_subject(tenant("acme-tenant"), subject("alice@example.com"));
    let registry = registry();
    let record = registry
        .grant(scope.clone(), ConsentCategory::Analytics)
        .unwrap_or_else(|error| panic!("{error}"));
    let gate = ConsentGate::new(Arc::clone(&registry), scope.clone());
    assert!(gate.allows(ConsentCategory::Analytics));

    let labels = [
        TelemetryLabel::Status(200),
        TelemetryLabel::Signal(SignalKind::Error),
        TelemetryLabel::Severity(Severity::Warning),
        TelemetryLabel::Category(ConsentCategory::Analytics),
        TelemetryLabel::Decision(gate.decision(ConsentCategory::Analytics)),
    ];
    let rendered_labels: String = TelemetryLabel::pairs(&labels)
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",");

    for forbidden in [
        "acme",
        "alice",
        "example.com",
        "@",
        "/",
        "tenant",
        "principal",
        "authorization",
    ] {
        assert!(
            !rendered_labels.contains(forbidden),
            "labels leaked `{forbidden}`: {rendered_labels}"
        );
        assert!(
            !format!("{scope:?}").contains(forbidden),
            "scope debug leaked `{forbidden}`"
        );
        assert!(
            !format!("{record:?}").contains(forbidden),
            "record debug leaked `{forbidden}`"
        );
    }

    // The scope still identifies the subject for lookups, it is only redacted
    // in output.
    assert_eq!(scope.tenant_id().map(TenantId::as_str), Some("acme-tenant"));
    assert_eq!(
        scope.subject_id().map(SubjectId::as_str),
        Some("alice@example.com")
    );
}

#[test]
fn consent_is_recorded_and_withdrawn() {
    let registry = ConsentRegistry::new();
    let scope = ConsentScope::subject(subject("subject-1"));

    let granted = registry
        .grant(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(granted.status(), ConsentStatus::Granted);
    assert_eq!(granted.version(), 1);
    assert!(granted.granted_at().is_some());
    assert_eq!(granted.withdrawn_at(), None);

    let regranted = registry
        .grant(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(regranted.version(), 2);

    let withdrawn = registry
        .withdraw(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(withdrawn.status(), ConsentStatus::Withdrawn);
    assert_eq!(withdrawn.version(), 3);
    assert_eq!(withdrawn.granted_at(), regranted.granted_at());
    assert!(withdrawn.withdrawn_at().is_some());
    assert_eq!(registry.version(), 3);
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry
            .record(&scope, ConsentCategory::Operational)
            .map(|record| record.status()),
        Some(ConsentStatus::Withdrawn)
    );
}

#[test]
fn non_essential_telemetry_is_suppressed_without_consent() {
    let metrics = Metrics::new(32);
    let registry = registry();
    let scope = ConsentScope::tenant(tenant("acme"));
    let gate = ConsentGate::new(Arc::clone(&registry), scope.clone());

    assert_eq!(
        gate.counter(
            &metrics,
            ConsentCategory::Analytics,
            "axvora_anomalies",
            &[TelemetryLabel::Signal(SignalKind::Error)],
        ),
        Ok(Emission::Suppressed)
    );
    assert_eq!(
        gate.observe(
            &metrics,
            ConsentCategory::Operational,
            "axvora_http_request_duration_seconds",
            &[],
            0.25,
        ),
        Ok(Emission::Suppressed)
    );
    assert!(!rendered(&metrics).contains("axvora_"));

    registry
        .grant(scope.clone(), ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        gate.observe(
            &metrics,
            ConsentCategory::Operational,
            "axvora_http_request_duration_seconds",
            &[],
            0.25,
        ),
        Ok(Emission::Emitted)
    );
    assert!(rendered(&metrics).contains("axvora_http_request_duration_seconds_count 1"));

    registry
        .withdraw(scope, ConsentCategory::Operational)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        gate.observe(
            &metrics,
            ConsentCategory::Operational,
            "axvora_http_request_duration_seconds",
            &[],
            0.5,
        ),
        Ok(Emission::Suppressed)
    );
    assert!(rendered(&metrics).contains("axvora_http_request_duration_seconds_count 1"));
}

#[test]
fn essential_telemetry_is_never_suppressed() {
    let metrics = Metrics::new(8);
    let registry = registry();
    let scope = ConsentScope::tenant(tenant("acme"));
    let gate = ConsentGate::new(Arc::clone(&registry), scope.clone());

    assert_eq!(
        gate.counter(
            &metrics,
            ConsentCategory::Essential,
            "axvora_http_requests",
            &[]
        ),
        Ok(Emission::Emitted)
    );

    registry
        .withdraw(scope, ConsentCategory::Essential)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        gate.counter(
            &metrics,
            ConsentCategory::Essential,
            "axvora_http_requests",
            &[]
        ),
        Ok(Emission::Emitted)
    );
    assert!(rendered(&metrics).contains("axvora_http_requests_total 2"));
}

#[test]
fn poisoned_registry_denies_non_essential() {
    let registry = registry();
    let scope = ConsentScope::tenant(tenant("acme"));
    let gate = ConsentGate::new(Arc::clone(&registry), scope.clone());
    registry.poison_lock();

    assert_eq!(
        gate.decision(ConsentCategory::Essential),
        ConsentDecision::Allowed
    );
    assert_eq!(
        gate.decision(ConsentCategory::Operational),
        ConsentDecision::Denied
    );
    assert_eq!(
        gate.decision(ConsentCategory::Analytics),
        ConsentDecision::Denied
    );
    assert_eq!(
        gate.counter(
            &Metrics::new(8),
            ConsentCategory::Analytics,
            "axvora_x",
            &[]
        ),
        Ok(Emission::Suppressed)
    );
    assert!(
        registry
            .record(&scope, ConsentCategory::Analytics)
            .is_none()
    );
    assert!(matches!(
        registry.grant(scope, ConsentCategory::Analytics),
        Err(ObservabilityError::Poisoned)
    ));
}

#[test]
fn invalid_scope_is_rejected_without_echoing_input() {
    for value in ["", "control\ncharacter"] {
        let error = match SubjectId::new(value) {
            Ok(_) => panic!("subject id must be rejected"),
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(!message.contains(value) || value.is_empty(), "{message}");
    }
    let oversized = "a".repeat(MAX_SUBJECT_ID_BYTES + 1);
    assert!(SubjectId::new(oversized).is_err());
    assert!(matches!(
        ConsentScope::new(None, None),
        Err(ObservabilityError::InvalidConsentScope(_))
    ));
}

#[test]
fn scopes_do_not_share_consent() {
    let registry = ConsentRegistry::new();
    let first = ConsentScope::tenant(tenant("first"));
    let second = ConsentScope::tenant(tenant("second"));
    registry
        .grant(first.clone(), ConsentCategory::Analytics)
        .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        registry.decision(&first, ConsentCategory::Analytics),
        ConsentDecision::Allowed
    );
    assert_eq!(
        registry.decision(&second, ConsentCategory::Analytics),
        ConsentDecision::Denied
    );
}
