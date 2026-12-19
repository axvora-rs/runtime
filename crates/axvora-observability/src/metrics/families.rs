use std::collections::{BTreeMap, BTreeSet};

use crate::ObservabilityError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MetricKind {
    Counter,
    Gauge,
    Histogram,
}

impl MetricKind {
    fn bit(self) -> u8 {
        match self {
            Self::Counter => 1,
            Self::Gauge => 2,
            Self::Histogram => 4,
        }
    }

    fn sample_names(self, name: &str) -> Vec<String> {
        match self {
            Self::Counter => vec![format!("{name}_total")],
            Self::Gauge => vec![name.to_owned()],
            Self::Histogram => ["_bucket", "_sum", "_count"]
                .into_iter()
                .map(|suffix| format!("{name}{suffix}"))
                .collect(),
        }
    }
}

/// Each family owns its rendered sample names. Entries are added only after
/// a successful write, so the index is bounded by the registry's series limit.
#[derive(Debug, Default)]
pub(super) struct FamilyIndex {
    kinds: BTreeMap<String, u8>,
    samples: BTreeSet<String>,
}

impl FamilyIndex {
    /// Checks at most three sample names for a new family. Existing families
    /// need only a lookup of the base name and kind.
    pub(super) fn validate(
        &self,
        kind: MetricKind,
        name: &str,
    ) -> Result<Option<Vec<String>>, ObservabilityError> {
        if self
            .kinds
            .get(name)
            .is_some_and(|bits| bits & kind.bit() != 0)
        {
            return Ok(None);
        }
        let samples = kind.sample_names(name);
        if samples.iter().any(|sample| self.samples.contains(sample)) {
            return Err(ObservabilityError::MetricNameConflict(name.to_owned()));
        }
        Ok(Some(samples))
    }

    /// Commits the result of `validate` after the corresponding write succeeds.
    pub(super) fn register(&mut self, kind: MetricKind, name: &str, samples: Option<Vec<String>>) {
        if let Some(samples) = samples {
            *self.kinds.entry(name.to_owned()).or_default() |= kind.bit();
            self.samples.extend(samples);
        }
    }
}
