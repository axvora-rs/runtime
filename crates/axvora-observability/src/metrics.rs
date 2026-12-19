use std::{collections::BTreeMap, fmt::Write as _, sync::Mutex};

use crate::ObservabilityError;

mod families;
use families::{FamilyIndex, MetricKind};

fn valid_identifier(value: &str, allow_colon: bool) -> bool {
    let mut bytes = value.bytes();
    let first = matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_' || (allow_colon && b == b':'));
    first && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || (allow_colon && b == b':'))
}

/// Default latency buckets in seconds.
pub const DEFAULT_BUCKETS: [f64; 12] = [
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    f64::INFINITY,
];

/// Maximum number of custom histogram bounds accepted by
/// [`Metrics::with_buckets`], excluding the implicit `+Inf` bucket.
///
/// The cap keeps per-series histogram memory bounded regardless of
/// configuration.
pub const MAX_HISTOGRAM_BUCKETS: usize = 256;
/// Maximum UTF-8 byte length of a metric or label name.
pub const MAX_METRIC_IDENTIFIER_BYTES: usize = 128;
/// Maximum number of labels accepted on one series.
pub const MAX_METRIC_LABELS: usize = 32;
/// Maximum UTF-8 byte length of one label value.
pub const MAX_METRIC_LABEL_VALUE_BYTES: usize = 256;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SeriesKey {
    name: String,
    labels: Vec<(String, String)>,
}

impl SeriesKey {
    fn new(name: &str, labels: &[(&str, &str)]) -> Result<Self, ObservabilityError> {
        if name.len() > MAX_METRIC_IDENTIFIER_BYTES {
            return Err(ObservabilityError::MetricInputLimit(
                "metric name exceeds 128 bytes",
            ));
        }
        if labels.len() > MAX_METRIC_LABELS {
            return Err(ObservabilityError::MetricInputLimit(
                "a series may have at most 32 labels",
            ));
        }
        if !valid_identifier(name, true) {
            return Err(ObservabilityError::InvalidMetricName(name.to_owned()));
        }
        let mut labels = labels
            .iter()
            .map(|(label, value)| {
                if label.len() > MAX_METRIC_IDENTIFIER_BYTES {
                    return Err(ObservabilityError::MetricInputLimit(
                        "label name exceeds 128 bytes",
                    ));
                }
                if !valid_identifier(label, false) {
                    return Err(ObservabilityError::InvalidLabelName((*label).to_owned()));
                }
                if value.len() > MAX_METRIC_LABEL_VALUE_BYTES {
                    return Err(ObservabilityError::MetricInputLimit(
                        "label value exceeds 256 bytes",
                    ));
                }
                if value.bytes().any(|byte| byte.is_ascii_control()) {
                    return Err(ObservabilityError::MetricInputLimit(
                        "label values must not contain control characters",
                    ));
                }
                Ok(((*label).to_owned(), (*value).to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        labels.sort();
        if let Some(duplicate) = labels.windows(2).find(|pair| pair[0].0 == pair[1].0) {
            return Err(ObservabilityError::InvalidLabelName(duplicate[0].0.clone()));
        }
        Ok(Self {
            name: name.to_owned(),
            labels,
        })
    }

    fn render(&self, suffix: &str) -> String {
        let mut rendered = format!("{}{suffix}", self.name);
        if !self.labels.is_empty() {
            rendered.push('{');
            for (index, (label, value)) in self.labels.iter().enumerate() {
                if index > 0 {
                    rendered.push(',');
                }
                let _ = write!(rendered, "{label}=\"{}\"", escape_label(value));
            }
            rendered.push('}');
        }
        rendered
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[derive(Clone, Debug)]
struct Histogram {
    buckets: Vec<f64>,
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn new(buckets: &[f64]) -> Self {
        Self {
            buckets: buckets.to_vec(),
            counts: vec![0; buckets.len()],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, value: f64) -> Result<(), ObservabilityError> {
        let count = self
            .count
            .checked_add(1)
            .ok_or(ObservabilityError::MetricOverflow)?;
        let sum = self.sum + value;
        if !sum.is_finite() {
            return Err(ObservabilityError::MetricOverflow);
        }
        for (index, bound) in self.buckets.iter().enumerate() {
            if value <= *bound {
                self.counts[index]
                    .checked_add(1)
                    .ok_or(ObservabilityError::MetricOverflow)?;
            }
        }
        for (index, bound) in self.buckets.iter().enumerate() {
            if value <= *bound {
                self.counts[index] += 1;
            }
        }
        self.sum = sum;
        self.count = count;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    counters: BTreeMap<SeriesKey, u64>,
    gauges: BTreeMap<SeriesKey, i64>,
    histograms: BTreeMap<SeriesKey, Histogram>,
    families: FamilyIndex,
    series: usize,
}

/// Bounded in-process metric registry.
#[derive(Debug)]
pub struct Metrics {
    inner: Mutex<MetricsInner>,
    series_limit: usize,
    buckets: Vec<f64>,
}

impl Metrics {
    /// Registry with a hard series limit and the default latency buckets.
    pub fn new(series_limit: usize) -> Self {
        Self {
            inner: Mutex::new(MetricsInner::default()),
            series_limit: series_limit.max(1),
            buckets: DEFAULT_BUCKETS.to_vec(),
        }
    }

    /// Replaces the histogram bounds with caller-supplied finite upper bounds.
    ///
    /// Bounds must be strictly increasing. The `+Inf` bucket is appended
    /// automatically, so pass only finite values. At most
    /// [`MAX_HISTOGRAM_BUCKETS`] bounds are accepted; this keeps the memory
    /// cost per histogram series bounded. Invalid input is rejected before
    /// any metric is recorded, so a registry is either fully configured or not
    /// created at all.
    pub fn with_buckets(mut self, bounds: &[f64]) -> Result<Self, ObservabilityError> {
        if bounds.is_empty() {
            return Err(ObservabilityError::InvalidBuckets(
                "at least one bucket bound is required".to_owned(),
            ));
        }
        if bounds.len() > MAX_HISTOGRAM_BUCKETS {
            return Err(ObservabilityError::InvalidBuckets(format!(
                "at most {MAX_HISTOGRAM_BUCKETS} bucket bounds are supported, got {}",
                bounds.len()
            )));
        }
        let mut previous = f64::NEG_INFINITY;
        for bound in bounds {
            if !bound.is_finite() {
                return Err(ObservabilityError::InvalidBuckets(format!(
                    "bucket bound {bound} is not finite"
                )));
            }
            if *bound <= previous {
                return Err(ObservabilityError::InvalidBuckets(format!(
                    "bucket bounds must be strictly increasing, got {bound} after {previous}"
                )));
            }
            previous = *bound;
        }
        let mut buckets = bounds.to_vec();
        buckets.push(f64::INFINITY);
        self.buckets = buckets;
        Ok(self)
    }

    /// Active histogram bounds, including the trailing `+Inf` bucket.
    pub fn buckets(&self) -> &[f64] {
        &self.buckets
    }

    pub fn series(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .series
    }

    fn reserve(
        inner: &mut MetricsInner,
        limit: usize,
        exists: bool,
    ) -> Result<(), ObservabilityError> {
        if !exists && inner.series >= limit {
            return Err(ObservabilityError::SeriesLimit(limit));
        }
        Ok(())
    }

    pub fn increment(
        &self,
        name: &str,
        labels: &[(&str, &str)],
    ) -> Result<u64, ObservabilityError> {
        self.add(name, labels, 1)
    }

    pub fn add(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: u64,
    ) -> Result<u64, ObservabilityError> {
        let key = SeriesKey::new(name, labels)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let family = inner.families.validate(MetricKind::Counter, name)?;
        let exists = inner.counters.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        let next = inner
            .counters
            .get(&key)
            .copied()
            .unwrap_or_default()
            .checked_add(value)
            .ok_or(ObservabilityError::MetricOverflow)?;
        if !exists {
            inner.series += 1;
        }
        inner.counters.insert(key, next);
        inner.families.register(MetricKind::Counter, name, family);
        Ok(next)
    }

    pub fn set_gauge(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: i64,
    ) -> Result<(), ObservabilityError> {
        let key = SeriesKey::new(name, labels)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let family = inner.families.validate(MetricKind::Gauge, name)?;
        let exists = inner.gauges.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        if !exists {
            inner.series += 1;
        }
        inner.gauges.insert(key, value);
        inner.families.register(MetricKind::Gauge, name, family);
        Ok(())
    }

    pub fn observe(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        value: f64,
    ) -> Result<(), ObservabilityError> {
        if !value.is_finite() {
            return Err(ObservabilityError::InvalidObservation(value.to_string()));
        }
        let key = SeriesKey::new(name, labels)?;
        if key.labels.iter().any(|(label, _)| label == "le") {
            return Err(ObservabilityError::InvalidLabelName("le".to_owned()));
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let family = inner.families.validate(MetricKind::Histogram, name)?;
        let exists = inner.histograms.contains_key(&key);
        Self::reserve(&mut inner, self.series_limit, exists)?;
        if let Some(histogram) = inner.histograms.get_mut(&key) {
            histogram.observe(value)?;
        } else {
            let mut histogram = Histogram::new(&self.buckets);
            histogram.observe(value)?;
            inner.histograms.insert(key, histogram);
            inner.series += 1;
        }
        inner.families.register(MetricKind::Histogram, name, family);
        Ok(())
    }

    /// Renders the Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> Result<String, ObservabilityError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| ObservabilityError::Poisoned)?;
        let mut output = String::new();
        for (key, value) in &inner.counters {
            output.push_str(&key.render("_total"));
            let _ = writeln!(output, " {value}");
        }
        for (key, value) in &inner.gauges {
            output.push_str(&key.render(""));
            let _ = writeln!(output, " {value}");
        }
        for (key, histogram) in &inner.histograms {
            for (index, bound) in histogram.buckets.iter().enumerate() {
                let rendered_bound = if bound.is_infinite() {
                    "+Inf".to_owned()
                } else {
                    bound.to_string()
                };
                let mut labels = key.labels.clone();
                labels.push(("le".to_owned(), rendered_bound));
                let bucket_key = SeriesKey {
                    name: key.name.clone(),
                    labels,
                };
                output.push_str(&bucket_key.render("_bucket"));
                let _ = writeln!(output, " {}", histogram.counts[index]);
            }
            output.push_str(&key.render("_sum"));
            let _ = writeln!(output, " {}", histogram.sum);
            output.push_str(&key.render("_count"));
            let _ = writeln!(output, " {}", histogram.count);
        }
        Ok(output)
    }
}
