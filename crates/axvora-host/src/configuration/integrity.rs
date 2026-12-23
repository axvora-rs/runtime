//! Tamper detection for security-relevant application configuration.
//!
//! A canonical digest is computed once when configuration is loaded and
//! verified again before the configuration is consumed. Only non-secret,
//! security-relevant fields are encoded (auth/tenancy routing, egress
//! endpoints, resource limits, TLS modes, crypto policy). Credentials are
//! deliberately excluded: bearer tokens, database URLs, and URL userinfo never
//! enter the digest input, so the digest can be logged or compared without
//! exposing them.
//!
//! AI capability settings (`ai-config`) are validated by their own strict
//! parser and are not consumed by the host composition path, so they are
//! outside this digest.

use axvora_db::DatabaseTlsMode;
use sha2::{Digest, Sha256};

use super::error::ConfigurationError;
use super::types::ApplicationConfig;

/// Domain separator: changing what is covered requires a new version.
const DOMAIN: &[u8] = b"axvora.host.security-config.v1";

/// Canonical SHA-256 digest of the security-relevant configuration.
///
/// The digest is not a secret, but it is stored privately so callers can only
/// observe it through [`ApplicationConfig::security_digest`] and can never
/// replace it after validation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ConfigIntegrity {
    digest: [u8; 32],
}

impl ConfigIntegrity {
    /// Placeholder used while the configuration is being assembled.
    ///
    /// A configuration that never reaches [`Self::compute`] keeps this value
    /// and fails verification, so an unfinished construction fails closed.
    pub(super) const fn unverified() -> Self {
        Self { digest: [0; 32] }
    }

    /// Encodes the security-relevant, non-secret fields and hashes them.
    pub(super) fn compute(config: &ApplicationConfig) -> Self {
        let mut canonical = Canonical::new();
        canonical.text("application.environment", &config.environment);

        for (name, service) in &config.services {
            canonical.text("services.name", name);
            canonical.boolean("services.enabled", service.enabled);
            for database in &service.databases {
                canonical.text("services.database", database);
            }
        }

        // Declaration order is not security-relevant; sort so an equivalent
        // configuration always produces the same digest.
        let mut databases = config.databases.iter().collect::<Vec<_>>();
        databases.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        for database in databases {
            canonical.text("databases.id", database.id.as_str());
            canonical.text(
                "databases.driver",
                database.driver.as_deref().unwrap_or_default(),
            );
            canonical.text("databases.tls_mode", tls_mode_name(database.tls_mode));
            canonical.number(
                "databases.max_connections",
                u64::from(database.max_connections),
            );
            canonical.number(
                "databases.acquire_timeout_seconds",
                database.acquire_timeout_seconds,
            );
        }

        for (service, endpoint) in &config.remote_services {
            canonical.text("remote_services.id", &service.to_string());
            // Only the scheme and host are encoded; path, query, and userinfo
            // may carry credentials.
            canonical.text("remote_services.origin", &endpoint_origin(&endpoint.url));
            canonical.number("remote_services.timeout_seconds", endpoint.timeout_seconds);
            canonical.number(
                "remote_services.max_request_bytes",
                endpoint.max_request_bytes as u64,
            );
            canonical.number(
                "remote_services.max_response_bytes",
                endpoint.max_response_bytes as u64,
            );
            canonical.number(
                "remote_services.max_in_flight",
                endpoint.max_in_flight as u64,
            );
        }

        #[cfg(feature = "crypto")]
        match &config.crypto {
            Some(policy) => {
                // The policy is non-secret and serde-serializable; TOML keeps
                // field order stable across runs.
                let encoded = toml::to_string(policy).unwrap_or_default();
                canonical.text("crypto.policy", &encoded);
            }
            None => canonical.text("crypto.policy", "<unset>"),
        }

        Self {
            digest: canonical.finish(),
        }
    }

    /// Lowercase hexadecimal digest. Safe to log: it covers no secrets.
    pub(crate) fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(64);
        for byte in self.digest {
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        encoded
    }

    fn verify(self, config: &ApplicationConfig) -> Result<(), ConfigurationError> {
        if self == Self::compute(config) {
            Ok(())
        } else {
            Err(ConfigurationError::IntegrityMismatch)
        }
    }

    #[cfg(test)]
    pub(super) fn corrupt(&mut self) {
        self.digest[0] ^= 0xff;
    }
}

impl ApplicationConfig {
    /// Re-checks that security-relevant fields still match the digest taken
    /// at load time.
    ///
    /// Call this before using a configuration that may have been mutated
    /// after parsing. Any mismatch fails closed with
    /// [`ConfigurationError::IntegrityMismatch`].
    pub fn verify_integrity(&self) -> Result<(), ConfigurationError> {
        self.integrity.verify(self)
    }

    /// Recomputes the integrity digest after intentional mutations.
    ///
    /// Production loaders must parse once and never reseal. Use this only for
    /// deliberate isolation changes such as replacing a database URL and
    /// setting `environment = "test"` before composing a host in tests.
    /// Resealing asserts that the current in-memory values are the trusted
    /// configuration; it does not authenticate an external source.
    pub fn reseal_integrity(&mut self) {
        self.integrity = ConfigIntegrity::compute(self);
    }

    /// Hexadecimal digest of the security-relevant configuration.
    pub fn security_digest(&self) -> String {
        self.integrity.to_hex()
    }
}

fn tls_mode_name(mode: DatabaseTlsMode) -> &'static str {
    match mode {
        DatabaseTlsMode::DriverDefault => "driver_default",
        DatabaseTlsMode::Disabled => "disabled",
        DatabaseTlsMode::Prefer => "prefer",
        DatabaseTlsMode::Require => "require",
        DatabaseTlsMode::VerifyCertificate => "verify_certificate",
        DatabaseTlsMode::VerifyIdentity => "verify_identity",
    }
}

/// Scheme and authority of a URL with userinfo removed.
///
/// URLs that cannot be split into scheme and authority are represented by a
/// constant marker instead of their raw text, because they may embed secrets.
fn endpoint_origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<opaque>".to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}")
}

/// Length-prefixed canonical encoder.
///
/// Every field is written as `len(name) name len(value) value`, so different
/// field sequences can never collide by concatenation.
struct Canonical {
    hasher: Sha256,
}

impl Canonical {
    fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN);
        Self { hasher }
    }

    fn text(&mut self, name: &str, value: &str) {
        self.bytes(name, value.as_bytes());
    }

    fn number(&mut self, name: &str, value: u64) {
        self.bytes(name, &value.to_le_bytes());
    }

    fn boolean(&mut self, name: &str, value: bool) {
        self.bytes(name, &[u8::from(value)]);
    }

    fn bytes(&mut self, name: &str, value: &[u8]) {
        self.hasher.update((name.len() as u64).to_le_bytes());
        self.hasher.update(name.as_bytes());
        self.hasher.update((value.len() as u64).to_le_bytes());
        self.hasher.update(value);
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::endpoint_origin;

    #[test]
    fn origin_strips_credentials_query_and_path() {
        assert_eq!(
            endpoint_origin("https://user:secret@orders.internal/v1/call?token=secret"),
            "https://orders.internal"
        );
        assert_eq!(
            endpoint_origin("http://127.0.0.1:3001/"),
            "http://127.0.0.1:3001"
        );
        assert_eq!(endpoint_origin("not a url"), "<opaque>");
    }
}
