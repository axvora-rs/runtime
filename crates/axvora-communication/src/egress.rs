//! Explicit outbound host, scheme, port, and network policy.
//!
//! An allowlist of hosts is the first gate, but a hostname is not a connection
//! target. [`EgressPolicy::validate_resolved`] checks the addresses a DNS
//! lookup actually returned, so a rebinding response cannot escape the network
//! restrictions. The HTTP transport installs this validation as its DNS
//! resolver and disables ambient proxies when the policy is active.

use std::{
    collections::BTreeSet,
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

use thiserror::Error;

/// Invalid egress policy configuration or denied destination.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EgressError {
    #[error("egress host entry is invalid")]
    InvalidHost,
    #[error("egress policy must allow at least one host")]
    Empty,
    #[error("egress URI is invalid")]
    InvalidUri,
    #[error("egress scheme is not allowed")]
    SchemeDenied,
    #[error("egress port is not allowed")]
    PortDenied,
    #[error("egress host is not allowed")]
    HostDenied,
    #[error("egress address is not allowed by the network policy")]
    AddressDenied,
    #[error("egress resolution returned no addresses")]
    NoAddresses,
    #[error("egress network is invalid")]
    InvalidNetwork,
}

/// One IPv4 or IPv6 network in CIDR form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpNetwork {
    network: IpAddr,
    prefix: u8,
}

impl IpNetwork {
    pub fn parse(value: &str) -> Result<Self, EgressError> {
        let (address, prefix) = value.split_once('/').ok_or(EgressError::InvalidNetwork)?;
        let address: IpAddr = address.parse().map_err(|_| EgressError::InvalidNetwork)?;
        let prefix: u8 = prefix.parse().map_err(|_| EgressError::InvalidNetwork)?;
        let maximum = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > maximum {
            return Err(EgressError::InvalidNetwork);
        }
        Ok(Self {
            network: address,
            prefix,
        })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, normalize_ip(address)) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(u32::from(32 - self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(u32::from(128 - self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

fn normalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

fn default_denied_networks() -> Vec<IpNetwork> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .filter_map(|network| IpNetwork::parse(network).ok())
    .collect()
}

/// Host allowlist plus optional scheme, port, and address restrictions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressPolicy {
    allowed: BTreeSet<String>,
    schemes: BTreeSet<String>,
    ports: BTreeSet<u16>,
    allowed_networks: Vec<IpNetwork>,
    denied_networks: Vec<IpNetwork>,
}

impl EgressPolicy {
    const MAX_HOST_BYTES: usize = 253;
    const DEFAULT_SCHEMES: [&'static str; 2] = ["https", "http"];

    /// Builds a policy from exact hosts or dot-prefixed suffixes.
    pub fn new(hosts: impl IntoIterator<Item = impl Into<String>>) -> Result<Self, EgressError> {
        let mut allowed = BTreeSet::new();
        for host in hosts {
            allowed.insert(canonical_pattern(&host.into())?);
        }
        if allowed.is_empty() {
            return Err(EgressError::Empty);
        }
        Ok(Self {
            allowed,
            schemes: Self::DEFAULT_SCHEMES
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ports: BTreeSet::new(),
            allowed_networks: Vec::new(),
            denied_networks: Vec::new(),
        })
    }

    /// Restricts URI schemes, for example `["https"]`.
    pub fn with_schemes(
        mut self,
        schemes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, EgressError> {
        let schemes = schemes
            .into_iter()
            .map(|scheme| scheme.into().to_ascii_lowercase())
            .collect::<BTreeSet<_>>();
        if schemes.is_empty()
            || schemes.iter().any(|scheme| {
                scheme.is_empty()
                    || !scheme
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
        {
            return Err(EgressError::InvalidUri);
        }
        self.schemes = schemes;
        Ok(self)
    }

    /// Restricts destination ports. An empty set means any port.
    pub fn with_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.ports = ports.into_iter().collect();
        self
    }

    /// Restricts resolved addresses to these networks in addition to the
    /// always-denied defaults.
    pub fn with_allowed_networks(mut self, networks: impl IntoIterator<Item = IpNetwork>) -> Self {
        self.allowed_networks = networks.into_iter().collect();
        self
    }

    /// Adds denied networks to the secure defaults.
    pub fn with_denied_networks(mut self, networks: impl IntoIterator<Item = IpNetwork>) -> Self {
        self.denied_networks.extend(networks);
        self
    }

    pub fn allowed(&self) -> &BTreeSet<String> {
        &self.allowed
    }

    /// Validates a URI's scheme, host, and port without resolving it.
    pub fn validate(&self, uri: &str) -> Result<Destination, EgressError> {
        let destination = Destination::parse(uri)?;
        if !self.schemes.contains(&destination.scheme) {
            return Err(EgressError::SchemeDenied);
        }
        if !self.ports.is_empty() && !self.ports.contains(&destination.port) {
            return Err(EgressError::PortDenied);
        }
        if !self.host_allowed(&destination.host) {
            return Err(EgressError::HostDenied);
        }
        if let Ok(address) = destination.host.parse::<IpAddr>() {
            self.validate_addresses(
                &destination.host,
                &[SocketAddr::new(normalize_ip(address), destination.port)],
            )?;
        }
        Ok(destination)
    }

    /// Returns whether an absolute URI is allowed. Malformed URIs are denied.
    pub fn allows(&self, uri: &str) -> bool {
        self.validate(uri).is_ok()
    }

    /// Validates the addresses actually returned for a host. Every address
    /// must pass the network policy; a rebinding answer is rejected as a whole.
    pub fn validate_resolved(
        &self,
        host: &str,
        port: u16,
        addresses: &[SocketAddr],
    ) -> Result<(), EgressError> {
        self.validate_addresses(host, addresses)?;
        if !self.ports.is_empty() && !self.ports.contains(&port) {
            return Err(EgressError::PortDenied);
        }
        Ok(())
    }

    /// Address-only validation used by the DNS resolver, which does not know
    /// the URL port. The URI port is checked separately by [`Self::validate`].
    pub(crate) fn validate_addresses(
        &self,
        host: &str,
        addresses: &[SocketAddr],
    ) -> Result<(), EgressError> {
        let host = canonical_host(host)?;
        if !self.host_allowed(&host) {
            return Err(EgressError::HostDenied);
        }
        if addresses.is_empty() {
            return Err(EgressError::NoAddresses);
        }
        for address in addresses {
            let ip = normalize_ip(address.ip());
            // An explicit custom denial always wins, even over an allowlist.
            if self
                .denied_networks
                .iter()
                .any(|network| network.contains(ip))
            {
                return Err(EgressError::AddressDenied);
            }
            let allowed = self
                .allowed_networks
                .iter()
                .any(|network| network.contains(ip));
            // Loopback, private, CGNAT, and ULA ranges are denied unless the
            // caller explicitly allowlisted the resolved address.
            if !allowed
                && default_denied_networks()
                    .iter()
                    .any(|network| network.contains(ip))
            {
                return Err(EgressError::AddressDenied);
            }
            if !self.allowed_networks.is_empty() && !allowed {
                return Err(EgressError::AddressDenied);
            }
        }
        Ok(())
    }

    fn host_allowed(&self, host: &str) -> bool {
        self.allowed
            .iter()
            .any(|entry| match entry.strip_prefix('.') {
                Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
                None => host == entry,
            })
    }
}

/// Parsed and canonicalized egress destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Destination {
    fn parse(uri: &str) -> Result<Self, EgressError> {
        let (scheme, rest) = uri.split_once("://").ok_or(EgressError::InvalidUri)?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return Err(EgressError::InvalidUri);
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(EgressError::InvalidUri);
        }
        let default_port = match scheme.as_str() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        };
        let (host, port) = if let Some(after) = authority.strip_prefix('[') {
            let (inside, remainder) = after.split_once(']').ok_or(EgressError::InvalidUri)?;
            let address: Ipv6Addr = inside.parse().map_err(|_| EgressError::InvalidHost)?;
            let port = match remainder.strip_prefix(':') {
                Some(port) => port.parse().map_err(|_| EgressError::InvalidUri)?,
                None if remainder.is_empty() => default_port.ok_or(EgressError::InvalidUri)?,
                None => return Err(EgressError::InvalidUri),
            };
            (IpAddr::V6(address).to_string(), port)
        } else {
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') => (
                    host,
                    Some(port.parse::<u16>().map_err(|_| EgressError::InvalidUri)?),
                ),
                _ => (authority, None),
            };
            (
                canonical_host(host)?,
                port.or(default_port).ok_or(EgressError::InvalidUri)?,
            )
        };
        if port == 0 {
            return Err(EgressError::InvalidUri);
        }
        Ok(Self { scheme, host, port })
    }
}

fn canonical_pattern(value: &str) -> Result<String, EgressError> {
    let value = value.to_ascii_lowercase();
    let suffix = value.starts_with('.');
    let name = canonical_host(value.strip_prefix('.').unwrap_or(&value))?;
    Ok(if suffix { format!(".{name}") } else { name })
}

fn canonical_host(value: &str) -> Result<String, EgressError> {
    let value = value.trim_end_matches('.');
    if value.is_empty()
        || value.len() > EgressPolicy::MAX_HOST_BYTES
        || !value.is_ascii()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || value.contains(['/', '@', '?', '#', '%'])
    {
        return Err(EgressError::InvalidHost);
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(normalize_ip(address).to_string());
    }
    if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        && let Ok(address) = inner.parse::<Ipv6Addr>()
    {
        return Ok(normalize_ip(IpAddr::V6(address)).to_string());
    }
    if value.contains(['[', ']', ':']) {
        return Err(EgressError::InvalidHost);
    }
    Ok(value.to_ascii_lowercase())
}

impl fmt::Display for EgressPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EgressPolicy(")?;
        for (index, host) in self.allowed.iter().enumerate() {
            if index > 0 {
                formatter.write_str(",")?;
            }
            formatter.write_str(host)?;
        }
        formatter.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(value: &str) -> SocketAddr {
        value.parse().unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn exact_and_suffix_hosts_match_without_hosting_credentials() {
        let policy = EgressPolicy::new(["payments.internal", ".svc.example"])
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(policy.allows("https://payments.internal:8443/v1"));
        assert!(policy.allows("http://api.svc.example/"));
        assert!(policy.allows("https://svc.example/"));
        assert!(!policy.allows("https://svc.example.attacker.test/"));
        assert!(!policy.allows("https://user:secret@payments.internal/"));
        assert!(!policy.allows("https://other.internal/"));
        assert!(!policy.allows("not-a-uri"));
        // Exact entries do not authorize subdomains.
        assert!(!policy.allows("https://evil.payments.internal/"));
    }

    #[test]
    fn empty_and_malformed_entries_are_rejected() {
        assert_eq!(
            EgressPolicy::new(Vec::<String>::new()).err(),
            Some(EgressError::Empty)
        );
        for invalid in [
            "",
            ".",
            "host name",
            "http://host",
            "user@host",
            "host:443",
            "host%2f",
        ] {
            assert_eq!(
                EgressPolicy::new([invalid]).err(),
                Some(EgressError::InvalidHost),
                "{invalid}"
            );
        }
    }

    #[test]
    fn ipv6_loopback_is_normalized_and_matched() {
        let policy = EgressPolicy::new(["[::1]"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_allowed_networks([
                IpNetwork::parse("::1/128").unwrap_or_else(|error| panic!("{error}"))
            ]);
        assert_eq!(
            policy
                .validate("http://[0:0:0:0:0:0:0:1]:3000/")
                .map(|destination| destination.host),
            Ok("::1".to_owned())
        );
        assert!(
            policy
                .validate_resolved("::1", 3000, &[address("[::1]:3000")])
                .is_ok()
        );
        assert!(!policy.allows("http://[::2]:3000/"));
    }

    #[test]
    fn scheme_and_port_policies_are_explicit() {
        let policy = EgressPolicy::new(["127.0.0.1"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_allowed_networks([
                IpNetwork::parse("127.0.0.0/8").unwrap_or_else(|error| panic!("{error}"))
            ])
            .with_schemes(["https"])
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            policy.validate("http://127.0.0.1/").err(),
            Some(EgressError::SchemeDenied)
        );
        assert!(policy.validate("https://127.0.0.1:8443/").is_ok());
        let policy = policy.with_ports([8443]);
        assert_eq!(
            policy.validate("https://127.0.0.1:9443/").err(),
            Some(EgressError::PortDenied)
        );
    }

    #[test]
    fn resolved_addresses_must_pass_network_restrictions() {
        let policy = EgressPolicy::new(["127.0.0.1", "10.0.0.5"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_allowed_networks([
                IpNetwork::parse("127.0.0.0/8").unwrap_or_else(|error| panic!("{error}"))
            ]);
        assert!(
            policy
                .validate_resolved("127.0.0.1", 8080, &[address("127.0.0.1:8080")])
                .is_ok()
        );
        assert_eq!(
            policy
                .validate_resolved("10.0.0.5", 8080, &[address("10.0.0.5:8080")])
                .err(),
            Some(EgressError::AddressDenied)
        );
        assert_eq!(
            policy
                .validate_resolved(
                    "127.0.0.1",
                    8080,
                    &[address("127.0.0.1:8080"), address("10.0.0.5:8080")]
                )
                .err(),
            Some(EgressError::AddressDenied)
        );
    }

    #[test]
    fn rebinding_to_a_denied_network_is_rejected() {
        let policy = EgressPolicy::new(["rebind.example"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_allowed_networks([
                IpNetwork::parse("192.0.2.0/24").unwrap_or_else(|error| panic!("{error}"))
            ]);
        assert!(
            policy
                .validate_resolved("rebind.example", 443, &[address("192.0.2.10:443")])
                .is_ok()
        );
        assert_eq!(
            policy
                .validate_resolved("rebind.example", 443, &[address("127.0.0.1:443")])
                .err(),
            Some(EgressError::AddressDenied)
        );
    }

    #[test]
    fn internal_ranges_are_denied_by_default_unless_explicitly_allowed() {
        let policy = EgressPolicy::new(["example.test"]).unwrap_or_else(|error| panic!("{error}"));
        for address in [
            "127.0.0.1:80",
            "10.1.2.3:80",
            "172.16.5.5:80",
            "192.168.1.1:80",
            "100.64.0.1:80",
            "[::1]:80",
            "[fd12::1]:80",
        ] {
            assert_eq!(
                policy
                    .validate_resolved("example.test", 80, &[self::address(address)])
                    .err(),
                Some(EgressError::AddressDenied),
                "{address}"
            );
        }
        let allowed = EgressPolicy::new(["example.test"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_allowed_networks([
                IpNetwork::parse("127.0.0.0/8").unwrap_or_else(|error| panic!("{error}")),
                IpNetwork::parse("::1/128").unwrap_or_else(|error| panic!("{error}")),
            ]);
        assert!(
            allowed
                .validate_resolved("example.test", 80, &[address("127.0.0.1:80")])
                .is_ok()
        );
        assert!(
            allowed
                .validate_resolved("example.test", 80, &[address("[::1]:80")])
                .is_ok()
        );
        // A custom denial still wins over an explicit allowlist.
        let denied = allowed.with_denied_networks([
            IpNetwork::parse("127.0.0.0/8").unwrap_or_else(|error| panic!("{error}"))
        ]);
        assert_eq!(
            denied
                .validate_resolved("example.test", 80, &[address("127.0.0.1:80")])
                .err(),
            Some(EgressError::AddressDenied)
        );
    }

    #[test]
    fn always_denied_networks_cover_link_local_and_multicast() {
        let policy = EgressPolicy::new(["example.test"]).unwrap_or_else(|error| panic!("{error}"));
        for address in ["169.254.1.1:80", "[fe80::1]:80", "224.0.0.1:80"] {
            assert_eq!(
                policy
                    .validate_resolved("example.test", 80, &[self::address(address)])
                    .err(),
                Some(EgressError::AddressDenied),
                "{address}"
            );
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_checked_as_ipv4() {
        let policy = EgressPolicy::new(["192.0.2.1"])
            .unwrap_or_else(|error| panic!("{error}"))
            .with_denied_networks([
                IpNetwork::parse("192.0.2.0/24").unwrap_or_else(|error| panic!("{error}"))
            ]);
        assert_eq!(
            policy
                .validate_resolved("192.0.2.1", 443, &[address("[::ffff:192.0.2.1]:443")])
                .err(),
            Some(EgressError::AddressDenied)
        );
    }

    #[test]
    fn network_parser_rejects_host_bits_and_bad_prefixes() {
        assert!(IpNetwork::parse("10.0.0.0/8").is_ok());
        assert!(IpNetwork::parse("10.0.0.0/33").is_err());
        assert!(IpNetwork::parse("::1/129").is_err());
        assert!(IpNetwork::parse("10.0.0.0").is_err());
        assert!(IpNetwork::parse("not-a-network/8").is_err());
    }
}
