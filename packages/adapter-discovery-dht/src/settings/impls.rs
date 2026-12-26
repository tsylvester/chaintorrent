//! Inherent methods, boundary admissions, [`DhtBootstrapNode`] endpoint parsing,
//! [`DhtDiscoverySettings::defaults`], read-only accessors, and error trait implementations for [`super`].

use std::error::Error;
use std::fmt;
use std::net::Ipv6Addr;
use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit, NonZeroU8PerSourceCandidateLimitParams,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CONCURRENT_LOOKUPS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_UDP_BIND_PORT, DhtBootstrapNode,
    DhtDiscoverySettingField, DhtDiscoverySettings, DhtDiscoverySettingsRefusal,
    DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope, MAX_SETTINGS_STRING_BYTES,
};

const DEFAULT_CANDIDATES_NON_ZERO_U8: NonZeroU8 = match NonZeroU8::new(64_u8) {
    Some(value) => value,
    None => unreachable!(),
};

impl DhtDiscoverySettingsSchemaVersion {
    /// All closed schema versions in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the distinct canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a boundary schema-version spelling against [`Self::ALL`], failing closed on unknown versions.
    pub fn try_from_name(name: &str) -> Result<Self, DhtDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for DhtDiscoverySettingsSchemaVersion {
    type Error = DhtDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl DhtUdpBindScope {
    /// All closed UDP bind scopes in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::LoopbackOnly,
        Self::Ipv4Unspecified,
        Self::DualStackUnspecified,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this UDP bind scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LoopbackOnly => "loopback_only",
            Self::Ipv4Unspecified => "ipv4_unspecified",
            Self::DualStackUnspecified => "dual_stack_unspecified",
        }
    }

    /// Admits a boundary UDP bind-scope spelling against [`Self::ALL`], failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> Result<Self, DhtDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope {
            scope: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for DhtUdpBindScope {
    type Error = DhtDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl DhtDiscoverySettingField {
    /// All closed setting fields in strictly ascending `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::SchemaVersion,
        Self::BootstrapNodes,
        Self::QueryFanOut,
        Self::MaxConcurrentLookups,
        Self::MaxCandidatesPerQuery,
        Self::UdpBindScope,
        Self::UdpBindPort,
        Self::MaxUdpDatagramBytes,
        Self::CallDeadlineMillis,
        Self::RetryInitialBackoffMillis,
        Self::RetryBackoffCeilingMillis,
        Self::MaxRetryAttempts,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this setting field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::BootstrapNodes => "bootstrap_nodes",
            Self::QueryFanOut => "query_fan_out",
            Self::MaxConcurrentLookups => "max_concurrent_lookups",
            Self::MaxCandidatesPerQuery => "max_candidates_per_query",
            Self::UdpBindScope => "udp_bind_scope",
            Self::UdpBindPort => "udp_bind_port",
            Self::MaxUdpDatagramBytes => "max_udp_datagram_bytes",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryBackoffCeilingMillis => "retry_backoff_ceiling_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
        }
    }

    /// Admits a boundary setting-field spelling against [`Self::ALL`], failing closed on unknown keys.
    pub fn try_from_name(name: &str) -> Result<Self, DhtDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DhtDiscoverySettingsRefusal::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for DhtDiscoverySettingField {
    type Error = DhtDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

fn parse_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn is_valid_ascii_hostname_or_ipv4(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    true
}

impl DhtBootstrapNode {
    /// Parses and validates a bootstrap endpoint (`host:port` or `[ipv6]:port`) at `index`,
    /// refusing empty, oversized, malformed, or zero-port endpoints fail-closed.
    pub fn try_from_endpoint(
        endpoint: &str,
        index: usize,
    ) -> Result<Self, DhtDiscoverySettingsRefusal> {
        let invalid = || DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint {
            index,
            endpoint: endpoint.to_owned(),
        };

        if endpoint.is_empty() || endpoint.len() > MAX_SETTINGS_STRING_BYTES {
            return Err(invalid());
        }

        if let Some(rest) = endpoint.strip_prefix('[') {
            let Some((ipv6_host, port_str)) = rest.split_once("]:") else {
                return Err(invalid());
            };
            if ipv6_host.parse::<Ipv6Addr>().is_err() {
                return Err(invalid());
            }
            let Some(port) = parse_nonzero_port(port_str) else {
                return Err(invalid());
            };
            return Ok(Self {
                host: ipv6_host.to_owned(),
                port,
            });
        }

        let Some((host, port_str)) = endpoint.rsplit_once(':') else {
            return Err(invalid());
        };
        if !is_valid_ascii_hostname_or_ipv4(host) {
            return Err(invalid());
        }
        let Some(port) = parse_nonzero_port(port_str) else {
            return Err(invalid());
        };
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// Returns the validated ASCII hostname, IPv4 literal, or bracket-stripped IPv6 literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated nonzero UDP port (`1..=65_535`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Formats the canonical `host:port` (or `[ipv6]:port` for IPv6 literals) endpoint string.
    #[must_use]
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl DhtDiscoverySettings {
    /// Constructs the canonical admitted default DHT discovery configuration with zero runtime validation.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
    /// // Contract: DhtDiscoverySettings::defaults constructs the canonical default configuration bound to DiscoveryIdentifier::Dht.
    /// // Arrange: none.
    /// // Act: invoke DhtDiscoverySettings::defaults().
    /// // Assert: member_identifier is DiscoveryIdentifier::Dht, schema_version is V1, and bootstrap_nodes holds the two shipped mainline DHT seeds.
    /// use adapter_discovery_dht::settings::{
    ///     DEFAULT_QUERY_FAN_OUT, DhtDiscoverySettings, DhtDiscoverySettingsSchemaVersion,
    ///     DhtUdpBindScope,
    /// };
    /// use discovery_port::declaration::DiscoveryIdentifier;
    ///
    /// // Arrange
    ///
    /// // Act
    /// let defaults = DhtDiscoverySettings::defaults();
    ///
    /// // Assert
    /// assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Dht);
    /// assert_eq!(defaults.schema_version(), DhtDiscoverySettingsSchemaVersion::V1);
    /// assert_eq!(defaults.bootstrap_nodes().len(), 2);
    /// assert_eq!(defaults.query_fan_out(), DEFAULT_QUERY_FAN_OUT);
    /// assert_eq!(defaults.udp_bind_scope(), DhtUdpBindScope::Ipv4Unspecified);
    /// ```
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            schema_version: DhtDiscoverySettingsSchemaVersion::V1,
            bootstrap_nodes: vec![
                DhtBootstrapNode {
                    host: "router.bittorrent.com".to_owned(),
                    port: 6_881,
                },
                DhtBootstrapNode {
                    host: "dht.transmissionbt.com".to_owned(),
                    port: 6_881,
                },
            ],
            query_fan_out: DEFAULT_QUERY_FAN_OUT,
            max_concurrent_lookups: DEFAULT_MAX_CONCURRENT_LOOKUPS,
            max_candidates_per_query: DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                NonZeroU8PerSourceCandidateLimitParams {
                    limit: DEFAULT_CANDIDATES_NON_ZERO_U8,
                },
            ),
            udp_bind_scope: DhtUdpBindScope::Ipv4Unspecified,
            udp_bind_port: DEFAULT_UDP_BIND_PORT,
            max_udp_datagram_bytes: DEFAULT_MAX_UDP_DATAGRAM_BYTES,
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
            retry_backoff_ceiling_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
        }
    }

    /// Returns the fixed discovery family member identifier ([`DiscoveryIdentifier::Dht`]).
    #[must_use]
    pub const fn member_identifier(&self) -> DiscoveryIdentifier {
        DiscoveryIdentifier::Dht
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> DhtDiscoverySettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the non-empty bounded slice of admitted mainline DHT bootstrap endpoints.
    #[must_use]
    pub fn bootstrap_nodes(&self) -> &[DhtBootstrapNode] {
        &self.bootstrap_nodes
    }

    /// Returns the bounded Kademlia query fan-out (`1..=16`).
    #[must_use]
    pub const fn query_fan_out(&self) -> u8 {
        self.query_fan_out
    }

    /// Returns the bounded concurrent active lookup ceiling (`1..=32`).
    #[must_use]
    pub const fn max_concurrent_lookups(&self) -> u8 {
        self.max_concurrent_lookups
    }

    /// Returns the bounded per-query candidate peer limit (`1..=256`).
    #[must_use]
    pub const fn max_candidates_per_query(&self) -> DiscoveryPerSourceCandidateLimit {
        self.max_candidates_per_query
    }

    /// Returns the admitted local UDP socket bind scope.
    #[must_use]
    pub const fn udp_bind_scope(&self) -> DhtUdpBindScope {
        self.udp_bind_scope
    }

    /// Returns the admitted local UDP bind port (`0` for ephemeral or `1_024..=65_535`).
    #[must_use]
    pub const fn udp_bind_port(&self) -> u16 {
        self.udp_bind_port
    }

    /// Returns the bounded KRPC UDP datagram receive buffer ceiling in bytes (`512..=4_096`).
    #[must_use]
    pub const fn max_udp_datagram_bytes(&self) -> u16 {
        self.max_udp_datagram_bytes
    }

    /// Returns the bounded per-query call deadline in milliseconds (`100..=60_000`).
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the bounded exponential retry initial backoff delay in milliseconds (`50..=10_000`).
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Returns the bounded exponential retry backoff ceiling in milliseconds (`100..=60_000`).
    #[must_use]
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Returns the bounded maximum retry attempt count (`0..=8`).
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }
}

impl fmt::Display for DhtDiscoverySettingsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsSizeLimit {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "dht discovery settings document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DocumentNotObject => {
                write!(f, "dht discovery settings payload must be a JSON object")
            }
            Self::TooManyDocumentKeys {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "dht discovery settings document key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => {
                write!(f, "unrecognized dht discovery setting key `{key}`")
            }
            Self::InvalidFieldType { field } => write!(
                f,
                "invalid JSON value type or string length for dht discovery setting `{}`",
                field.name()
            ),
            Self::UnsupportedSchemaVersion { version } => {
                write!(
                    f,
                    "unsupported dht discovery settings schema version `{version}`"
                )
            }
            Self::UnknownUdpBindScope { scope } => {
                write!(f, "unrecognized dht discovery UDP bind scope `{scope}`")
            }
            Self::EmptyBootstrapNodes => {
                write!(
                    f,
                    "dht discovery setting `bootstrap_nodes` must contain at least one endpoint"
                )
            }
            Self::TooManyBootstrapNodes {
                actual_count,
                max_count,
            } => write!(
                f,
                "dht discovery setting `bootstrap_nodes` count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InvalidBootstrapEndpoint { index, endpoint } => write!(
                f,
                "invalid dht discovery bootstrap endpoint `{endpoint}` at index {index}"
            ),
            Self::QueryFanOutOutOfBounds { actual, min, max } => write!(
                f,
                "dht discovery setting `query_fan_out` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::MaxConcurrentLookupsOutOfBounds { actual, min, max } => write!(
                f,
                "dht discovery setting `max_concurrent_lookups` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::MaxCandidatesPerQueryOutOfBounds { actual, min, max } => write!(
                f,
                "dht discovery setting `max_candidates_per_query` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::UdpBindPortOutOfBounds {
                actual,
                min_explicit,
                max,
            } => write!(
                f,
                "dht discovery setting `udp_bind_port` value {actual} must be 0 or within {min_explicit}..={max}"
            ),
            Self::MaxUdpDatagramBytesOutOfBounds { actual, min, max } => write!(
                f,
                "dht discovery setting `max_udp_datagram_bytes` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht discovery setting `call_deadline_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht discovery setting `retry_initial_backoff_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "dht discovery setting `retry_backoff_ceiling_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                f,
                "dht discovery setting `retry_backoff_ceiling_millis` ({ceiling_millis}) must be at least `retry_initial_backoff_millis` ({initial_millis})"
            ),
            Self::MaxRetryAttemptsOutOfBounds { actual, min, max } => write!(
                f,
                "dht discovery setting `max_retry_attempts` value {actual} is outside inclusive bounds {min}..={max}"
            ),
        }
    }
}

impl Error for DhtDiscoverySettingsRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
