//! Inherent methods, boundary admissions, [`TrackerDiscoverySettings::defaults`], read-only
//! accessors, and error trait implementations for [`super`].

use std::error::Error;
use std::fmt;
use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit, NonZeroU8PerSourceCandidateLimitParams,
};

use super::interface::{
    DEFAULT_ANNOUNCE_FAN_OUT, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_HTTP_RESPONSE_BYTES,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    TrackerDiscoverySettingField, TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal,
    TrackerDiscoverySettingsSchemaVersion, TrackerEndpointScheme, TrackerEndpointUrl,
};

const DEFAULT_CANDIDATES_NON_ZERO_U8: NonZeroU8 = match NonZeroU8::new(64_u8) {
    Some(value) => value,
    None => unreachable!(),
};

impl TrackerDiscoverySettingsSchemaVersion {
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
    pub fn try_from_name(name: &str) -> Result<Self, TrackerDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for TrackerDiscoverySettingsSchemaVersion {
    type Error = TrackerDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TrackerEndpointScheme {
    /// All closed admitted tracker transport schemes in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Http, Self::Udp];

    /// Returns the distinct canonical lowercase spelling for this tracker transport scheme.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Udp => "udp",
        }
    }

    /// Returns the default port for this scheme (`Some(80)` for `Http`, `None` for `Udp` because BEP-15 UDP tracker endpoints require an explicit nonzero port).
    #[must_use]
    pub const fn default_port(self) -> Option<u16> {
        match self {
            Self::Http => Some(80_u16),
            Self::Udp => None,
        }
    }

    /// Admits a boundary tracker scheme spelling against [`Self::ALL`], failing closed on unknown schemes including `"https"`.
    pub fn try_from_name(name: &str) -> Result<Self, TrackerDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(TrackerDiscoverySettingsRefusal::UnknownTrackerScheme {
            scheme: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for TrackerEndpointScheme {
    type Error = TrackerDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TrackerDiscoverySettingField {
    /// All closed setting fields in strictly ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::SchemaVersion,
        Self::TrackerUrls,
        Self::AnnounceFanOut,
        Self::MaxHttpResponseBytes,
        Self::MaxUdpDatagramBytes,
        Self::MaxCandidatesPerQuery,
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
            Self::TrackerUrls => "tracker_urls",
            Self::AnnounceFanOut => "announce_fan_out",
            Self::MaxHttpResponseBytes => "max_http_response_bytes",
            Self::MaxUdpDatagramBytes => "max_udp_datagram_bytes",
            Self::MaxCandidatesPerQuery => "max_candidates_per_query",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryBackoffCeilingMillis => "retry_backoff_ceiling_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
        }
    }

    /// Admits a boundary setting-field spelling against [`Self::ALL`], failing closed on unknown keys.
    pub fn try_from_name(name: &str) -> Result<Self, TrackerDiscoverySettingsRefusal> {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for TrackerDiscoverySettingField {
    type Error = TrackerDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TrackerDiscoverySettings {
    /// Constructs the canonical admitted default tracker discovery configuration with zero runtime validation.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
    /// // Contract: TrackerDiscoverySettings::defaults constructs the canonical default configuration bound to DiscoveryIdentifier::Tracker.
    /// // Arrange: none.
    /// // Act: invoke TrackerDiscoverySettings::defaults().
    /// // Assert: member_identifier is DiscoveryIdentifier::Tracker, schema_version is V1, and tracker_urls holds both shipped UDP and HTTP endpoints.
    /// use adapter_discovery_tracker::settings::{
    ///     DEFAULT_ANNOUNCE_FAN_OUT, TrackerDiscoverySettings,
    ///     TrackerDiscoverySettingsSchemaVersion,
    /// };
    /// use discovery_port::declaration::DiscoveryIdentifier;
    ///
    /// // Arrange
    ///
    /// // Act
    /// let defaults = TrackerDiscoverySettings::defaults();
    ///
    /// // Assert
    /// assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Tracker);
    /// assert_eq!(
    ///     defaults.schema_version(),
    ///     TrackerDiscoverySettingsSchemaVersion::V1
    /// );
    /// assert_eq!(defaults.tracker_urls().len(), 2);
    /// assert_eq!(defaults.announce_fan_out(), DEFAULT_ANNOUNCE_FAN_OUT);
    /// ```
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            schema_version: TrackerDiscoverySettingsSchemaVersion::V1,
            tracker_urls: vec![
                TrackerEndpointUrl {
                    scheme: TrackerEndpointScheme::Udp,
                    host: "tracker.chaintorrent.org".to_owned(),
                    port: 6_969,
                    path: "/announce".to_owned(),
                },
                TrackerEndpointUrl {
                    scheme: TrackerEndpointScheme::Http,
                    host: "tracker.chaintorrent.org".to_owned(),
                    port: 6_969,
                    path: "/announce".to_owned(),
                },
            ],
            announce_fan_out: DEFAULT_ANNOUNCE_FAN_OUT,
            max_http_response_bytes: DEFAULT_MAX_HTTP_RESPONSE_BYTES,
            max_udp_datagram_bytes: DEFAULT_MAX_UDP_DATAGRAM_BYTES,
            max_candidates_per_query: DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                NonZeroU8PerSourceCandidateLimitParams {
                    limit: DEFAULT_CANDIDATES_NON_ZERO_U8,
                },
            ),
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
            retry_backoff_ceiling_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
        }
    }

    /// Returns the fixed discovery family member identifier ([`DiscoveryIdentifier::Tracker`]).
    #[must_use]
    pub const fn member_identifier(&self) -> DiscoveryIdentifier {
        DiscoveryIdentifier::Tracker
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> TrackerDiscoverySettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the non-empty bounded slice of admitted `http://` and `udp://` tracker endpoint URLs.
    #[must_use]
    pub fn tracker_urls(&self) -> &[TrackerEndpointUrl] {
        &self.tracker_urls
    }

    /// Returns the bounded simultaneous outbound tracker announce fan-out (`1..=8`).
    #[must_use]
    pub const fn announce_fan_out(&self) -> u8 {
        self.announce_fan_out
    }

    /// Returns the bounded HTTP tracker response body ceiling in bytes (`4_096..=262_144`).
    #[must_use]
    pub const fn max_http_response_bytes(&self) -> u32 {
        self.max_http_response_bytes
    }

    /// Returns the bounded BEP-15 UDP tracker datagram receive buffer ceiling in bytes (`512..=4_096`).
    #[must_use]
    pub const fn max_udp_datagram_bytes(&self) -> u16 {
        self.max_udp_datagram_bytes
    }

    /// Returns the bounded per-query candidate peer limit (`1..=256`).
    #[must_use]
    pub const fn max_candidates_per_query(&self) -> DiscoveryPerSourceCandidateLimit {
        self.max_candidates_per_query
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

impl fmt::Display for TrackerDiscoverySettingsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsSizeLimit {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "tracker discovery settings document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DocumentNotObject => {
                write!(
                    f,
                    "tracker discovery settings payload must be a JSON object"
                )
            }
            Self::TooManyDocumentKeys {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "tracker discovery settings document key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => {
                write!(f, "unrecognized tracker discovery setting key `{key}`")
            }
            Self::InvalidFieldType { field } => write!(
                f,
                "invalid JSON value type or string length for tracker discovery setting `{}`",
                field.name()
            ),
            Self::UnsupportedSchemaVersion { version } => write!(
                f,
                "unsupported tracker discovery settings schema version `{version}`"
            ),
            Self::UnknownTrackerScheme { scheme } => write!(
                f,
                "unsupported tracker discovery transport scheme `{scheme}` (only `http` and `udp` are admitted)"
            ),
            Self::EmptyTrackerUrls => write!(
                f,
                "tracker discovery setting `tracker_urls` must contain at least one endpoint URL"
            ),
            Self::TooManyTrackerUrls {
                actual_count,
                max_count,
            } => write!(
                f,
                "tracker discovery setting `tracker_urls` count {actual_count} exceeds maximum {max_count}"
            ),
            Self::UnsupportedTrackerScheme { index, url, scheme } => write!(
                f,
                "unsupported tracker transport scheme `{scheme}` for URL `{url}` at index {index} (only `http` and `udp` are admitted)"
            ),
            Self::InvalidTrackerUrl { index, url } => write!(
                f,
                "invalid tracker discovery endpoint URL `{url}` at index {index}"
            ),
            Self::AnnounceFanOutOutOfBounds { actual, min, max } => write!(
                f,
                "tracker discovery setting `announce_fan_out` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::MaxHttpResponseBytesOutOfBounds { actual, min, max } => write!(
                f,
                "tracker discovery setting `max_http_response_bytes` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::MaxUdpDatagramBytesOutOfBounds { actual, min, max } => write!(
                f,
                "tracker discovery setting `max_udp_datagram_bytes` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::MaxCandidatesPerQueryOutOfBounds { actual, min, max } => write!(
                f,
                "tracker discovery setting `max_candidates_per_query` value {actual} is outside inclusive bounds {min}..={max}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "tracker discovery setting `call_deadline_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "tracker discovery setting `retry_initial_backoff_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "tracker discovery setting `retry_backoff_ceiling_millis` value {actual_millis} is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                f,
                "tracker discovery setting `retry_backoff_ceiling_millis` ({ceiling_millis}) must be at least `retry_initial_backoff_millis` ({initial_millis})"
            ),
            Self::MaxRetryAttemptsOutOfBounds { actual, min, max } => write!(
                f,
                "tracker discovery setting `max_retry_attempts` value {actual} is outside inclusive bounds {min}..={max}"
            ),
        }
    }
}

impl Error for TrackerDiscoverySettingsRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
