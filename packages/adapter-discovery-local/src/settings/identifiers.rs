//! Closed identifier `ALL` slices, canonical lowercase snake-case `name` projections, and fail-closed `try_from_name` / `TryFrom<&str>` boundary admissions for [`super`].

use super::interface::{
    LocalDiscoverySettingField, LocalDiscoverySettingsRefusal, LocalDiscoverySettingsSchemaVersion,
    LocalInterfaceScope,
};

impl LocalDiscoverySettingsSchemaVersion {
    /// Complete closed set of declared schema version variants in ascending `Ord` order.
    pub const ALL: &'static [Self] = &[Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a boundary schema version string against [`Self::ALL`], failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> Result<Self, LocalDiscoverySettingsRefusal> {
        for &candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LocalDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LocalDiscoverySettingsSchemaVersion {
    type Error = LocalDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl LocalInterfaceScope {
    /// Complete closed set of declared LAN interface scope variants in ascending `Ord` order.
    pub const ALL: &'static [Self] = &[
        Self::LoopbackOnly,
        Self::PrivateLanInterfaces,
        Self::AllLocalInterfaces,
    ];

    /// Returns the canonical lowercase snake-case spelling of this LAN interface scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LoopbackOnly => "loopback_only",
            Self::PrivateLanInterfaces => "private_lan_interfaces",
            Self::AllLocalInterfaces => "all_local_interfaces",
        }
    }

    /// Admits a boundary interface scope string against [`Self::ALL`], failing closed on unknown spellings.
    pub fn try_from_name(name: &str) -> Result<Self, LocalDiscoverySettingsRefusal> {
        for &candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LocalDiscoverySettingsRefusal::UnknownInterfaceScope {
            scope: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LocalInterfaceScope {
    type Error = LocalDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl LocalDiscoverySettingField {
    /// Complete closed set of declared settings JSON keys in ascending `Ord` order.
    pub const ALL: &'static [Self] = &[
        Self::SchemaVersion,
        Self::InterfaceScope,
        Self::MaxCandidatesPerQuery,
        Self::CallDeadlineMillis,
        Self::RetryInitialBackoffMillis,
        Self::RetryBackoffCeilingMillis,
        Self::MaxRetryAttempts,
    ];

    /// Returns the canonical lowercase snake-case JSON key name of this setting field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::InterfaceScope => "interface_scope",
            Self::MaxCandidatesPerQuery => "max_candidates_per_query",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryBackoffCeilingMillis => "retry_backoff_ceiling_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
        }
    }

    /// Admits a boundary JSON key name against [`Self::ALL`], failing closed on unrecognized keys.
    pub fn try_from_name(name: &str) -> Result<Self, LocalDiscoverySettingsRefusal> {
        for &candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(LocalDiscoverySettingsRefusal::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LocalDiscoverySettingField {
    type Error = LocalDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}
