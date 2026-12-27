//! Closed identifier `ALL` slices, canonical lowercase snake-case `name` projections, and fail-closed `try_from_name` / `TryFrom<&str>` boundary admissions for [`super`].

use super::interface::{
    PexDiscoverySettingField, PexDiscoverySettingsRefusal, PexDiscoverySettingsSchemaVersion,
};

impl PexDiscoverySettingsSchemaVersion {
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
    pub fn try_from_name(name: &str) -> Result<Self, PexDiscoverySettingsRefusal> {
        for &candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for PexDiscoverySettingsSchemaVersion {
    type Error = PexDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl PexDiscoverySettingField {
    /// Complete closed set of declared settings JSON keys in ascending `Ord` order.
    pub const ALL: &'static [Self] = &[
        Self::SchemaVersion,
        Self::MaxPeerFanOut,
        Self::MaxObservationRounds,
        Self::MaxPexMessageBytes,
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
            Self::MaxPeerFanOut => "max_peer_fan_out",
            Self::MaxObservationRounds => "max_observation_rounds",
            Self::MaxPexMessageBytes => "max_pex_message_bytes",
            Self::MaxCandidatesPerQuery => "max_candidates_per_query",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryBackoffCeilingMillis => "retry_backoff_ceiling_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
        }
    }

    /// Admits a boundary JSON key name against [`Self::ALL`], failing closed on unrecognized keys.
    pub fn try_from_name(name: &str) -> Result<Self, PexDiscoverySettingsRefusal> {
        for &candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PexDiscoverySettingsRefusal::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for PexDiscoverySettingField {
    type Error = PexDiscoverySettingsRefusal;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}
