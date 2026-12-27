//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::SeederMapDiscoverySettingsRefusal`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::SeederMapDiscoverySettingsRefusal;

impl Display for SeederMapDiscoverySettingsRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsSizeLimit {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings document size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::DocumentNotObject => write!(
                formatter,
                "adapter-discovery-seeder-map settings document root must be a JSON object"
            ),
            Self::TooManyDocumentKeys {
                actual_keys,
                max_keys,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings document contains {actual_keys} keys, exceeding maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => write!(
                formatter,
                "adapter-discovery-seeder-map settings document contains unrecognized key '{key}'"
            ),
            Self::InvalidFieldType { field } => write!(
                formatter,
                "adapter-discovery-seeder-map settings field '{}' has an invalid JSON type or exceeds string length limit",
                field.name()
            ),
            Self::UnsupportedSchemaVersion { version } => write!(
                formatter,
                "adapter-discovery-seeder-map settings schema_version '{version}' is unsupported"
            ),
            Self::UnknownMinimumSettlementTier { tier } => write!(
                formatter,
                "adapter-discovery-seeder-map settings minimum_settlement_tier '{tier}' is unrecognized"
            ),
            Self::MaxDeploymentLocatorsPerQueryOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-seeder-map settings max_deployment_locators_per_query {actual} is outside {min}..={max}"
            ),
            Self::MaxCandidatesPerQueryOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-seeder-map settings max_candidates_per_query {actual} is outside {min}..={max}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings call_deadline_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings retry_initial_backoff_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings retry_backoff_ceiling_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                formatter,
                "adapter-discovery-seeder-map settings retry_backoff_ceiling_millis ({ceiling_millis}) must be >= retry_initial_backoff_millis ({initial_millis})"
            ),
            Self::MaxRetryAttemptsOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-seeder-map settings max_retry_attempts {actual} is outside {min}..={max}"
            ),
        }
    }
}

impl Error for SeederMapDiscoverySettingsRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
