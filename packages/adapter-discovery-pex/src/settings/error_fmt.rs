//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::PexDiscoverySettingsRefusal`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::PexDiscoverySettingsRefusal;

impl Display for PexDiscoverySettingsRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsSizeLimit {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "adapter-discovery-pex settings document size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::DocumentNotObject => write!(
                formatter,
                "adapter-discovery-pex settings document root must be a JSON object"
            ),
            Self::TooManyDocumentKeys {
                actual_keys,
                max_keys,
            } => write!(
                formatter,
                "adapter-discovery-pex settings document contains {actual_keys} keys, exceeding maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => write!(
                formatter,
                "adapter-discovery-pex settings document contains unrecognized key '{key}'"
            ),
            Self::InvalidFieldType { field } => write!(
                formatter,
                "adapter-discovery-pex settings field '{}' has an invalid JSON type or exceeds string length limit",
                field.name()
            ),
            Self::UnsupportedSchemaVersion { version } => write!(
                formatter,
                "adapter-discovery-pex settings schema_version '{version}' is unsupported"
            ),
            Self::MaxPeerFanOutOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-pex settings max_peer_fan_out {actual} is outside {min}..={max}"
            ),
            Self::MaxObservationRoundsOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-pex settings max_observation_rounds {actual} is outside {min}..={max}"
            ),
            Self::MaxPexMessageBytesOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-pex settings max_pex_message_bytes {actual} is outside {min}..={max}"
            ),
            Self::MaxCandidatesPerQueryOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-pex settings max_candidates_per_query {actual} is outside {min}..={max}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-pex settings call_deadline_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-pex settings retry_initial_backoff_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "adapter-discovery-pex settings retry_backoff_ceiling_millis {actual_millis} is outside {min_millis}..={max_millis}"
            ),
            Self::BackoffCeilingBelowInitialDelay {
                initial_millis,
                ceiling_millis,
            } => write!(
                formatter,
                "adapter-discovery-pex settings retry_backoff_ceiling_millis ({ceiling_millis}) must be >= retry_initial_backoff_millis ({initial_millis})"
            ),
            Self::MaxRetryAttemptsOutOfBounds { actual, min, max } => write!(
                formatter,
                "adapter-discovery-pex settings max_retry_attempts {actual} is outside {min}..={max}"
            ),
        }
    }
}

impl Error for PexDiscoverySettingsRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
