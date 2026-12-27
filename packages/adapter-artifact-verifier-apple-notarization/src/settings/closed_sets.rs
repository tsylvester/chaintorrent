//! Closed-set identifier implementations (`ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `TryFrom`) and secret-free `Display`/`Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    AppleNotarizationSettingsDomain, AppleNotarizationSettingsDomainAdmissionReturn,
    AppleNotarizationSettingsField, AppleNotarizationSettingsFieldAdmissionReturn,
    AppleNotarizationSettingsSchemaVersion, AppleNotarizationSettingsSchemaVersionAdmissionReturn,
    AppleNotarizationVerifierSettingsError, HistoricalSignerPolicy,
    HistoricalSignerPolicyAdmissionReturn, StapledTicketPolicy, StapledTicketPolicyAdmissionReturn,
};

impl AppleNotarizationSettingsDomain {
    /// All closed domain variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::TicketPolicy,
        Self::SignerLifecycle,
        Self::SettingField,
    ];

    /// Total canonical lowercase snake-case spelling for this domain.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::TicketPolicy => "ticket_policy",
            Self::SignerLifecycle => "signer_lifecycle",
            Self::SettingField => "setting_field",
        }
    }

    /// Admits a boundary string into [`Self`] fail-closed.
    pub fn try_from_name(name: &str) -> AppleNotarizationSettingsDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::SchemaVersion => 2,
            Self::TicketPolicy => 3,
            Self::SignerLifecycle => 4,
            Self::SettingField => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`Self`] fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> AppleNotarizationSettingsDomainAdmissionReturn {
        match wire_code {
            1 => Ok(Self::Domain),
            2 => Ok(Self::SchemaVersion),
            3 => Ok(Self::TicketPolicy),
            4 => Ok(Self::SignerLifecycle),
            5 => Ok(Self::SettingField),
            _ => Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for AppleNotarizationSettingsDomain {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: &str) -> AppleNotarizationSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AppleNotarizationSettingsDomain {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: u8) -> AppleNotarizationSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AppleNotarizationSettingsSchemaVersion {
    /// All closed schema-version variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this schema version.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a boundary string into [`Self`] fail-closed.
    pub fn try_from_name(name: &str) -> AppleNotarizationSettingsSchemaVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SchemaVersion,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`Self`] fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> AppleNotarizationSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1 => Ok(Self::V1),
            _ => Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
                domain: AppleNotarizationSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for AppleNotarizationSettingsSchemaVersion {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: &str) -> AppleNotarizationSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AppleNotarizationSettingsSchemaVersion {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: u8) -> AppleNotarizationSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StapledTicketPolicy {
    /// All closed stapled-ticket policy variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::StapledOnly, Self::HardenedRuntime];

    /// Total canonical lowercase snake-case spelling for this policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::StapledOnly => "stapled_only",
            Self::HardenedRuntime => "hardened_runtime",
        }
    }

    /// Admits a boundary string into [`Self`] fail-closed.
    pub fn try_from_name(name: &str) -> StapledTicketPolicyAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::TicketPolicy,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StapledOnly => 1,
            Self::HardenedRuntime => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`Self`] fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> StapledTicketPolicyAdmissionReturn {
        match wire_code {
            1 => Ok(Self::StapledOnly),
            2 => Ok(Self::HardenedRuntime),
            _ => Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
                domain: AppleNotarizationSettingsDomain::TicketPolicy,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for StapledTicketPolicy {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: &str) -> StapledTicketPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StapledTicketPolicy {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: u8) -> StapledTicketPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl HistoricalSignerPolicy {
    /// All closed historical-signer policy variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ValidityWindow, Self::ActiveOnly];

    /// Total canonical lowercase snake-case spelling for this policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidityWindow => "validity_window",
            Self::ActiveOnly => "active_only",
        }
    }

    /// Admits a boundary string into [`Self`] fail-closed.
    pub fn try_from_name(name: &str) -> HistoricalSignerPolicyAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SignerLifecycle,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValidityWindow => 1,
            Self::ActiveOnly => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`Self`] fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> HistoricalSignerPolicyAdmissionReturn {
        match wire_code {
            1 => Ok(Self::ValidityWindow),
            2 => Ok(Self::ActiveOnly),
            _ => Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
                domain: AppleNotarizationSettingsDomain::SignerLifecycle,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for HistoricalSignerPolicy {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: &str) -> HistoricalSignerPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HistoricalSignerPolicy {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: u8) -> HistoricalSignerPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AppleNotarizationSettingsField {
    /// All sixteen closed setting field variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 16] = [
        Self::SchemaVersion,
        Self::TrustedRootId,
        Self::TicketPolicy,
        Self::MinTicketVersion,
        Self::SignerLifecycle,
        Self::TrustedKeyLimit,
        Self::CertChainDepth,
        Self::ArtifactByteCeiling,
        Self::BundleByteCeiling,
        Self::ReceiptByteCeiling,
        Self::ClockSkewMillis,
        Self::CallDeadlineMillis,
        Self::RetryAttempts,
        Self::InitialBackoffMillis,
        Self::MaxBackoffMillis,
        Self::JitterRatioBps,
    ];

    /// Total canonical lowercase snake-case JSON key spelling for this field.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::TrustedRootId => "trusted_root_id",
            Self::TicketPolicy => "stapled_ticket_policy",
            Self::MinTicketVersion => "min_notarization_ticket_version",
            Self::SignerLifecycle => "historical_signer_policy",
            Self::TrustedKeyLimit => "max_trusted_signer_keys",
            Self::CertChainDepth => "max_certificate_chain_depth",
            Self::ArtifactByteCeiling => "max_artifact_bytes",
            Self::BundleByteCeiling => "max_signature_bundle_bytes",
            Self::ReceiptByteCeiling => "max_notarization_receipt_bytes",
            Self::ClockSkewMillis => "max_clock_skew_millis",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryAttempts => "max_retry_attempts",
            Self::InitialBackoffMillis => "retry_initial_backoff_millis",
            Self::MaxBackoffMillis => "retry_max_backoff_millis",
            Self::JitterRatioBps => "retry_jitter_ratio_bps",
        }
    }

    /// Admits a boundary JSON key string into [`Self`] fail-closed.
    pub fn try_from_name(name: &str) -> AppleNotarizationSettingsFieldAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SettingField,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1,
            Self::TrustedRootId => 2,
            Self::TicketPolicy => 3,
            Self::MinTicketVersion => 4,
            Self::SignerLifecycle => 5,
            Self::TrustedKeyLimit => 6,
            Self::CertChainDepth => 7,
            Self::ArtifactByteCeiling => 8,
            Self::BundleByteCeiling => 9,
            Self::ReceiptByteCeiling => 10,
            Self::ClockSkewMillis => 11,
            Self::CallDeadlineMillis => 12,
            Self::RetryAttempts => 13,
            Self::InitialBackoffMillis => 14,
            Self::MaxBackoffMillis => 15,
            Self::JitterRatioBps => 16,
        }
    }

    /// Admits a boundary `u8` wire code into [`Self`] fail-closed.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> AppleNotarizationSettingsFieldAdmissionReturn {
        match wire_code {
            1 => Ok(Self::SchemaVersion),
            2 => Ok(Self::TrustedRootId),
            3 => Ok(Self::TicketPolicy),
            4 => Ok(Self::MinTicketVersion),
            5 => Ok(Self::SignerLifecycle),
            6 => Ok(Self::TrustedKeyLimit),
            7 => Ok(Self::CertChainDepth),
            8 => Ok(Self::ArtifactByteCeiling),
            9 => Ok(Self::BundleByteCeiling),
            10 => Ok(Self::ReceiptByteCeiling),
            11 => Ok(Self::ClockSkewMillis),
            12 => Ok(Self::CallDeadlineMillis),
            13 => Ok(Self::RetryAttempts),
            14 => Ok(Self::InitialBackoffMillis),
            15 => Ok(Self::MaxBackoffMillis),
            16 => Ok(Self::JitterRatioBps),
            _ => Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
                domain: AppleNotarizationSettingsDomain::SettingField,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for AppleNotarizationSettingsField {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: &str) -> AppleNotarizationSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AppleNotarizationSettingsField {
    type Error = AppleNotarizationVerifierSettingsError;

    fn try_from(value: u8) -> AppleNotarizationSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for AppleNotarizationVerifierSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentTooSmall {
                min_bytes,
                actual_bytes,
            } => write!(
                formatter,
                "apple notarization settings document too small: {actual_bytes} bytes < minimum {min_bytes} bytes"
            ),
            Self::DocumentExceedsMaximumBytes {
                max_bytes,
                actual_bytes,
            } => write!(
                formatter,
                "apple notarization settings document exceeds maximum: {actual_bytes} bytes > maximum {max_bytes} bytes"
            ),
            Self::InvalidUtf8Document => {
                formatter.write_str("apple notarization settings document is not valid UTF-8")
            }
            Self::MalformedJsonDocument => formatter.write_str(
                "apple notarization settings document failed strict JSON syntax parsing",
            ),
            Self::DuplicateJsonKey { key } => {
                write!(
                    formatter,
                    "apple notarization settings JSON object contains duplicate key `{key}`"
                )
            }
            Self::JsonDepthExceedsMaximum {
                max_depth,
                actual_depth,
            } => write!(
                formatter,
                "apple notarization settings JSON nesting depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::RootNotJsonObject => formatter
                .write_str("apple notarization settings JSON document root must be an object"),
            Self::TopLevelKeyCountExceedsMaximum {
                max_keys,
                actual_keys,
            } => write!(
                formatter,
                "apple notarization settings JSON object has {actual_keys} top-level keys > maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => {
                write!(
                    formatter,
                    "apple notarization settings contains unknown setting key `{key}`"
                )
            }
            Self::InvalidFieldType { field } => {
                write!(
                    formatter,
                    "apple notarization settings field `{}` has an incompatible JSON value type",
                    field.name()
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unknown identifier `{unrecognized_name}` for apple notarization settings domain `{}`",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unknown wire code {wire_code} for apple notarization settings domain `{}`",
                domain.name()
            ),
            Self::InvalidTrustedRootIdLength {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                formatter,
                "apple notarization trusted_root_id length {actual_bytes} outside {min_bytes}..={max_bytes} bytes"
            ),
            Self::InvalidTrustedRootIdCharacter { byte_index } => write!(
                formatter,
                "apple notarization trusted_root_id contains disallowed character at byte index {byte_index}"
            ),
            Self::IntegerSettingOutOfBounds {
                field,
                min_value,
                max_value,
                actual_value,
            } => write!(
                formatter,
                "apple notarization settings field `{}` value {actual_value} outside {min_value}..={max_value}",
                field.name()
            ),
            Self::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis,
                max_backoff_millis,
            } => write!(
                formatter,
                "apple notarization settings retry_initial_backoff_millis ({initial_backoff_millis}) exceeds retry_max_backoff_millis ({max_backoff_millis})"
            ),
            Self::MaxBackoffExceedsCallDeadline {
                max_backoff_millis,
                call_deadline_millis,
            } => write!(
                formatter,
                "apple notarization settings retry_max_backoff_millis ({max_backoff_millis}) exceeds call_deadline_millis ({call_deadline_millis})"
            ),
        }
    }
}

impl Error for AppleNotarizationVerifierSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
