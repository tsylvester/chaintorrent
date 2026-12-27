//! Closed configuration identifier implementations (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom<&str>`, `TryFrom<u8>`) for [`super`].

use super::interface::{
    RelayerSettingsDomain, RelayerSettingsDomainAdmissionReturn, RelayerSettingsField,
    RelayerSettingsFieldAdmissionReturn, RelayerSettingsJsonValueType,
    RelayerSettingsJsonValueTypeAdmissionReturn, RelayerSettingsSchemaVersion,
    RelayerSettingsSchemaVersionAdmissionReturn, RelayerSubmissionSettingsError,
};

impl RelayerSettingsDomain {
    /// Complete closed set in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::Field,
        Self::JsonValueType,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::Field => "field",
            Self::JsonValueType => "json_value_type",
        }
    }

    /// Returns the distinct nonzero `u8` wire code of this domain (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::SchemaVersion => 2,
            Self::Field => 3,
            Self::JsonValueType => 4,
        }
    }

    /// Admits a boundary string into [`RelayerSettingsDomain`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RelayerSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`RelayerSettingsDomain`], refusing `0_u8` and unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> RelayerSettingsDomainAdmissionReturn {
        match wire_code {
            1 => Ok(Self::Domain),
            2 => Ok(Self::SchemaVersion),
            3 => Ok(Self::Field),
            4 => Ok(Self::JsonValueType),
            _ => Err(RelayerSubmissionSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for RelayerSettingsDomain {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: &str) -> RelayerSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerSettingsDomain {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: u8) -> RelayerSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerSettingsSchemaVersion {
    /// Complete closed set in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8`).
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code of this schema version (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary string into [`RelayerSettingsSchemaVersion`], failing closed on unrecognized versions.
    pub fn try_from_name(name: &str) -> RelayerSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::SchemaVersion,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`RelayerSettingsSchemaVersion`], refusing `0_u8` and unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> RelayerSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1 => Ok(Self::V1),
            _ => Err(RelayerSubmissionSettingsError::UnknownWireCode {
                domain: RelayerSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for RelayerSettingsSchemaVersion {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: &str) -> RelayerSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerSettingsSchemaVersion {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: u8) -> RelayerSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerSettingsField {
    /// Complete closed set in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=21_u8`).
    pub const ALL: [Self; 21] = [
        Self::SchemaVersion,
        Self::EndpointUrl,
        Self::PinnedMlDsa87KeyCommitmentHex,
        Self::TlsFallbackFloorGroup,
        Self::AcceptedChainNamespaces,
        Self::AcceptedSponsorshipEnvelopeForms,
        Self::AcceptedQuotaAllowanceForms,
        Self::AcceptedActions,
        Self::SupportedConfirmationTiers,
        Self::MaxPerIntentSponsorUnits,
        Self::MaxPerIdentityWindowUnits,
        Self::MaxGlobalWindowUnits,
        Self::QuotaWindowDurationSeconds,
        Self::MaxIntentsPerIdentityPerWindow,
        Self::RequestDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::InitialBackoffMillis,
        Self::MaxBackoffMillis,
        Self::BackoffMultiplier,
        Self::MaxCallPayloadBytes,
        Self::MaxResponseBodyBytes,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this field.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::EndpointUrl => "endpoint_url",
            Self::PinnedMlDsa87KeyCommitmentHex => "pinned_mldsa87_key_commitment_hex",
            Self::TlsFallbackFloorGroup => "tls_fallback_floor_group",
            Self::AcceptedChainNamespaces => "accepted_chain_namespaces",
            Self::AcceptedSponsorshipEnvelopeForms => "accepted_sponsorship_envelope_forms",
            Self::AcceptedQuotaAllowanceForms => "accepted_quota_allowance_forms",
            Self::AcceptedActions => "accepted_actions",
            Self::SupportedConfirmationTiers => "supported_confirmation_tiers",
            Self::MaxPerIntentSponsorUnits => "max_per_intent_sponsor_units",
            Self::MaxPerIdentityWindowUnits => "max_per_identity_window_units",
            Self::MaxGlobalWindowUnits => "max_global_window_units",
            Self::QuotaWindowDurationSeconds => "quota_window_duration_seconds",
            Self::MaxIntentsPerIdentityPerWindow => "max_intents_per_identity_per_window",
            Self::RequestDeadlineMillis => "request_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::InitialBackoffMillis => "initial_backoff_millis",
            Self::MaxBackoffMillis => "max_backoff_millis",
            Self::BackoffMultiplier => "backoff_multiplier",
            Self::MaxCallPayloadBytes => "max_call_payload_bytes",
            Self::MaxResponseBodyBytes => "max_response_body_bytes",
        }
    }

    /// Returns the distinct nonzero `u8` wire code of this field (`1_u8..=21_u8`, `0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1,
            Self::EndpointUrl => 2,
            Self::PinnedMlDsa87KeyCommitmentHex => 3,
            Self::TlsFallbackFloorGroup => 4,
            Self::AcceptedChainNamespaces => 5,
            Self::AcceptedSponsorshipEnvelopeForms => 6,
            Self::AcceptedQuotaAllowanceForms => 7,
            Self::AcceptedActions => 8,
            Self::SupportedConfirmationTiers => 9,
            Self::MaxPerIntentSponsorUnits => 10,
            Self::MaxPerIdentityWindowUnits => 11,
            Self::MaxGlobalWindowUnits => 12,
            Self::QuotaWindowDurationSeconds => 13,
            Self::MaxIntentsPerIdentityPerWindow => 14,
            Self::RequestDeadlineMillis => 15,
            Self::MaxRetryAttempts => 16,
            Self::InitialBackoffMillis => 17,
            Self::MaxBackoffMillis => 18,
            Self::BackoffMultiplier => 19,
            Self::MaxCallPayloadBytes => 20,
            Self::MaxResponseBodyBytes => 21,
        }
    }

    /// Admits a boundary string into [`RelayerSettingsField`], failing closed on unrecognized field names.
    pub fn try_from_name(name: &str) -> RelayerSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::Field,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`RelayerSettingsField`], refusing `0_u8` and unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> RelayerSettingsFieldAdmissionReturn {
        match wire_code {
            1 => Ok(Self::SchemaVersion),
            2 => Ok(Self::EndpointUrl),
            3 => Ok(Self::PinnedMlDsa87KeyCommitmentHex),
            4 => Ok(Self::TlsFallbackFloorGroup),
            5 => Ok(Self::AcceptedChainNamespaces),
            6 => Ok(Self::AcceptedSponsorshipEnvelopeForms),
            7 => Ok(Self::AcceptedQuotaAllowanceForms),
            8 => Ok(Self::AcceptedActions),
            9 => Ok(Self::SupportedConfirmationTiers),
            10 => Ok(Self::MaxPerIntentSponsorUnits),
            11 => Ok(Self::MaxPerIdentityWindowUnits),
            12 => Ok(Self::MaxGlobalWindowUnits),
            13 => Ok(Self::QuotaWindowDurationSeconds),
            14 => Ok(Self::MaxIntentsPerIdentityPerWindow),
            15 => Ok(Self::RequestDeadlineMillis),
            16 => Ok(Self::MaxRetryAttempts),
            17 => Ok(Self::InitialBackoffMillis),
            18 => Ok(Self::MaxBackoffMillis),
            19 => Ok(Self::BackoffMultiplier),
            20 => Ok(Self::MaxCallPayloadBytes),
            21 => Ok(Self::MaxResponseBodyBytes),
            _ => Err(RelayerSubmissionSettingsError::UnknownWireCode {
                domain: RelayerSettingsDomain::Field,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for RelayerSettingsField {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: &str) -> RelayerSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerSettingsField {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: u8) -> RelayerSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RelayerSettingsJsonValueType {
    /// Complete closed set in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Text, Self::StringArray, Self::UnsignedInteger];

    /// Returns the canonical lowercase snake-case spelling of this expected JSON value type.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::StringArray => "string_array",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }

    /// Returns the distinct nonzero `u8` wire code of this JSON value type (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Text => 1,
            Self::StringArray => 2,
            Self::UnsignedInteger => 3,
        }
    }

    /// Admits a boundary string into [`RelayerSettingsJsonValueType`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RelayerSettingsJsonValueTypeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::JsonValueType,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary `u8` wire code into [`RelayerSettingsJsonValueType`], refusing `0_u8` and unknown codes.
    pub fn try_from_wire_code(wire_code: u8) -> RelayerSettingsJsonValueTypeAdmissionReturn {
        match wire_code {
            1 => Ok(Self::Text),
            2 => Ok(Self::StringArray),
            3 => Ok(Self::UnsignedInteger),
            _ => Err(RelayerSubmissionSettingsError::UnknownWireCode {
                domain: RelayerSettingsDomain::JsonValueType,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for RelayerSettingsJsonValueType {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: &str) -> RelayerSettingsJsonValueTypeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RelayerSettingsJsonValueType {
    type Error = RelayerSubmissionSettingsError;

    fn try_from(value: u8) -> RelayerSettingsJsonValueTypeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
