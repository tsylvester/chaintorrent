//! Closed-set identifier tables, spellings, nonzero wire codes, and boundary admissions for [`super`].

use super::interface::{
    PaymasterSettingKey, PaymasterSettingKeyAdmissionReturn, PaymasterSettingsConfigurationRefusal,
    PaymasterSettingsDomain, PaymasterSettingsDomainAdmissionReturn,
    PaymasterSettingsSchemaVersion, PaymasterSettingsSchemaVersionAdmissionReturn,
};

impl PaymasterSettingsDomain {
    /// Complete canonical variant list in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::SchemaVersion, Self::SettingKey];

    /// Returns the canonical lowercase snake-case boundary spelling for `self`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::SettingKey => "setting_key",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::SettingKey => 3_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`Self`], failing closed on any unrecognized text.
    pub fn try_from_name(name: &str) -> PaymasterSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> PaymasterSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::SchemaVersion),
            3_u8 => Ok(Self::SettingKey),
            _ => Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymasterSettingsDomain {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: &str) -> PaymasterSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymasterSettingsDomain {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: u8) -> PaymasterSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymasterSettingsSchemaVersion {
    /// Complete canonical variant list in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8`).
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case boundary spelling for `self`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a canonical boundary spelling into [`Self`], failing closed on any unrecognized text.
    pub fn try_from_name(name: &str) -> PaymasterSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: PaymasterSettingsDomain::SchemaVersion,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> PaymasterSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
                domain: PaymasterSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymasterSettingsSchemaVersion {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: &str) -> PaymasterSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymasterSettingsSchemaVersion {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: u8) -> PaymasterSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymasterSettingKey {
    /// Complete canonical variant list in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=21_u8`).
    pub const ALL: [Self; 21] = [
        Self::SchemaVersion,
        Self::EndpointUrl,
        Self::AdmittedChainIds,
        Self::AcceptedQuotaAllowanceForms,
        Self::AcceptedActions,
        Self::TlsFallbackFloorGroup,
        Self::PinnedMlDsa87KeyCommitmentHex,
        Self::ZeroRttEarlyDataEnabled,
        Self::AllowNonzeroPaid,
        Self::ReplayKeyingMode,
        Self::MaxCallPayloadBytes,
        Self::MaxWireResponseBytes,
        Self::MaxSponsorUnitsPerIntent,
        Self::MaxSponsorUnitsPerIdentityWindow,
        Self::MaxGlobalSponsorUnitsPerWindow,
        Self::LiabilityWindowSeconds,
        Self::MaxSponsoredIntentsPerIdentityWindow,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::InitialBackoffMillis,
        Self::MaxBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON field spelling for `self`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::EndpointUrl => "endpoint_url",
            Self::AdmittedChainIds => "admitted_chain_ids",
            Self::AcceptedQuotaAllowanceForms => "accepted_quota_allowance_forms",
            Self::AcceptedActions => "accepted_actions",
            Self::TlsFallbackFloorGroup => "tls_fallback_floor_group",
            Self::PinnedMlDsa87KeyCommitmentHex => "pinned_mldsa87_key_commitment_hex",
            Self::ZeroRttEarlyDataEnabled => "zero_rtt_early_data_enabled",
            Self::AllowNonzeroPaid => "allow_nonzero_paid",
            Self::ReplayKeyingMode => "replay_keying_mode",
            Self::MaxCallPayloadBytes => "max_call_payload_bytes",
            Self::MaxWireResponseBytes => "max_wire_response_bytes",
            Self::MaxSponsorUnitsPerIntent => "max_sponsor_units_per_intent",
            Self::MaxSponsorUnitsPerIdentityWindow => "max_sponsor_units_per_identity_window",
            Self::MaxGlobalSponsorUnitsPerWindow => "max_global_sponsor_units_per_window",
            Self::LiabilityWindowSeconds => "liability_window_seconds",
            Self::MaxSponsoredIntentsPerIdentityWindow => {
                "max_sponsored_intents_per_identity_window"
            }
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::InitialBackoffMillis => "initial_backoff_millis",
            Self::MaxBackoffMillis => "max_backoff_millis",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::EndpointUrl => 2_u8,
            Self::AdmittedChainIds => 3_u8,
            Self::AcceptedQuotaAllowanceForms => 4_u8,
            Self::AcceptedActions => 5_u8,
            Self::TlsFallbackFloorGroup => 6_u8,
            Self::PinnedMlDsa87KeyCommitmentHex => 7_u8,
            Self::ZeroRttEarlyDataEnabled => 8_u8,
            Self::AllowNonzeroPaid => 9_u8,
            Self::ReplayKeyingMode => 10_u8,
            Self::MaxCallPayloadBytes => 11_u8,
            Self::MaxWireResponseBytes => 12_u8,
            Self::MaxSponsorUnitsPerIntent => 13_u8,
            Self::MaxSponsorUnitsPerIdentityWindow => 14_u8,
            Self::MaxGlobalSponsorUnitsPerWindow => 15_u8,
            Self::LiabilityWindowSeconds => 16_u8,
            Self::MaxSponsoredIntentsPerIdentityWindow => 17_u8,
            Self::CallDeadlineMillis => 18_u8,
            Self::MaxRetryAttempts => 19_u8,
            Self::InitialBackoffMillis => 20_u8,
            Self::MaxBackoffMillis => 21_u8,
        }
    }

    /// Admits a canonical JSON key spelling into [`Self`], failing closed on any unrecognized key.
    pub fn try_from_name(name: &str) -> PaymasterSettingKeyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: PaymasterSettingsDomain::SettingKey,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` or out-of-range codes.
    pub fn try_from_wire_code(wire_code: u8) -> PaymasterSettingKeyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::EndpointUrl),
            3_u8 => Ok(Self::AdmittedChainIds),
            4_u8 => Ok(Self::AcceptedQuotaAllowanceForms),
            5_u8 => Ok(Self::AcceptedActions),
            6_u8 => Ok(Self::TlsFallbackFloorGroup),
            7_u8 => Ok(Self::PinnedMlDsa87KeyCommitmentHex),
            8_u8 => Ok(Self::ZeroRttEarlyDataEnabled),
            9_u8 => Ok(Self::AllowNonzeroPaid),
            10_u8 => Ok(Self::ReplayKeyingMode),
            11_u8 => Ok(Self::MaxCallPayloadBytes),
            12_u8 => Ok(Self::MaxWireResponseBytes),
            13_u8 => Ok(Self::MaxSponsorUnitsPerIntent),
            14_u8 => Ok(Self::MaxSponsorUnitsPerIdentityWindow),
            15_u8 => Ok(Self::MaxGlobalSponsorUnitsPerWindow),
            16_u8 => Ok(Self::LiabilityWindowSeconds),
            17_u8 => Ok(Self::MaxSponsoredIntentsPerIdentityWindow),
            18_u8 => Ok(Self::CallDeadlineMillis),
            19_u8 => Ok(Self::MaxRetryAttempts),
            20_u8 => Ok(Self::InitialBackoffMillis),
            21_u8 => Ok(Self::MaxBackoffMillis),
            _ => Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
                domain: PaymasterSettingsDomain::SettingKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymasterSettingKey {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: &str) -> PaymasterSettingKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymasterSettingKey {
    type Error = PaymasterSettingsConfigurationRefusal;

    fn try_from(value: u8) -> PaymasterSettingKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
