//! Closed identifier `ALL`, `name`, `try_from_name`, `TryFrom<&str>`, and preset-to-parameter projections for [`super`].

use super::interface::{
    Argon2idOverrideField, Argon2idOverrideFieldAdmissionReturn, Argon2idParameterSet,
    Argon2idPresetIdentifier, Argon2idPresetIdentifierAdmissionReturn, CustodyUpgradeVersionPolicy,
    CustodyUpgradeVersionPolicyAdmissionReturn, HIGH_ASSURANCE_256MIB_LANES,
    HIGH_ASSURANCE_256MIB_MEMORY_KIB, HIGH_ASSURANCE_256MIB_TIME_COST, IdentityStageSettingsDomain,
    IdentityStageSettingsDomainAdmissionReturn, IdentityStageSettingsError,
    IdentityStageSettingsField, IdentityStageSettingsFieldAdmissionReturn,
    IdentityStageSettingsSchemaVersion, IdentityStageSettingsSchemaVersionAdmissionReturn,
    LOW_RAM_19MIB_LANES, LOW_RAM_19MIB_MEMORY_KIB, LOW_RAM_19MIB_TIME_COST, STANDARD_64MIB_LANES,
    STANDARD_64MIB_MEMORY_KIB, STANDARD_64MIB_TIME_COST,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: IdentityStageSettingsDomain,
    candidate: &str,
) -> Result<T, IdentityStageSettingsError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(IdentityStageSettingsError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl IdentityStageSettingsDomain {
    /// Complete ordered array of all six [`IdentityStageSettingsDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::Argon2idPreset,
        Self::CustodyUpgradePolicy,
        Self::SettingsField,
        Self::Argon2idField,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::Argon2idPreset => "argon2id_preset",
            Self::CustodyUpgradePolicy => "custody_upgrade_policy",
            Self::SettingsField => "settings_field",
            Self::Argon2idField => "argon2id_field",
        }
    }

    /// Admits boundary text into its owning [`IdentityStageSettingsDomain`] variant.
    pub fn try_from_name(name: &str) -> IdentityStageSettingsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for IdentityStageSettingsDomain {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> IdentityStageSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl IdentityStageSettingsSchemaVersion {
    /// Complete ordered array of all admitted [`IdentityStageSettingsSchemaVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this closed schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary schema-version text into [`IdentityStageSettingsSchemaVersion`], failing closed with `UnsupportedSchemaVersion`.
    pub fn try_from_name(name: &str) -> IdentityStageSettingsSchemaVersionAdmissionReturn {
        for &variant in &Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(IdentityStageSettingsError::UnsupportedSchemaVersion {
            version_text: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for IdentityStageSettingsSchemaVersion {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> IdentityStageSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Argon2idPresetIdentifier {
    /// Complete ordered array of all three [`Argon2idPresetIdentifier`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::Standard64MiB,
        Self::LowRam19MiB,
        Self::HighAssurance256MiB,
    ];

    /// Total canonical lowercase snake-case spelling for this closed `Argon2id` preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard64MiB => "standard_64mib",
            Self::LowRam19MiB => "low_ram_19mib",
            Self::HighAssurance256MiB => "high_assurance_256mib",
        }
    }

    /// Admits boundary text into its owning [`Argon2idPresetIdentifier`] variant.
    pub fn try_from_name(name: &str) -> Argon2idPresetIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdentityStageSettingsDomain::Argon2idPreset,
            name,
        )
    }

    /// Projects this preset into its validated [`Argon2idParameterSet`] triple.
    #[must_use]
    pub const fn parameter_set(self) -> Argon2idParameterSet {
        match self {
            Self::Standard64MiB => Argon2idParameterSet {
                memory_kib: STANDARD_64MIB_MEMORY_KIB,
                time_cost: STANDARD_64MIB_TIME_COST,
                lanes: STANDARD_64MIB_LANES,
            },
            Self::LowRam19MiB => Argon2idParameterSet {
                memory_kib: LOW_RAM_19MIB_MEMORY_KIB,
                time_cost: LOW_RAM_19MIB_TIME_COST,
                lanes: LOW_RAM_19MIB_LANES,
            },
            Self::HighAssurance256MiB => Argon2idParameterSet {
                memory_kib: HIGH_ASSURANCE_256MIB_MEMORY_KIB,
                time_cost: HIGH_ASSURANCE_256MIB_TIME_COST,
                lanes: HIGH_ASSURANCE_256MIB_LANES,
            },
        }
    }
}

impl TryFrom<&str> for Argon2idPresetIdentifier {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> Argon2idPresetIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl CustodyUpgradeVersionPolicy {
    /// Complete ordered array of both [`CustodyUpgradeVersionPolicy`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::StrictNextVersion, Self::AnyStrictlyAdvancing];

    /// Total canonical lowercase snake-case spelling for this closed custody-upgrade policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StrictNextVersion => "strict_next_version",
            Self::AnyStrictlyAdvancing => "any_strictly_advancing",
        }
    }

    /// Admits boundary text into its owning [`CustodyUpgradeVersionPolicy`] variant.
    pub fn try_from_name(name: &str) -> CustodyUpgradeVersionPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdentityStageSettingsDomain::CustodyUpgradePolicy,
            name,
        )
    }
}

impl TryFrom<&str> for CustodyUpgradeVersionPolicy {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> CustodyUpgradeVersionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl IdentityStageSettingsField {
    /// Complete ordered array of all fifteen [`IdentityStageSettingsField`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 15] = [
        Self::SchemaVersion,
        Self::Argon2idPreset,
        Self::Argon2idOverride,
        Self::TauSoftFreshnessSeconds,
        Self::QuorumEndpointCount,
        Self::QuorumAgreementThreshold,
        Self::OverflowEnvelopeChunkSize,
        Self::MaxOverflowEnvelopeChunks,
        Self::MaxRevocationViewAgeSeconds,
        Self::MinimumRevocationTier,
        Self::CustodyUpgradePolicy,
        Self::MinCustodyAdapterVersion,
        Self::MaxTargetCustodyAdapterVersion,
        Self::DefaultCheckpointLeaseTtlSeconds,
        Self::DefaultSubmissionMode,
    ];

    /// Total canonical lowercase snake-case JSON key spelling for this top-level field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::Argon2idPreset => "argon2id_preset",
            Self::Argon2idOverride => "argon2id_override",
            Self::TauSoftFreshnessSeconds => "tau_soft_freshness_seconds",
            Self::QuorumEndpointCount => "quorum_endpoint_count",
            Self::QuorumAgreementThreshold => "quorum_agreement_threshold",
            Self::OverflowEnvelopeChunkSize => "overflow_envelope_chunk_size",
            Self::MaxOverflowEnvelopeChunks => "max_overflow_envelope_chunks",
            Self::MaxRevocationViewAgeSeconds => "max_revocation_view_age_seconds",
            Self::MinimumRevocationTier => "minimum_revocation_tier",
            Self::CustodyUpgradePolicy => "custody_upgrade_policy",
            Self::MinCustodyAdapterVersion => "min_custody_adapter_version",
            Self::MaxTargetCustodyAdapterVersion => "max_target_custody_adapter_version",
            Self::DefaultCheckpointLeaseTtlSeconds => "default_checkpoint_lease_ttl_seconds",
            Self::DefaultSubmissionMode => "default_submission_mode",
        }
    }

    /// Admits boundary JSON key text into its owning [`IdentityStageSettingsField`] variant.
    pub fn try_from_name(name: &str) -> IdentityStageSettingsFieldAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdentityStageSettingsDomain::SettingsField,
            name,
        )
    }
}

impl TryFrom<&str> for IdentityStageSettingsField {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> IdentityStageSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Argon2idOverrideField {
    /// Complete ordered array of all three [`Argon2idOverrideField`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::MemoryKib, Self::TimeCost, Self::Lanes];

    /// Total canonical lowercase snake-case JSON key spelling for this nested override field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemoryKib => "memory_kib",
            Self::TimeCost => "time_cost",
            Self::Lanes => "lanes",
        }
    }

    /// Admits boundary JSON key text into its owning [`Argon2idOverrideField`] variant.
    pub fn try_from_name(name: &str) -> Argon2idOverrideFieldAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IdentityStageSettingsDomain::Argon2idField,
            name,
        )
    }
}

impl TryFrom<&str> for Argon2idOverrideField {
    type Error = IdentityStageSettingsError;

    fn try_from(value: &str) -> Argon2idOverrideFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}
