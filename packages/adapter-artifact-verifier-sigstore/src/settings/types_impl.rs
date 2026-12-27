//! Implementations of closed-set identifiers (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`) for [`super`].

use super::interface::{
    HistoricalSignerPolicy, HistoricalSignerPolicyAdmissionReturn, RekorInclusionPolicy,
    RekorInclusionPolicyAdmissionReturn, SigstoreSettingsDomain,
    SigstoreSettingsDomainAdmissionReturn, SigstoreSettingsField,
    SigstoreSettingsFieldAdmissionReturn, SigstoreSettingsSchemaVersion,
    SigstoreSettingsSchemaVersionAdmissionReturn, SigstoreVerifierSettingsError,
};

impl SigstoreSettingsDomain {
    /// All closed domain variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::RekorPolicy,
        Self::SignerLifecycle,
        Self::SettingField,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::RekorPolicy => "rekor_policy",
            Self::SignerLifecycle => "signer_lifecycle",
            Self::SettingField => "setting_field",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::RekorPolicy => 3_u8,
            Self::SignerLifecycle => 4_u8,
            Self::SettingField => 5_u8,
        }
    }

    /// Admits a canonical domain spelling fail-closed.
    pub fn try_from_name(name: &str) -> SigstoreSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code fail-closed (`0_u8` reserved and refused).
    pub const fn try_from_wire_code(wire_code: u8) -> SigstoreSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::SchemaVersion),
            3_u8 => Ok(Self::RekorPolicy),
            4_u8 => Ok(Self::SignerLifecycle),
            5_u8 => Ok(Self::SettingField),
            _ => Err(SigstoreVerifierSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SigstoreSettingsDomain {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: &str) -> SigstoreSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SigstoreSettingsDomain {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: u8) -> SigstoreSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SigstoreSettingsSchemaVersion {
    /// All closed schema-version variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this schema version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a canonical schema-version spelling fail-closed.
    pub fn try_from_name(name: &str) -> SigstoreSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SchemaVersion,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code fail-closed (`0_u8` reserved and refused).
    pub const fn try_from_wire_code(wire_code: u8) -> SigstoreSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(SigstoreVerifierSettingsError::UnknownWireCode {
                domain: SigstoreSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SigstoreSettingsSchemaVersion {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: &str) -> SigstoreSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SigstoreSettingsSchemaVersion {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: u8) -> SigstoreSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RekorInclusionPolicy {
    /// All closed Rekor inclusion policies in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::VerifiedProof, Self::CheckpointQuorum];

    /// Returns the canonical lowercase snake-case spelling of this Rekor inclusion policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifiedProof => "verified_proof",
            Self::CheckpointQuorum => "checkpoint_quorum",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this Rekor inclusion policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::VerifiedProof => 1_u8,
            Self::CheckpointQuorum => 2_u8,
        }
    }

    /// Admits a canonical Rekor inclusion policy spelling fail-closed.
    pub fn try_from_name(name: &str) -> RekorInclusionPolicyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::RekorPolicy,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code fail-closed (`0_u8` reserved and refused).
    pub const fn try_from_wire_code(wire_code: u8) -> RekorInclusionPolicyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::VerifiedProof),
            2_u8 => Ok(Self::CheckpointQuorum),
            _ => Err(SigstoreVerifierSettingsError::UnknownWireCode {
                domain: SigstoreSettingsDomain::RekorPolicy,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for RekorInclusionPolicy {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: &str) -> RekorInclusionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RekorInclusionPolicy {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: u8) -> RekorInclusionPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl HistoricalSignerPolicy {
    /// All closed historical signer policies in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ValidityWindow, Self::ActiveOnly];

    /// Returns the canonical lowercase snake-case spelling of this historical signer policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidityWindow => "validity_window",
            Self::ActiveOnly => "active_only",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this historical signer policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValidityWindow => 1_u8,
            Self::ActiveOnly => 2_u8,
        }
    }

    /// Admits a canonical historical signer policy spelling fail-closed.
    pub fn try_from_name(name: &str) -> HistoricalSignerPolicyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SignerLifecycle,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code fail-closed (`0_u8` reserved and refused).
    pub const fn try_from_wire_code(wire_code: u8) -> HistoricalSignerPolicyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ValidityWindow),
            2_u8 => Ok(Self::ActiveOnly),
            _ => Err(SigstoreVerifierSettingsError::UnknownWireCode {
                domain: SigstoreSettingsDomain::SignerLifecycle,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for HistoricalSignerPolicy {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: &str) -> HistoricalSignerPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HistoricalSignerPolicy {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: u8) -> HistoricalSignerPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SigstoreSettingsField {
    /// All seventeen closed setting field identifiers in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 17] = [
        Self::SchemaVersion,
        Self::TrustedRootId,
        Self::RekorPolicy,
        Self::CheckpointQuorum,
        Self::SignerLifecycle,
        Self::TrustedKeyLimit,
        Self::CertChainDepth,
        Self::ArtifactByteCeiling,
        Self::BundleByteCeiling,
        Self::ProvenanceByteCeiling,
        Self::ClockSkewMillis,
        Self::AllowedTargetOses,
        Self::CallDeadlineMillis,
        Self::RetryAttempts,
        Self::InitialBackoffMillis,
        Self::MaxBackoffMillis,
        Self::JitterRatioBps,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this setting field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::TrustedRootId => "trusted_root_id",
            Self::RekorPolicy => "rekor_inclusion_policy",
            Self::CheckpointQuorum => "min_rekor_checkpoint_quorum",
            Self::SignerLifecycle => "historical_signer_policy",
            Self::TrustedKeyLimit => "max_trusted_signer_keys",
            Self::CertChainDepth => "max_certificate_chain_depth",
            Self::ArtifactByteCeiling => "max_artifact_bytes",
            Self::BundleByteCeiling => "max_signature_bundle_bytes",
            Self::ProvenanceByteCeiling => "max_provenance_payload_bytes",
            Self::ClockSkewMillis => "max_clock_skew_millis",
            Self::AllowedTargetOses => "allowed_target_oses",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryAttempts => "max_retry_attempts",
            Self::InitialBackoffMillis => "retry_initial_backoff_millis",
            Self::MaxBackoffMillis => "retry_max_backoff_millis",
            Self::JitterRatioBps => "retry_jitter_ratio_bps",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for this setting field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::TrustedRootId => 2_u8,
            Self::RekorPolicy => 3_u8,
            Self::CheckpointQuorum => 4_u8,
            Self::SignerLifecycle => 5_u8,
            Self::TrustedKeyLimit => 6_u8,
            Self::CertChainDepth => 7_u8,
            Self::ArtifactByteCeiling => 8_u8,
            Self::BundleByteCeiling => 9_u8,
            Self::ProvenanceByteCeiling => 10_u8,
            Self::ClockSkewMillis => 11_u8,
            Self::AllowedTargetOses => 12_u8,
            Self::CallDeadlineMillis => 13_u8,
            Self::RetryAttempts => 14_u8,
            Self::InitialBackoffMillis => 15_u8,
            Self::MaxBackoffMillis => 16_u8,
            Self::JitterRatioBps => 17_u8,
        }
    }

    /// Admits a canonical setting field JSON key spelling fail-closed.
    pub fn try_from_name(name: &str) -> SigstoreSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SettingField,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code fail-closed (`0_u8` reserved and refused).
    pub const fn try_from_wire_code(wire_code: u8) -> SigstoreSettingsFieldAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::TrustedRootId),
            3_u8 => Ok(Self::RekorPolicy),
            4_u8 => Ok(Self::CheckpointQuorum),
            5_u8 => Ok(Self::SignerLifecycle),
            6_u8 => Ok(Self::TrustedKeyLimit),
            7_u8 => Ok(Self::CertChainDepth),
            8_u8 => Ok(Self::ArtifactByteCeiling),
            9_u8 => Ok(Self::BundleByteCeiling),
            10_u8 => Ok(Self::ProvenanceByteCeiling),
            11_u8 => Ok(Self::ClockSkewMillis),
            12_u8 => Ok(Self::AllowedTargetOses),
            13_u8 => Ok(Self::CallDeadlineMillis),
            14_u8 => Ok(Self::RetryAttempts),
            15_u8 => Ok(Self::InitialBackoffMillis),
            16_u8 => Ok(Self::MaxBackoffMillis),
            17_u8 => Ok(Self::JitterRatioBps),
            _ => Err(SigstoreVerifierSettingsError::UnknownWireCode {
                domain: SigstoreSettingsDomain::SettingField,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SigstoreSettingsField {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: &str) -> SigstoreSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SigstoreSettingsField {
    type Error = SigstoreVerifierSettingsError;

    fn try_from(value: u8) -> SigstoreSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
