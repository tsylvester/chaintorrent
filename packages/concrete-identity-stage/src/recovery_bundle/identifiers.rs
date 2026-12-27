//! Closed recovery-bundle identifier `ALL`, `name`, `wire_code`, `try_from_name`, and `TryFrom<&str>` implementations for [`super`].

use crate::error::RecoveryBundleRefusal;

use super::interface::{
    PassphraseStrengthAdvisory, RecoveryBundleBindingStatus, RecoveryBundleCipherProfile,
    RecoveryBundleKdfParamsField, RecoveryBundleKdfProfile, RecoveryBundleProvenanceField,
    RecoveryBundleProvenanceStatus, RecoveryBundleTopLevelField, RecoveryBundleV2SeamKind,
    RecoveryBundleVersion, RecoveryPassphraseGenerationKind,
};

fn admit_by_name<T: Copy>(all: &[T], name_of: fn(T) -> &'static str, candidate: &str) -> Option<T> {
    all.iter()
        .find(|&&variant| name_of(variant) == candidate)
        .copied()
}

impl RecoveryBundleVersion {
    /// Complete ordered array of all closed [`RecoveryBundleVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Canonical lowercase snake-case spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleVersion`], failing closed with [`RecoveryBundleRefusal::UnsupportedBundleVersion`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or_else(|| {
            RecoveryBundleRefusal::UnsupportedBundleVersion {
                version_text: name.to_owned(),
            }
        })
    }
}

impl TryFrom<&str> for RecoveryBundleVersion {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleKdfProfile {
    /// Complete ordered array of all closed [`RecoveryBundleKdfProfile`] variants.
    pub const ALL: [Self; 2] = [Self::Argon2idV0x13, Self::RecoveryKeyKmac256];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Argon2idV0x13 => "argon2id_v0x13",
            Self::RecoveryKeyKmac256 => "recovery_key_kmac256",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Argon2idV0x13 => 1_u8,
            Self::RecoveryKeyKmac256 => 2_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleKdfProfile`], failing closed with [`RecoveryBundleRefusal::UnsupportedKdfProfile`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or_else(|| {
            RecoveryBundleRefusal::UnsupportedKdfProfile {
                profile_text: name.to_owned(),
            }
        })
    }
}

impl TryFrom<&str> for RecoveryBundleKdfProfile {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleCipherProfile {
    /// Complete ordered array of all closed [`RecoveryBundleCipherProfile`] variants.
    pub const ALL: [Self; 1] = [Self::Aes256GcmKmac256Cmt4V1];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256GcmKmac256Cmt4V1 => "aes_256_gcm_kmac256_cmt4_v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Aes256GcmKmac256Cmt4V1 => 1_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleCipherProfile`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for RecoveryBundleCipherProfile {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleBindingStatus {
    /// Complete ordered array of all closed [`RecoveryBundleBindingStatus`] variants.
    pub const ALL: [Self; 2] = [Self::UnboundAtExport, Self::BoundAtExport];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnboundAtExport => "unbound_at_export",
            Self::BoundAtExport => "bound_at_export",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnboundAtExport => 1_u8,
            Self::BoundAtExport => 2_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleBindingStatus`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for RecoveryBundleBindingStatus {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleTopLevelField {
    /// Complete ordered array of all `19` closed [`RecoveryBundleTopLevelField`] variants.
    pub const ALL: [Self; 19] = [
        Self::BundleVersion,
        Self::PrincipalIdForm,
        Self::PrincipalId,
        Self::SigningScheme,
        Self::HandshakeCommitmentForm,
        Self::HandshakeCommitment,
        Self::PqAnchorCommitmentForm,
        Self::PqAnchorCommitment,
        Self::Caip2ChainId,
        Self::BindingStatusAtBackup,
        Self::HasPublisherDerivationSeed,
        Self::KdfProfile,
        Self::KdfParams,
        Self::CipherProfile,
        Self::Nonce,
        Self::KeyCommitment,
        Self::Ciphertext,
        Self::CreatedAtUtcSecs,
        Self::PqProvenance,
    ];

    /// Exact lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BundleVersion => "bundle_version",
            Self::PrincipalIdForm => "principal_id_form",
            Self::PrincipalId => "principal_id",
            Self::SigningScheme => "signing_scheme",
            Self::HandshakeCommitmentForm => "handshake_commitment_form",
            Self::HandshakeCommitment => "handshake_commitment",
            Self::PqAnchorCommitmentForm => "pq_anchor_commitment_form",
            Self::PqAnchorCommitment => "pq_anchor_commitment",
            Self::Caip2ChainId => "caip2_chain_id",
            Self::BindingStatusAtBackup => "binding_status_at_backup",
            Self::HasPublisherDerivationSeed => "has_publisher_derivation_seed",
            Self::KdfProfile => "kdf_profile",
            Self::KdfParams => "kdf_params",
            Self::CipherProfile => "cipher_profile",
            Self::Nonce => "nonce",
            Self::KeyCommitment => "key_commitment",
            Self::Ciphertext => "ciphertext",
            Self::CreatedAtUtcSecs => "created_at_utc_secs",
            Self::PqProvenance => "pq_provenance",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=19_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BundleVersion => 1_u8,
            Self::PrincipalIdForm => 2_u8,
            Self::PrincipalId => 3_u8,
            Self::SigningScheme => 4_u8,
            Self::HandshakeCommitmentForm => 5_u8,
            Self::HandshakeCommitment => 6_u8,
            Self::PqAnchorCommitmentForm => 7_u8,
            Self::PqAnchorCommitment => 8_u8,
            Self::Caip2ChainId => 9_u8,
            Self::BindingStatusAtBackup => 10_u8,
            Self::HasPublisherDerivationSeed => 11_u8,
            Self::KdfProfile => 12_u8,
            Self::KdfParams => 13_u8,
            Self::CipherProfile => 14_u8,
            Self::Nonce => 15_u8,
            Self::KeyCommitment => 16_u8,
            Self::Ciphertext => 17_u8,
            Self::CreatedAtUtcSecs => 18_u8,
            Self::PqProvenance => 19_u8,
        }
    }

    /// Admits a JSON key string into [`RecoveryBundleTopLevelField`], refusing unknown fields fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or_else(|| {
            RecoveryBundleRefusal::UnknownJsonField {
                field_name: name.to_owned(),
            }
        })
    }
}

impl TryFrom<&str> for RecoveryBundleTopLevelField {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleKdfParamsField {
    /// Complete ordered array of all `6` closed [`RecoveryBundleKdfParamsField`] variants.
    pub const ALL: [Self; 6] = [
        Self::Version,
        Self::MemoryKib,
        Self::TimeCost,
        Self::Lanes,
        Self::Salt,
        Self::OutputBytes,
    ];

    /// Exact lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::MemoryKib => "memory_kib",
            Self::TimeCost => "time_cost",
            Self::Lanes => "lanes",
            Self::Salt => "salt",
            Self::OutputBytes => "output_bytes",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Version => 1_u8,
            Self::MemoryKib => 2_u8,
            Self::TimeCost => 3_u8,
            Self::Lanes => 4_u8,
            Self::Salt => 5_u8,
            Self::OutputBytes => 6_u8,
        }
    }

    /// Admits a nested `kdf_params` JSON key string, refusing unknown keys fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or_else(|| {
            RecoveryBundleRefusal::UnknownJsonField {
                field_name: name.to_owned(),
            }
        })
    }
}

impl TryFrom<&str> for RecoveryBundleKdfParamsField {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleProvenanceField {
    /// Complete ordered array of all `4` closed [`RecoveryBundleProvenanceField`] variants.
    pub const ALL: [Self; 4] = [
        Self::Scheme,
        Self::Context,
        Self::PublicKey,
        Self::Signature,
    ];

    /// Exact lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scheme => "scheme",
            Self::Context => "context",
            Self::PublicKey => "public_key",
            Self::Signature => "signature",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Scheme => 1_u8,
            Self::Context => 2_u8,
            Self::PublicKey => 3_u8,
            Self::Signature => 4_u8,
        }
    }

    /// Admits a nested `pq_provenance` JSON key string, refusing unknown keys fail-closed.
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or_else(|| {
            RecoveryBundleRefusal::UnknownJsonField {
                field_name: name.to_owned(),
            }
        })
    }
}

impl TryFrom<&str> for RecoveryBundleProvenanceField {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryPassphraseGenerationKind {
    /// Complete ordered array of all `3` closed [`RecoveryPassphraseGenerationKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::EffSixWord,
        Self::EffEightWord,
        Self::RecoveryKey256Bit,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EffSixWord => "eff_six_word",
            Self::EffEightWord => "eff_eight_word",
            Self::RecoveryKey256Bit => "recovery_key_256_bit",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EffSixWord => 1_u8,
            Self::EffEightWord => 2_u8,
            Self::RecoveryKey256Bit => 3_u8,
        }
    }

    /// Admits boundary text into [`RecoveryPassphraseGenerationKind`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for RecoveryPassphraseGenerationKind {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl PassphraseStrengthAdvisory {
    /// Complete ordered array of all `2` closed [`PassphraseStrengthAdvisory`] variants.
    pub const ALL: [Self; 2] = [Self::MeetsRecommended70Bits, Self::BelowRecommended70Bits];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MeetsRecommended70Bits => "meets_recommended_70_bits",
            Self::BelowRecommended70Bits => "below_recommended_70_bits",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MeetsRecommended70Bits => 1_u8,
            Self::BelowRecommended70Bits => 2_u8,
        }
    }

    /// Admits boundary text into [`PassphraseStrengthAdvisory`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for PassphraseStrengthAdvisory {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleProvenanceStatus {
    /// Complete ordered array of all `2` closed [`RecoveryBundleProvenanceStatus`] variants.
    pub const ALL: [Self; 2] = [Self::Absent, Self::VerifiedMlDsa87];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::VerifiedMlDsa87 => "verified_ml_dsa_87",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Absent => 1_u8,
            Self::VerifiedMlDsa87 => 2_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleProvenanceStatus`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for RecoveryBundleProvenanceStatus {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}

impl RecoveryBundleV2SeamKind {
    /// Complete ordered array of all `3` closed [`RecoveryBundleV2SeamKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::Slip39ThresholdShares,
        Self::HsmWrappingPkcs11V32,
        Self::SplitSecret2Skd,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Slip39ThresholdShares => "slip39_threshold_shares",
            Self::HsmWrappingPkcs11V32 => "hsm_wrapping_pkcs11_v32",
            Self::SplitSecret2Skd => "split_secret_2skd",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Slip39ThresholdShares => 1_u8,
            Self::HsmWrappingPkcs11V32 => 2_u8,
            Self::SplitSecret2Skd => 3_u8,
        }
    }

    /// Admits boundary text into [`RecoveryBundleV2SeamKind`].
    pub fn try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal> {
        admit_by_name(&Self::ALL, Self::name, name)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    }
}

impl TryFrom<&str> for RecoveryBundleV2SeamKind {
    type Error = RecoveryBundleRefusal;

    fn try_from(value: &str) -> Result<Self, RecoveryBundleRefusal> {
        Self::try_from_name(value)
    }
}
