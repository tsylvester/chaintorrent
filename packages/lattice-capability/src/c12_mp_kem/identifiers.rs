//! Closed identifier methods for [`super::C12MpSecurityCategory`], [`super::C12MpPresetProfile`],
//! [`super::C12MpCapsuleNoiseKind`], [`super::C12MpCapsuleNoiseDistribution`], [`super::C12MpReissuePurpose`],
//! and [`super::C12MpComponentKind`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::CredentialForm;

use crate::mp12_trapdoor::Mp12HintColumnKind;

use super::interface::{
    C12_MP_FO_SEED_BYTES_1BIT, C12_MP_FO_SEED_BYTES_2BIT, C12MpCapsuleNoiseDistribution,
    C12MpCapsuleNoiseKind, C12MpCapsuleNoiseKindTryFromNameReturn, C12MpComponentKind,
    C12MpComponentKindTryFromNameReturn, C12MpKemError, C12MpPresetProfile,
    C12MpPresetProfileTryFromNameReturn, C12MpReissuePurpose, C12MpReissuePurposeTryFromNameReturn,
    C12MpSecurityCategory, C12MpSecurityCategoryTryFromNameReturn,
};

impl C12MpSecurityCategory {
    /// Returns the total canonical lowercase snake-case spelling for this closed security category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat3 => "cat3",
            Self::Cat5 => "cat5",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Cat3 => 1_u8,
            Self::Cat5 => 2_u8,
        }
    }

    /// Reports whether this security category admits `credential_form` (`Cat3` admitting `C12MpCat3Asset`;
    /// `Cat5` admitting `C12MpCat5Asset` and `AlternativeDDualEntitlement`; pairing-only forms returning `false`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        if !credential_form.capability_choice().uses_lattice_algebra() {
            return false;
        }
        match (self, credential_form) {
            (Self::Cat3, CredentialForm::C12MpCat3Asset) => true,
            (
                Self::Cat5,
                CredentialForm::C12MpCat5Asset | CredentialForm::AlternativeDDualEntitlement,
            ) => true,
            (
                Self::Cat3,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::AlternativeDDualEntitlement
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement,
            )
            | (
                Self::Cat5,
                CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement,
            ) => false,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> C12MpSecurityCategoryTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpKemError::UnknownSecurityCategoryName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for C12MpSecurityCategory {
    type Error = C12MpKemError;

    fn try_from(value: &str) -> C12MpSecurityCategoryTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl C12MpPresetProfile {
    /// Returns the total canonical lowercase snake-case spelling for this closed preset profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat3SubgaussianFo => "cat3_subgaussian_fo",
            Self::Cat3CauchySchwarzZeroError => "cat3_cauchy_schwarz_zero_error",
            Self::Cat5SubgaussianFo => "cat5_subgaussian_fo",
            Self::Cat5CauchySchwarzZeroError => "cat5_cauchy_schwarz_zero_error",
            Self::Cat3NttPlantedBezoutZeroError => "cat3_ntt_planted_bezout_zero_error",
            Self::Cat5NttPlantedBezoutZeroError => "cat5_ntt_planted_bezout_zero_error",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=6_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Cat3SubgaussianFo => 1_u8,
            Self::Cat3CauchySchwarzZeroError => 2_u8,
            Self::Cat5SubgaussianFo => 3_u8,
            Self::Cat5CauchySchwarzZeroError => 4_u8,
            Self::Cat3NttPlantedBezoutZeroError => 5_u8,
            Self::Cat5NttPlantedBezoutZeroError => 6_u8,
        }
    }

    /// Projects the NIST post-quantum [`C12MpSecurityCategory`] of this preset.
    #[must_use]
    pub const fn security_category(self) -> C12MpSecurityCategory {
        match self {
            Self::Cat3SubgaussianFo
            | Self::Cat3CauchySchwarzZeroError
            | Self::Cat3NttPlantedBezoutZeroError => C12MpSecurityCategory::Cat3,
            Self::Cat5SubgaussianFo
            | Self::Cat5CauchySchwarzZeroError
            | Self::Cat5NttPlantedBezoutZeroError => C12MpSecurityCategory::Cat5,
        }
    }

    /// Projects the homogeneous 2-column [`Mp12HintColumnKind`] of this preset.
    #[must_use]
    pub const fn hint_kind(self) -> Mp12HintColumnKind {
        match self {
            Self::Cat3SubgaussianFo
            | Self::Cat3CauchySchwarzZeroError
            | Self::Cat5SubgaussianFo
            | Self::Cat5CauchySchwarzZeroError => Mp12HintColumnKind::ErasedRzLinearHint,
            Self::Cat3NttPlantedBezoutZeroError | Self::Cat5NttPlantedBezoutZeroError => {
                Mp12HintColumnKind::PlantedBezoutHint
            }
        }
    }

    /// Projects the default pure-PQ asset [`CredentialForm`] of this preset.
    #[must_use]
    pub const fn default_credential_form(self) -> CredentialForm {
        match self {
            Self::Cat3SubgaussianFo
            | Self::Cat3CauchySchwarzZeroError
            | Self::Cat3NttPlantedBezoutZeroError => CredentialForm::C12MpCat3Asset,
            Self::Cat5SubgaussianFo
            | Self::Cat5CauchySchwarzZeroError
            | Self::Cat5NttPlantedBezoutZeroError => CredentialForm::C12MpCat5Asset,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> C12MpPresetProfileTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpKemError::UnknownPresetProfileName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for C12MpPresetProfile {
    type Error = C12MpKemError;

    fn try_from(value: &str) -> C12MpPresetProfileTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl C12MpCapsuleNoiseKind {
    /// Returns the total canonical lowercase snake-case spelling for this closed capsule noise kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UniformSecretGaussianNoise => "uniform_secret_gaussian_noise",
            Self::Cbd2SecretAndNoise => "cbd2_secret_and_noise",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::UniformSecretGaussianNoise => 1_u8,
            Self::Cbd2SecretAndNoise => 2_u8,
        }
    }

    /// Returns the `FO` seed byte length (`32` B for `1` bit/coeff; `64` B for `2` bits/coeff).
    #[must_use]
    pub const fn fo_seed_byte_length(self) -> usize {
        match self {
            Self::UniformSecretGaussianNoise => C12_MP_FO_SEED_BYTES_1BIT,
            Self::Cbd2SecretAndNoise => C12_MP_FO_SEED_BYTES_2BIT,
        }
    }

    /// Returns the `FO` message bit density per polynomial coefficient (`1` or `2`).
    #[must_use]
    pub const fn message_bits_per_coeff(self) -> u32 {
        match self {
            Self::UniformSecretGaussianNoise => 1_u32,
            Self::Cbd2SecretAndNoise => 2_u32,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> C12MpCapsuleNoiseKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpKemError::UnknownCapsuleNoiseKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for C12MpCapsuleNoiseKind {
    type Error = C12MpKemError;

    fn try_from(value: &str) -> C12MpCapsuleNoiseKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl C12MpCapsuleNoiseDistribution {
    /// Projects the closed [`C12MpCapsuleNoiseKind`] discriminant of this distribution.
    #[must_use]
    pub const fn kind(&self) -> C12MpCapsuleNoiseKind {
        match self {
            Self::UniformSecretGaussianNoise { .. } => {
                C12MpCapsuleNoiseKind::UniformSecretGaussianNoise
            }
            Self::Cbd2SecretAndNoise => C12MpCapsuleNoiseKind::Cbd2SecretAndNoise,
        }
    }

    /// Returns the `FO` seed byte length (`32` or `64` B).
    #[must_use]
    pub const fn fo_seed_byte_length(&self) -> usize {
        self.kind().fo_seed_byte_length()
    }

    /// Returns the `FO` message bit density per polynomial coefficient (`1` or `2`).
    #[must_use]
    pub const fn message_bits_per_coeff(&self) -> u32 {
        self.kind().message_bits_per_coeff()
    }
}

impl C12MpReissuePurpose {
    /// Returns the total canonical lowercase snake-case spelling for this closed reissue purpose.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransferOrResale => "transfer_or_resale",
            Self::HolderAssistedGrant => "holder_assisted_grant",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::TransferOrResale => 1_u8,
            Self::HolderAssistedGrant => 2_u8,
        }
    }

    /// Maps `TransferOrResale` to `SingleUseCommitMode::OutputEmission` and `HolderAssistedGrant` to
    /// `SingleUseCommitMode::HolderAssistedGrantEmission` (`CD-08`).
    #[must_use]
    pub const fn commit_mode(self) -> SingleUseCommitMode {
        match self {
            Self::TransferOrResale => SingleUseCommitMode::OutputEmission,
            Self::HolderAssistedGrant => SingleUseCommitMode::HolderAssistedGrantEmission,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> C12MpReissuePurposeTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpKemError::UnknownReissuePurposeName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for C12MpReissuePurpose {
    type Error = C12MpKemError;

    fn try_from(value: &str) -> C12MpReissuePurposeTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl C12MpComponentKind {
    /// Returns the total canonical lowercase snake-case spelling for this closed component kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MatrixA => "matrix_a",
            Self::TargetSyndromeU => "target_syndrome_u",
            Self::PublicHintZPub => "public_hint_z_pub",
            Self::IssuanceTrapdoorT0 => "issuance_trapdoor_t0",
            Self::CredentialERest => "credential_e_rest",
            Self::CosetPerturbationR => "coset_perturbation_r",
            Self::CapsuleC0Base => "capsule_c0_base",
            Self::CapsuleC0Hint => "capsule_c0_hint",
            Self::CapsuleCA => "capsule_c_a",
            Self::CapsuleCU => "capsule_c_u",
            Self::EncapsulatedKey => "encapsulated_key",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=11_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MatrixA => 1_u8,
            Self::TargetSyndromeU => 2_u8,
            Self::PublicHintZPub => 3_u8,
            Self::IssuanceTrapdoorT0 => 4_u8,
            Self::CredentialERest => 5_u8,
            Self::CosetPerturbationR => 6_u8,
            Self::CapsuleC0Base => 7_u8,
            Self::CapsuleC0Hint => 8_u8,
            Self::CapsuleCA => 9_u8,
            Self::CapsuleCU => 10_u8,
            Self::EncapsulatedKey => 11_u8,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> C12MpComponentKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(C12MpKemError::UnknownComponentKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for C12MpComponentKind {
    type Error = C12MpKemError;

    fn try_from(value: &str) -> C12MpComponentKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}
