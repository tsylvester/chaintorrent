//! Closed-identifier metadata, projections, and boundary spelling admission for
//! [`super::Lnp22VeParameterPreset`], [`super::Lnp22VeHintInvariantKind`],
//! [`super::Lnp22VeExactNormClaimKind`], and [`super::Lnp22VeWireSection`].

use protocol_products::delivery_statements::VerifierForm;

use crate::abdlop_commitment::AbdlopBindingRegime;
use crate::c12_mp_kem::C12MpPresetProfile;
use crate::mlwe_envelope_pop::MlweParameterPreset;

use super::interface::{
    ERASED_RZ_EXACT_NORM_CLAIM_COUNT, Lnp22VeExactNormClaimKind,
    Lnp22VeExactNormClaimKindTryFromNameReturn, Lnp22VeHintInvariantKind,
    Lnp22VeHintInvariantKindTryFromNameReturn, Lnp22VeParameterPreset,
    Lnp22VeParameterPresetTryFromNameReturn, Lnp22VeProverError, Lnp22VeWireSection,
    Lnp22VeWireSectionTryFromNameReturn, PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
};

/// Ordered exact-norm claims evaluated under [`Lnp22VeHintInvariantKind::ErasedRzLinear`] (`7` claims).
const ERASED_RZ_CLAIM_KINDS: [Lnp22VeExactNormClaimKind; ERASED_RZ_EXACT_NORM_CLAIM_COUNT] = [
    Lnp22VeExactNormClaimKind::HeadSyndromeAHead,
    Lnp22VeExactNormClaimKind::FullCredentialVector,
    Lnp22VeExactNormClaimKind::ScalarHintB1,
    Lnp22VeExactNormClaimKind::LinearInvariantPhi1,
    Lnp22VeExactNormClaimKind::LinearInvariantPhi2,
    Lnp22VeExactNormClaimKind::EnvelopeKemCoins,
    Lnp22VeExactNormClaimKind::StreamMaskNoise,
];

/// Ordered exact-norm claims evaluated under [`Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal`] (`5` claims).
const PLANTED_BEZOUT_CLAIM_KINDS: [Lnp22VeExactNormClaimKind;
    PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT] = [
    Lnp22VeExactNormClaimKind::HeadSyndromeAHead,
    Lnp22VeExactNormClaimKind::FullCredentialVector,
    Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp,
    Lnp22VeExactNormClaimKind::EnvelopeKemCoins,
    Lnp22VeExactNormClaimKind::StreamMaskNoise,
];

impl Lnp22VeParameterPreset {
    /// Returns the distinct canonical lowercase snake-case spelling for this preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubgaussianCat3RegimeB => "subgaussian_cat3_regime_b",
            Self::SubgaussianCat3RegimeA => "subgaussian_cat3_regime_a",
            Self::CauchySchwarzCat3RegimeB => "cauchy_schwarz_cat3_regime_b",
            Self::CauchySchwarzCat3RegimeA => "cauchy_schwarz_cat3_regime_a",
            Self::SubgaussianCat5RegimeB => "subgaussian_cat5_regime_b",
            Self::SubgaussianCat5RegimeA => "subgaussian_cat5_regime_a",
            Self::CauchySchwarzCat5RegimeB => "cauchy_schwarz_cat5_regime_b",
            Self::CauchySchwarzCat5RegimeA => "cauchy_schwarz_cat5_regime_a",
        }
    }

    /// Returns the distinct nonzero `u8` wire/framing tag (`1_u8..=8_u8`) in ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SubgaussianCat3RegimeB => 1,
            Self::SubgaussianCat3RegimeA => 2,
            Self::CauchySchwarzCat3RegimeB => 3,
            Self::CauchySchwarzCat3RegimeA => 4,
            Self::SubgaussianCat5RegimeB => 5,
            Self::SubgaussianCat5RegimeA => 6,
            Self::CauchySchwarzCat5RegimeB => 7,
            Self::CauchySchwarzCat5RegimeA => 8,
        }
    }

    /// Projects the paired `E93` [`C12MpPresetProfile`] sharing `(p, module_rank, e_rest_len)`.
    #[must_use]
    pub const fn c12_preset_profile(self) -> C12MpPresetProfile {
        match self {
            Self::SubgaussianCat3RegimeB | Self::SubgaussianCat3RegimeA => {
                C12MpPresetProfile::Cat3SubgaussianFo
            }
            Self::CauchySchwarzCat3RegimeB | Self::CauchySchwarzCat3RegimeA => {
                C12MpPresetProfile::Cat3CauchySchwarzZeroError
            }
            Self::SubgaussianCat5RegimeB | Self::SubgaussianCat5RegimeA => {
                C12MpPresetProfile::Cat5SubgaussianFo
            }
            Self::CauchySchwarzCat5RegimeB | Self::CauchySchwarzCat5RegimeA => {
                C12MpPresetProfile::Cat5CauchySchwarzZeroError
            }
        }
    }

    /// Projects the paired `E93` [`MlweParameterPreset`] sharing `(p, nu_env, e_rest_len)`.
    #[must_use]
    pub const fn mlwe_parameter_preset(self) -> MlweParameterPreset {
        match self {
            Self::SubgaussianCat3RegimeB | Self::SubgaussianCat3RegimeA => {
                MlweParameterPreset::Cat3SubgaussianFo
            }
            Self::CauchySchwarzCat3RegimeB | Self::CauchySchwarzCat3RegimeA => {
                MlweParameterPreset::Cat3CauchySchwarzZeroError
            }
            Self::SubgaussianCat5RegimeB | Self::SubgaussianCat5RegimeA => {
                MlweParameterPreset::Cat5SubgaussianFo
            }
            Self::CauchySchwarzCat5RegimeB | Self::CauchySchwarzCat5RegimeA => {
                MlweParameterPreset::Cat5CauchySchwarzZeroError
            }
        }
    }

    /// Projects the QROM commitment binding regime (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
    #[must_use]
    pub const fn binding_regime(self) -> AbdlopBindingRegime {
        match self {
            Self::SubgaussianCat3RegimeB
            | Self::CauchySchwarzCat3RegimeB
            | Self::SubgaussianCat5RegimeB
            | Self::CauchySchwarzCat5RegimeB => AbdlopBindingRegime::CompressingRegimeB,
            Self::SubgaussianCat3RegimeA
            | Self::CauchySchwarzCat3RegimeA
            | Self::SubgaussianCat5RegimeA
            | Self::CauchySchwarzCat5RegimeA => AbdlopBindingRegime::StatisticallyBindingRegimeA,
        }
    }

    /// Projects the pure-PQ `Lnp22VeCat{3,5}Regime{B,A}` [`VerifierForm`] for this preset.
    #[must_use]
    pub const fn primary_verifier_form(self) -> VerifierForm {
        match self {
            Self::SubgaussianCat3RegimeB | Self::CauchySchwarzCat3RegimeB => {
                VerifierForm::Lnp22VeCat3RegimeB
            }
            Self::SubgaussianCat3RegimeA | Self::CauchySchwarzCat3RegimeA => {
                VerifierForm::Lnp22VeCat3RegimeA
            }
            Self::SubgaussianCat5RegimeB | Self::CauchySchwarzCat5RegimeB => {
                VerifierForm::Lnp22VeCat5RegimeB
            }
            Self::SubgaussianCat5RegimeA | Self::CauchySchwarzCat5RegimeA => {
                VerifierForm::Lnp22VeCat5RegimeA
            }
        }
    }

    /// Returns `true` iff `verifier_form` is admitted for this preset (`primary_verifier_form`, plus
    /// `AlternativeDConjunctiveRegime{B,A}` on Category 5 presets of matching binding regime).
    #[must_use]
    pub const fn admits_verifier_form(self, verifier_form: VerifierForm) -> bool {
        match self {
            Self::SubgaussianCat3RegimeB | Self::CauchySchwarzCat3RegimeB => {
                matches!(verifier_form, VerifierForm::Lnp22VeCat3RegimeB)
            }
            Self::SubgaussianCat3RegimeA | Self::CauchySchwarzCat3RegimeA => {
                matches!(verifier_form, VerifierForm::Lnp22VeCat3RegimeA)
            }
            Self::SubgaussianCat5RegimeB | Self::CauchySchwarzCat5RegimeB => matches!(
                verifier_form,
                VerifierForm::Lnp22VeCat5RegimeB | VerifierForm::AlternativeDConjunctiveRegimeB
            ),
            Self::SubgaussianCat5RegimeA | Self::CauchySchwarzCat5RegimeA => matches!(
                verifier_form,
                VerifierForm::Lnp22VeCat5RegimeA | VerifierForm::AlternativeDConjunctiveRegimeA
            ),
        }
    }

    /// Admits a boundary text spelling matching [`Self::ALL`], failing closed with
    /// [`Lnp22VeProverError::UnknownParameterPresetName`].
    pub fn try_from_name(name: &str) -> Lnp22VeParameterPresetTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Lnp22VeProverError::UnknownParameterPresetName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeParameterPreset {
    type Error = Lnp22VeProverError;

    fn try_from(value: &str) -> Lnp22VeParameterPresetTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Lnp22VeHintInvariantKind {
    /// Returns the distinct canonical lowercase snake-case spelling for this hint-invariant kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ErasedRzLinear => "erased_rz_linear",
            Self::PlantedBezoutOrthogonal => "planted_bezout_orthogonal",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) in ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ErasedRzLinear => 1,
            Self::PlantedBezoutOrthogonal => 2,
        }
    }

    /// Returns the number of active exact (`c_bar = 1, α_slack = 1`) squared `L2` claims (`7` or `5`).
    #[must_use]
    pub const fn exact_norm_claim_count(self) -> usize {
        match self {
            Self::ErasedRzLinear => ERASED_RZ_EXACT_NORM_CLAIM_COUNT,
            Self::PlantedBezoutOrthogonal => PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
        }
    }

    /// Returns the ordered slice of active [`Lnp22VeExactNormClaimKind`] claims for this hint kind.
    #[must_use]
    pub const fn claim_kinds(self) -> &'static [Lnp22VeExactNormClaimKind] {
        match self {
            Self::ErasedRzLinear => &ERASED_RZ_CLAIM_KINDS,
            Self::PlantedBezoutOrthogonal => &PLANTED_BEZOUT_CLAIM_KINDS,
        }
    }

    /// Admits a boundary text spelling matching [`Self::ALL`], failing closed with
    /// [`Lnp22VeProverError::UnknownHintInvariantKindName`].
    pub fn try_from_name(name: &str) -> Lnp22VeHintInvariantKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Lnp22VeProverError::UnknownHintInvariantKindName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeHintInvariantKind {
    type Error = Lnp22VeProverError;

    fn try_from(value: &str) -> Lnp22VeHintInvariantKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Lnp22VeExactNormClaimKind {
    /// Returns the distinct canonical lowercase snake-case spelling for this exact-norm claim kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HeadSyndromeAHead => "head_syndrome_a_head",
            Self::FullCredentialVector => "full_credential_vector",
            Self::ScalarHintB1 => "scalar_hint_b1",
            Self::LinearInvariantPhi1 => "linear_invariant_phi1",
            Self::LinearInvariantPhi2 => "linear_invariant_phi2",
            Self::OrthogonalInvariantWPerp => "orthogonal_invariant_w_perp",
            Self::EnvelopeKemCoins => "envelope_kem_coins",
            Self::StreamMaskNoise => "stream_mask_noise",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=8_u8`) in ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HeadSyndromeAHead => 1,
            Self::FullCredentialVector => 2,
            Self::ScalarHintB1 => 3,
            Self::LinearInvariantPhi1 => 4,
            Self::LinearInvariantPhi2 => 5,
            Self::OrthogonalInvariantWPerp => 6,
            Self::EnvelopeKemCoins => 7,
            Self::StreamMaskNoise => 8,
        }
    }

    /// Admits a boundary text spelling matching [`Self::ALL`], failing closed with
    /// [`Lnp22VeProverError::UnknownExactNormClaimKindName`].
    pub fn try_from_name(name: &str) -> Lnp22VeExactNormClaimKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Lnp22VeProverError::UnknownExactNormClaimKindName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeExactNormClaimKind {
    type Error = Lnp22VeProverError;

    fn try_from(value: &str) -> Lnp22VeExactNormClaimKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Lnp22VeWireSection {
    /// Returns the distinct canonical lowercase snake-case spelling for this fixed-width wire section.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitmentFrame => "commitment_frame",
            Self::ProjectedRangeResponse => "projected_range_response",
            Self::TraceGarbageEvaluations => "trace_garbage_evaluations",
            Self::QuadraticMaskDifference => "quadratic_mask_difference",
            Self::HighBitsMaskedRound => "high_bits_masked_round",
            Self::OpeningVectorZ1 => "opening_vector_z1",
            Self::OpeningVectorZ2 => "opening_vector_z2",
            Self::CompressionHints => "compression_hints",
            Self::SymmetricChallenge => "symmetric_challenge",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=9_u8`) in ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CommitmentFrame => 1,
            Self::ProjectedRangeResponse => 2,
            Self::TraceGarbageEvaluations => 3,
            Self::QuadraticMaskDifference => 4,
            Self::HighBitsMaskedRound => 5,
            Self::OpeningVectorZ1 => 6,
            Self::OpeningVectorZ2 => 7,
            Self::CompressionHints => 8,
            Self::SymmetricChallenge => 9,
        }
    }

    /// Admits a boundary text spelling matching [`Self::ALL`], failing closed with
    /// [`Lnp22VeProverError::UnknownWireSectionName`].
    pub fn try_from_name(name: &str) -> Lnp22VeWireSectionTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Lnp22VeProverError::UnknownWireSectionName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeWireSection {
    type Error = Lnp22VeProverError;

    fn try_from(value: &str) -> Lnp22VeWireSectionTryFromNameReturn {
        Self::try_from_name(value)
    }
}
