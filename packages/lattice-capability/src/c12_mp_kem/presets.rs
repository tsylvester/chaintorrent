//! Core-SVP BKZ verified `E93` (`FiveModEight`) and `E94` (`IncompleteNttNative`) preset descriptor synthesis
//! for [`super::C12MpPresetProfile::to_parameter_descriptor`].

use crate::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_CAPSULE_X0_STD_DENOMINATOR,
    C12_CAPSULE_X0_STD_NUMERATOR, C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR,
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, GaussianWidth, GaussianWidthConstructorParams,
};
use crate::mp12_trapdoor::{
    MAX_BEZOUT_SPECTRAL_TRIALS, Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams,
    Mp12TrapdoorDistribution,
};
use crate::ntt_ring::{
    C12_CAT3_CS_P, C12_CAT3_STAT_P, C12_CAT5_CS_P, C12_CAT5_STAT_P, CT_MLWE_CAT3_NTT_P,
    CT_MLWE_CAT5_NTT_P, CyclotomicDegree, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams,
};

use super::interface::{
    C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpInvariantBounds, C12MpInvariantBoundsConstructorParams,
    C12MpKemError, C12MpParameterDescriptor, C12MpParameterDescriptorConstructorParams,
    C12MpParameterDescriptorTryNewReturn, C12MpPresetProfile,
};

struct PresetNumericSpec {
    modulus: u64,
    module_rank: usize,
    gadget_base: u64,
    gadget_width_num: u64,
    issuance_target_num: u64,
    x1_width_num: u64,
    c0_base_bits: u32,
    c0_hint_bits: u32,
    cu_bits: u32,
    max_cred_linf: u64,
    uses_cbd2: bool,
}

impl C12MpPresetProfile {
    /// Synthesizes the validated [`C12MpParameterDescriptor`] for this Core-SVP BKZ verified `E93` or `E94` preset.
    pub fn to_parameter_descriptor(self) -> C12MpParameterDescriptorTryNewReturn {
        let spec = match self {
            Self::Cat3SubgaussianFo => PresetNumericSpec {
                modulus: C12_CAT3_STAT_P,
                module_rank: 7,
                gadget_base: 64,
                gadget_width_num: 194,
                issuance_target_num: 68_000,
                x1_width_num: 4_760,
                c0_base_bits: 29,
                c0_hint_bits: 16,
                cu_bits: 5,
                max_cred_linf: 8_388_607,
                uses_cbd2: false,
            },
            Self::Cat3CauchySchwarzZeroError => PresetNumericSpec {
                modulus: C12_CAT3_CS_P,
                module_rank: 8,
                gadget_base: 128,
                gadget_width_num: 387,
                issuance_target_num: 142_000,
                x1_width_num: 5_088,
                c0_base_bits: 30,
                c0_hint_bits: 16,
                cu_bits: 5,
                max_cred_linf: 8_388_607,
                uses_cbd2: false,
            },
            Self::Cat5SubgaussianFo => PresetNumericSpec {
                modulus: C12_CAT5_STAT_P,
                module_rank: 10,
                gadget_base: 256,
                gadget_width_num: 773,
                issuance_target_num: 290_000,
                x1_width_num: 5_266,
                c0_base_bits: 32,
                c0_hint_bits: 16,
                cu_bits: 5,
                max_cred_linf: 8_388_607,
                uses_cbd2: false,
            },
            Self::Cat5CauchySchwarzZeroError => PresetNumericSpec {
                modulus: C12_CAT5_CS_P,
                module_rank: 11,
                gadget_base: 128,
                gadget_width_num: 387,
                issuance_target_num: 160_000,
                x1_width_num: 5_966,
                c0_base_bits: 31,
                c0_hint_bits: 16,
                cu_bits: 5,
                max_cred_linf: 8_388_607,
                uses_cbd2: false,
            },
            Self::Cat3NttPlantedBezoutZeroError => PresetNumericSpec {
                modulus: CT_MLWE_CAT3_NTT_P,
                module_rank: 9,
                gadget_base: 512,
                gadget_width_num: 1_545,
                issuance_target_num: 375_000,
                x1_width_num: 1,
                c0_base_bits: 31,
                c0_hint_bits: 31,
                cu_bits: 7,
                max_cred_linf: 16_777_215,
                uses_cbd2: true,
            },
            Self::Cat5NttPlantedBezoutZeroError => PresetNumericSpec {
                modulus: CT_MLWE_CAT5_NTT_P,
                module_rank: 12,
                gadget_base: 609,
                gadget_width_num: 1_837,
                issuance_target_num: 495_000,
                x1_width_num: 1,
                c0_base_bits: 31,
                c0_hint_bits: 31,
                cu_bits: 7,
                max_cred_linf: 16_777_215,
                uses_cbd2: true,
            },
        };

        let ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
            degree: CyclotomicDegree::Primary256,
            modulus: spec.modulus,
        })
        .map_err(C12MpKemError::LatticeRing)?;
        let modulus_bits = ring.modulus_bits();
        let gadget_descriptor =
            Mp12GadgetDescriptor::try_new(Mp12GadgetDescriptorConstructorParams {
                ring,
                module_rank: spec.module_rank,
                gadget_base: spec.gadget_base,
            })
            .map_err(C12MpKemError::Mp12Trapdoor)?;

        let trapdoor_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: C12_TRAPDOOR_STD_NUMERATOR,
            denominator: C12_TRAPDOOR_STD_DENOMINATOR,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;
        let (trapdoor_distribution, rz_distribution) = if spec.uses_cbd2 {
            (
                Mp12TrapdoorDistribution::CenteredBinomialEta2,
                Mp12TrapdoorDistribution::CenteredBinomialEta2,
            )
        } else {
            (
                Mp12TrapdoorDistribution::ZeroCenteredGaussian {
                    width: trapdoor_width,
                },
                Mp12TrapdoorDistribution::UniformTernary,
            )
        };

        let gadget_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: spec.gadget_width_num,
            denominator: 1,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;
        let issuance_target_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: spec.issuance_target_num,
            denominator: 1,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;
        let sale_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: C12_SALE_STD_NUMERATOR,
            denominator: C12_SALE_STD_DENOMINATOR,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;
        let reissue_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: C12_REISSUE_HALF_STD_NUMERATOR,
            denominator: C12_REISSUE_HALF_STD_DENOMINATOR,
        })
        .map_err(C12MpKemError::DiscreteGaussian)?;

        let capsule_noise = if spec.uses_cbd2 {
            C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise
        } else {
            let x0_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
                numerator: C12_CAPSULE_X0_STD_NUMERATOR,
                denominator: C12_CAPSULE_X0_STD_DENOMINATOR,
            })
            .map_err(C12MpKemError::DiscreteGaussian)?;
            let x1_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
                numerator: spec.x1_width_num,
                denominator: 1,
            })
            .map_err(C12MpKemError::DiscreteGaussian)?;
            C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise { x0_width, x1_width }
        };

        let capsule_compression =
            C12MpCapsuleCompression::try_new(C12MpCapsuleCompressionConstructorParams {
                modulus_bits,
                base_columns: gadget_descriptor.base_columns(),
                c0_base_bits: spec.c0_base_bits,
                c0_hint_bits: spec.c0_hint_bits,
                cu_bits: spec.cu_bits,
            })?;

        let quarter_mod = spec.modulus.saturating_sub(1).wrapping_shr(2);
        let max_a_head_linf = spec.max_cred_linf.min(quarter_mod);
        let max_credential_linf = spec.max_cred_linf.max(max_a_head_linf);
        let max_coset_r_linf = if spec.uses_cbd2 {
            spec.issuance_target_num.saturating_mul(16)
        } else {
            512_u64
        };
        let cred_bound_128 = u128::from(max_credential_linf);
        let ext_coeffs_128 =
            u128::try_from(gadget_descriptor.extended_columns().saturating_mul(256))
                .unwrap_or(8_192);
        let max_credential_l2_squared = ext_coeffs_128
            .saturating_mul(cred_bound_128)
            .saturating_mul(cred_bound_128);
        let max_b1_l2_squared = 16_777_216_u128;
        let max_phi1_l2_squared = max_credential_l2_squared.saturating_mul(16);
        let max_phi2_l2_squared = 1_073_741_824_u128;
        let max_w_perp_l2_squared = 1_u128.wrapping_shl(84);

        let invariant_bounds =
            C12MpInvariantBounds::try_new(C12MpInvariantBoundsConstructorParams {
                modulus: spec.modulus,
                max_a_head_linf,
                max_credential_linf,
                max_credential_l2_squared,
                max_b1_l2_squared,
                max_phi1_l2_squared,
                max_phi2_l2_squared,
                max_w_perp_l2_squared,
                max_coset_r_linf,
            })?;

        C12MpParameterDescriptor::try_new(C12MpParameterDescriptorConstructorParams {
            security_category: self.security_category(),
            credential_form: self.default_credential_form(),
            gadget_descriptor,
            trapdoor_distribution,
            hint_kind: self.hint_kind(),
            rz_distribution,
            bezout_d_tilde_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
            bezout_fg_weight: BEZOUT_FG_TERNARY_WEIGHT,
            bezout_spectral_ratio_bound: None,
            bezout_max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
            gadget_width,
            issuance_target_width,
            sale_width,
            reissue_width,
            capsule_noise,
            capsule_compression,
            invariant_bounds,
        })
    }
}
