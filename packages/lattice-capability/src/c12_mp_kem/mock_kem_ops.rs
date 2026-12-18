//! Reusable `test-support` builders and `Overrides` structs for [`super::IC12MpKemCapability`] `encapsulate`,
//! `check_capsule`, and `decapsulate` method slot types.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::credential_forms::CredentialForm;

use crate::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_CAPSULE_X0_STD_DENOMINATOR,
    C12_CAPSULE_X0_STD_NUMERATOR, C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR,
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, GaussianWidthConstructorParamsOverrides, build_gaussian_width,
};
use crate::mp12_trapdoor::{
    MAX_BEZOUT_SPECTRAL_TRIALS, Mp12GadgetDescriptorConstructorParamsOverrides, Mp12HintColumnKind,
    Mp12TrapdoorDistribution, build_mp12_gadget_descriptor,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, C12_CAT5_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree,
    PrimeRingDescriptorConstructorParamsOverrides, build_prime_ring_descriptor,
};

use super::interface::{
    C12MpCapsule, C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpCredential, C12MpEncapsulatedKey, C12MpInvariantBounds,
    C12MpInvariantBoundsConstructorParams, C12MpParameterDescriptor,
    C12MpParameterDescriptorConstructorParams, C12MpPublicParameters, C12MpSecurityCategory,
    MIN_C12_MP_RANK,
};
use super::interface_ops::{
    CheckCapsuleParams, CheckCapsulePayload, CheckCapsuleSuccessReturn, DecapsulateC12MpParams,
    DecapsulateC12MpPayload, DecapsulateC12MpSuccessReturn, EncapsulateC12MpParams,
    EncapsulateC12MpPayload, EncapsulateC12MpSuccessReturn,
};
use super::mock::{
    DEFAULT_C12_MP_CAPSULE_CONTEXT, DEFAULT_C12_MP_DOMAIN_TAG, build_default_secret_coin,
    cached_default_artifacts,
};
use super::mock_ops::default_coin_commit_receipt;

/// Fieldless overrides for [`build_encapsulate_c12_mp_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncapsulateC12MpParamsOverrides;

/// Builds [`EncapsulateC12MpParams`].
pub fn build_encapsulate_c12_mp_params(
    _overrides: EncapsulateC12MpParamsOverrides,
) -> EncapsulateC12MpParams {
    EncapsulateC12MpParams
}

/// Optional field overrides for [`build_encapsulate_c12_mp_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EncapsulateC12MpPayloadOverrides<'a> {
    /// Optional replacement `encapsulation_coin`.
    pub encapsulation_coin: Option<SingleUseWrapper>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<&'a [u8]>,
    /// Optional replacement `capsule_context`.
    pub capsule_context: Option<&'a [u8]>,
}

/// Builds [`EncapsulateC12MpPayload`], taking `public_parameters` ahead of `overrides`.
pub fn build_encapsulate_c12_mp_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    overrides: EncapsulateC12MpPayloadOverrides<'a>,
) -> EncapsulateC12MpPayload<'a> {
    EncapsulateC12MpPayload {
        public_parameters,
        encapsulation_coin: overrides
            .encapsulation_coin
            .unwrap_or_else(|| build_default_secret_coin(0x64)),
        domain_tag: overrides.domain_tag.unwrap_or(DEFAULT_C12_MP_DOMAIN_TAG),
        capsule_context: overrides
            .capsule_context
            .unwrap_or(DEFAULT_C12_MP_CAPSULE_CONTEXT),
    }
}

/// Optional field overrides for [`build_encapsulate_c12_mp_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncapsulateC12MpSuccessReturnOverrides {
    /// Optional replacement `capsule`.
    pub capsule: Option<C12MpCapsule>,
    /// Optional replacement `encapsulated_key`.
    pub encapsulated_key: Option<C12MpEncapsulatedKey>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`EncapsulateC12MpSuccessReturn`].
pub fn build_encapsulate_c12_mp_success_return(
    overrides: EncapsulateC12MpSuccessReturnOverrides,
) -> EncapsulateC12MpSuccessReturn {
    let cached = cached_default_artifacts();
    EncapsulateC12MpSuccessReturn {
        capsule: overrides.capsule.unwrap_or_else(|| cached.capsule.clone()),
        encapsulated_key: overrides
            .encapsulated_key
            .unwrap_or_else(|| cached.encapsulated_key.clone()),
        commit_receipt: overrides
            .commit_receipt
            .unwrap_or_else(default_coin_commit_receipt),
    }
}

/// Fieldless overrides for [`build_check_capsule_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCapsuleParamsOverrides;

/// Builds [`CheckCapsuleParams`].
pub fn build_check_capsule_params(_overrides: CheckCapsuleParamsOverrides) -> CheckCapsuleParams {
    CheckCapsuleParams
}

/// Optional field overrides for [`build_check_capsule_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCapsulePayloadOverrides<'a> {
    /// Optional replacement `capsule_context`.
    pub capsule_context: Option<&'a [u8]>,
}

/// Builds [`CheckCapsulePayload`], taking borrowed references ahead of `overrides`.
pub fn build_check_capsule_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    credential: &'a C12MpCredential,
    capsule: &'a C12MpCapsule,
    overrides: CheckCapsulePayloadOverrides<'a>,
) -> CheckCapsulePayload<'a> {
    CheckCapsulePayload {
        public_parameters,
        credential,
        capsule,
        capsule_context: overrides
            .capsule_context
            .unwrap_or(DEFAULT_C12_MP_CAPSULE_CONTEXT),
    }
}

/// Optional field overrides for [`build_check_capsule_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckCapsuleSuccessReturnOverrides {
    /// Optional replacement `verified_capsule_bytes`.
    pub verified_capsule_bytes: Option<usize>,
}

/// Builds valid [`CheckCapsuleSuccessReturn`].
pub fn build_check_capsule_success_return(
    overrides: CheckCapsuleSuccessReturnOverrides,
) -> CheckCapsuleSuccessReturn {
    let cap = &cached_default_artifacts().capsule;
    let default_bytes = cap.c_a_bytes().len().saturating_add(cap.c_u_bytes().len());
    CheckCapsuleSuccessReturn {
        verified_capsule_bytes: overrides.verified_capsule_bytes.unwrap_or(default_bytes),
    }
}

/// Fieldless overrides for [`build_decapsulate_c12_mp_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecapsulateC12MpParamsOverrides;

/// Builds [`DecapsulateC12MpParams`].
pub fn build_decapsulate_c12_mp_params(
    _overrides: DecapsulateC12MpParamsOverrides,
) -> DecapsulateC12MpParams {
    DecapsulateC12MpParams
}

/// Optional field overrides for [`build_decapsulate_c12_mp_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecapsulateC12MpPayloadOverrides<'a> {
    /// Optional replacement `capsule_context`.
    pub capsule_context: Option<&'a [u8]>,
}

/// Builds [`DecapsulateC12MpPayload`], taking borrowed references ahead of `overrides`.
pub fn build_decapsulate_c12_mp_payload<'a>(
    public_parameters: &'a C12MpPublicParameters,
    credential: &'a C12MpCredential,
    capsule: &'a C12MpCapsule,
    overrides: DecapsulateC12MpPayloadOverrides<'a>,
) -> DecapsulateC12MpPayload<'a> {
    DecapsulateC12MpPayload {
        public_parameters,
        credential,
        capsule,
        capsule_context: overrides
            .capsule_context
            .unwrap_or(DEFAULT_C12_MP_CAPSULE_CONTEXT),
    }
}

/// Optional field overrides for [`build_decapsulate_c12_mp_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecapsulateC12MpSuccessReturnOverrides {
    /// Optional replacement `encapsulated_key`.
    pub encapsulated_key: Option<C12MpEncapsulatedKey>,
}

/// Builds valid [`DecapsulateC12MpSuccessReturn`].
pub fn build_decapsulate_c12_mp_success_return(
    overrides: DecapsulateC12MpSuccessReturnOverrides,
) -> DecapsulateC12MpSuccessReturn {
    DecapsulateC12MpSuccessReturn {
        encapsulated_key: overrides
            .encapsulated_key
            .unwrap_or_else(|| cached_default_artifacts().encapsulated_key.clone()),
    }
}

fn build_compact_test_descriptor(
    security_category: C12MpSecurityCategory,
    credential_form: CredentialForm,
    modulus: u64,
    module_rank: usize,
    gadget_base: u64,
    issuance_target_num: u64,
    uses_cbd2: bool,
) -> C12MpParameterDescriptor {
    let ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(modulus),
    });
    let modulus_bits = ring.modulus_bits();
    let gadget_descriptor =
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
            ring: Some(ring),
            module_rank: Some(module_rank),
            gadget_base: Some(gadget_base),
        });
    let trapdoor_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let (trapdoor_distribution, hint_kind, rz_distribution) = if uses_cbd2 {
        (
            Mp12TrapdoorDistribution::CenteredBinomialEta2,
            Mp12HintColumnKind::PlantedBezoutHint,
            Mp12TrapdoorDistribution::CenteredBinomialEta2,
        )
    } else {
        (
            Mp12TrapdoorDistribution::ZeroCenteredGaussian {
                width: trapdoor_width,
            },
            Mp12HintColumnKind::ErasedRzLinearHint,
            Mp12TrapdoorDistribution::UniformTernary,
        )
    };
    let gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(gadget_base.saturating_add(1)),
        denominator: Some(1),
    });
    let issuance_target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(issuance_target_num),
        denominator: Some(1),
    });
    let sale_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_SALE_STD_NUMERATOR),
        denominator: Some(C12_SALE_STD_DENOMINATOR),
    });
    let reissue_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
        denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
    });
    let capsule_noise = if uses_cbd2 {
        C12MpCapsuleNoiseDistribution::Cbd2SecretAndNoise
    } else {
        let x0_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(C12_CAPSULE_X0_STD_NUMERATOR),
            denominator: Some(C12_CAPSULE_X0_STD_DENOMINATOR),
        });
        let x1_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(2_400),
            denominator: Some(1),
        });
        C12MpCapsuleNoiseDistribution::UniformSecretGaussianNoise { x0_width, x1_width }
    };
    let capsule_compression =
        C12MpCapsuleCompression::try_new(C12MpCapsuleCompressionConstructorParams {
            modulus_bits,
            base_columns: gadget_descriptor.base_columns(),
            c0_base_bits: modulus_bits.saturating_sub(2),
            c0_hint_bits: modulus_bits.saturating_sub(1),
            cu_bits: if uses_cbd2 { 7 } else { 16 },
        })
        .expect("compact test capsule compression valid");
    let quarter_mod = modulus.saturating_sub(1).wrapping_shr(2);
    let max_a_head_linf = issuance_target_num.saturating_mul(24).min(quarter_mod);
    let max_credential_linf = issuance_target_num.saturating_mul(64).max(max_a_head_linf);
    let max_coset_r_linf = if uses_cbd2 {
        issuance_target_num.saturating_mul(16)
    } else {
        512_u64
    };
    let cred_bound_128 = u128::from(max_credential_linf);
    let ext_coeffs_128 =
        u128::try_from(gadget_descriptor.extended_columns().saturating_mul(256)).unwrap_or(8_192);
    let max_credential_l2_squared = ext_coeffs_128
        .saturating_mul(cred_bound_128)
        .saturating_mul(cred_bound_128);
    let invariant_bounds = C12MpInvariantBounds::try_new(C12MpInvariantBoundsConstructorParams {
        modulus,
        max_a_head_linf,
        max_credential_linf,
        max_credential_l2_squared,
        max_b1_l2_squared: 16_777_216_u128,
        max_phi1_l2_squared: max_credential_l2_squared.saturating_mul(16),
        max_phi2_l2_squared: 1_073_741_824_u128,
        max_w_perp_l2_squared: 1_u128.wrapping_shl(84),
        max_coset_r_linf,
    })
    .expect("compact test invariant bounds valid");

    C12MpParameterDescriptor::try_new(C12MpParameterDescriptorConstructorParams {
        security_category,
        credential_form,
        gadget_descriptor,
        trapdoor_distribution,
        hint_kind,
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
    .expect("compact test C12MpParameterDescriptor valid")
}

pub(super) fn build_compact_e93_cat3_descriptor() -> C12MpParameterDescriptor {
    build_compact_test_descriptor(
        C12MpSecurityCategory::Cat3,
        CredentialForm::C12MpCat3Asset,
        C12_CAT3_STAT_P,
        MIN_C12_MP_RANK,
        64,
        32_768,
        false,
    )
}

pub(super) fn build_compact_e94_cat3_descriptor() -> C12MpParameterDescriptor {
    build_compact_test_descriptor(
        C12MpSecurityCategory::Cat3,
        CredentialForm::C12MpCat3Asset,
        CT_MLWE_CAT3_NTT_P,
        MIN_C12_MP_RANK,
        128,
        65_536,
        true,
    )
}

pub(super) fn build_compact_cat5_descriptor(
    credential_form: CredentialForm,
) -> C12MpParameterDescriptor {
    build_compact_test_descriptor(
        C12MpSecurityCategory::Cat5,
        credential_form,
        C12_CAT5_STAT_P,
        4,
        64,
        40_960,
        false,
    )
}
