//! Unit tests for [`super::C12MpCapsuleCompression`], [`super::C12MpInvariantBounds`],
//! [`super::C12MpParameterDescriptor`], and [`super::C12MpPresetProfile`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    MAX_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
};
use protocol_products::credential_forms::{
    CredentialForm, MAX_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
};

use crate::discrete_gaussian::{GaussianWidthConstructorParamsOverrides, build_gaussian_width};
use crate::mp12_trapdoor::{
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptorConstructorParamsOverrides,
    Mp12HintColumnKind, Mp12TrapdoorDistribution, Mp12TrapdoorError, build_mp12_gadget_descriptor,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CyclotomicDegree, MAX_SECRET_PACKED_BOUND,
    PrimeRingDescriptorConstructorParamsOverrides, build_prime_ring_descriptor,
};

use super::{
    C12MpCapsuleCompressionConstructorParamsOverrides, C12MpComponentKind,
    C12MpInvariantBoundsConstructorParamsOverrides, C12MpKemError,
    C12MpParameterDescriptorConstructorParamsOverrides, C12MpPresetProfile, C12MpSecurityCategory,
    MAX_C12_MP_RANK, MIN_C12_MP_RANK, MIN_CAPSULE_CA_BIT_WIDTH, MIN_CAPSULE_CU_BIT_WIDTH,
    build_c12_mp_capsule_compression, build_c12_mp_capsule_compression_constructor_params,
    build_c12_mp_invariant_bounds_constructor_params,
    build_c12_mp_parameter_descriptor_constructor_params,
};

/// Covers: CR-08, E93, E94, BRANCH-CAPSULE-COMPRESSION-BIT-OR-BYTE-OUT-OF-BOUNDS, BRANCH-CAPSULE-COMPRESSION-VALID
/// Contract: C12MpCapsuleCompression::try_new admits valid subvector bit widths producing packed (c_a, c_u) lengths within product bounds and rejects out-of-bounds bit widths or packed byte lengths.
/// Arrange: valid built C12MpCapsuleCompressionConstructorParams plus overrides breaking c0_base_bits, c0_hint_bits, cu_bits, and base_columns byte ceiling.
/// Act: call C12MpCapsuleCompression::try_new on valid and each invalid case.
/// Assert: valid descriptor exposes exact bit widths and byte totals, while invalid cases return exact CapsuleBitWidthOutOfBounds or ComponentByteLengthOutOfBounds.
#[test]
fn capsule_compression_validates_bit_widths_and_packed_byte_bounds() {
    // Arrange
    let valid_params = build_c12_mp_capsule_compression_constructor_params(
        C12MpCapsuleCompressionConstructorParamsOverrides {
            modulus_bits: Some(30),
            base_columns: Some(21),
            c0_base_bits: Some(28),
            c0_hint_bits: Some(29),
            cu_bits: Some(16),
        },
    );
    let low_base = build_c12_mp_capsule_compression_constructor_params(
        C12MpCapsuleCompressionConstructorParamsOverrides {
            c0_base_bits: Some(MIN_CAPSULE_CA_BIT_WIDTH - 1),
            ..C12MpCapsuleCompressionConstructorParamsOverrides::default()
        },
    );
    let high_hint = build_c12_mp_capsule_compression_constructor_params(
        C12MpCapsuleCompressionConstructorParamsOverrides {
            modulus_bits: Some(30),
            c0_hint_bits: Some(31),
            ..C12MpCapsuleCompressionConstructorParamsOverrides::default()
        },
    );
    let low_cu = build_c12_mp_capsule_compression_constructor_params(
        C12MpCapsuleCompressionConstructorParamsOverrides {
            cu_bits: Some(MIN_CAPSULE_CU_BIT_WIDTH - 1),
            ..C12MpCapsuleCompressionConstructorParamsOverrides::default()
        },
    );
    let oversized_ca = build_c12_mp_capsule_compression_constructor_params(
        C12MpCapsuleCompressionConstructorParamsOverrides {
            modulus_bits: Some(32),
            base_columns: Some(200),
            c0_base_bits: Some(32),
            c0_hint_bits: Some(32),
            cu_bits: Some(16),
        },
    );

    // Act
    let valid = super::C12MpCapsuleCompression::try_new(valid_params)
        .expect("valid capsule compression parameters succeed");
    let res_low_base = super::C12MpCapsuleCompression::try_new(low_base);
    let res_high_hint = super::C12MpCapsuleCompression::try_new(high_hint);
    let res_low_cu = super::C12MpCapsuleCompression::try_new(low_cu);
    let res_oversized_ca = super::C12MpCapsuleCompression::try_new(oversized_ca);

    // Assert
    assert_eq!(
        (
            valid.c0_base_bits(),
            valid.c0_hint_bits(),
            valid.cu_bits(),
            valid.packed_c_a_byte_length(),
            valid.packed_c_u_byte_length(),
        ),
        (28_u32, 29_u32, 16_u32, 20_672_usize, 512_usize)
    );
    assert_eq!(
        res_low_base,
        Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
            component: C12MpComponentKind::CapsuleC0Base,
            min_bits: MIN_CAPSULE_CA_BIT_WIDTH,
            max_bits: low_base.modulus_bits,
            actual_bits: MIN_CAPSULE_CA_BIT_WIDTH - 1,
        })
    );
    assert_eq!(
        res_high_hint,
        Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
            component: C12MpComponentKind::CapsuleC0Hint,
            min_bits: MIN_CAPSULE_CA_BIT_WIDTH,
            max_bits: 30,
            actual_bits: 31,
        })
    );
    assert_eq!(
        res_low_cu,
        Err(C12MpKemError::CapsuleBitWidthOutOfBounds {
            component: C12MpComponentKind::CapsuleCU,
            min_bits: MIN_CAPSULE_CU_BIT_WIDTH,
            max_bits: low_cu.modulus_bits,
            actual_bits: MIN_CAPSULE_CU_BIT_WIDTH - 1,
        })
    );
    assert_eq!(
        res_oversized_ca,
        Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component: C12MpComponentKind::CapsuleCA,
            min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
            max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
            actual_bytes: (200 * 32 * 32) + (2 * 32 * 32),
        })
    );
} // capsule_compression_validates_bit_widths_and_packed_byte_bounds

/// Covers: CR-08, R09, BRANCH-INVARIANT-BOUNDS-INVALID, BRANCH-INVARIANT-BOUNDS-VALID
/// Contract: C12MpInvariantBounds::try_new admits ordered positive norm thresholds with max_a_head_linf <= (p - 1)/2 and rejects zero, wraparound-prone, unordered, or over-ceiling thresholds.
/// Arrange: valid built C12MpInvariantBoundsConstructorParams plus overrides setting zero max_a_head_linf, wraparound max_a_head_linf > (p - 1)/2, unordered max_credential_linf < max_a_head_linf, over-ceiling max_coset_r_linf, and zero squared L2 bound.
/// Act: call C12MpInvariantBounds::try_new across valid and invalid arrangements.
/// Assert: valid instance preserves every configured threshold and all 5 invalid cases return Err(C12MpKemError::InvariantThresholdInvalid).
#[test]
fn invariant_bounds_enforce_ahead_injectivity_and_positive_ordered_norms() {
    // Arrange
    let valid_params = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            modulus: Some(C12_CAT3_STAT_P),
            max_a_head_linf: Some(10_000),
            max_credential_linf: Some(25_000),
            max_credential_l2_squared: Some(90_000),
            max_b1_l2_squared: Some(40_000),
            max_phi1_l2_squared: Some(50_000),
            max_phi2_l2_squared: Some(60_000),
            max_w_perp_l2_squared: Some(70_000),
            max_coset_r_linf: Some(512),
        },
    );
    let zero_ahead = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            max_a_head_linf: Some(0),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        },
    );
    let wrap_ahead = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            modulus: Some(C12_CAT3_STAT_P),
            max_a_head_linf: Some(((C12_CAT3_STAT_P - 1) / 2) + 1),
            max_credential_linf: Some(C12_CAT3_STAT_P),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        },
    );
    let unordered = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            max_a_head_linf: Some(1_000),
            max_credential_linf: Some(999),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        },
    );
    let over_pack = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            max_coset_r_linf: Some(MAX_SECRET_PACKED_BOUND + 1),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        },
    );
    let zero_l2 = build_c12_mp_invariant_bounds_constructor_params(
        C12MpInvariantBoundsConstructorParamsOverrides {
            max_w_perp_l2_squared: Some(0),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        },
    );

    // Act
    let valid = super::C12MpInvariantBounds::try_new(valid_params)
        .expect("ordered positive invariant bounds succeed");
    let res_zero_ahead = super::C12MpInvariantBounds::try_new(zero_ahead);
    let res_wrap_ahead = super::C12MpInvariantBounds::try_new(wrap_ahead);
    let res_unordered = super::C12MpInvariantBounds::try_new(unordered);
    let res_over_pack = super::C12MpInvariantBounds::try_new(over_pack);
    let res_zero_l2 = super::C12MpInvariantBounds::try_new(zero_l2);

    // Assert
    assert_eq!(valid.max_a_head_linf(), 10_000_u64);
    assert_eq!(valid.max_credential_linf(), 25_000_u64);
    assert_eq!(valid.max_credential_l2_squared(), 90_000_u128);
    assert_eq!(valid.max_b1_l2_squared(), 40_000_u128);
    assert_eq!(valid.max_phi1_l2_squared(), 50_000_u128);
    assert_eq!(valid.max_phi2_l2_squared(), 60_000_u128);
    assert_eq!(valid.max_w_perp_l2_squared(), 70_000_u128);
    assert_eq!(valid.max_coset_r_linf(), 512_u64);
    assert_eq!(
        res_zero_ahead,
        Err(C12MpKemError::InvariantThresholdInvalid)
    );
    assert_eq!(
        res_wrap_ahead,
        Err(C12MpKemError::InvariantThresholdInvalid)
    );
    assert_eq!(res_unordered, Err(C12MpKemError::InvariantThresholdInvalid));
    assert_eq!(res_over_pack, Err(C12MpKemError::InvariantThresholdInvalid));
    assert_eq!(res_zero_l2, Err(C12MpKemError::InvariantThresholdInvalid));
} // invariant_bounds_enforce_ahead_injectivity_and_positive_ordered_norms

/// Covers: CD-08, CR-08, E93, E94, R09, BRANCH-PARAM-DESCRIPTOR-DEGREE-RANK-OR-FORM-INVALID, BRANCH-PARAM-DESCRIPTOR-WIDTH-HINT-OR-PACK-INVALID, BRANCH-PARAM-DESCRIPTOR-AND-PRESETS-VALID
/// Contract: C12MpParameterDescriptor::try_new admits all 6 Core-SVP BKZ verified E93/E94 presets and exact 256-bit high-denominator width pairs while rejecting Subring128, rank < 3, non-lattice or category-mismatched CredentialForm, invalid trapdoor/smoothing/reissue/Bezout parameters, or oversized component pack lengths.
/// Arrange: all 6 C12MpPresetProfile presets, a high-denominator valid (gadget_width, issuance_target_width) pair exceeding u128 naive cross-multiplication, plus targeted C12MpParameterDescriptorConstructorParams overrides violating each degree, rank, form, category, width, hint, and syndrome byte-length check.
/// Act: invoke to_parameter_descriptor across all 6 presets and C12MpParameterDescriptor::try_new on the high-denominator valid pair and each invalid parameter bundle.
/// Assert: all 6 presets match their verified Core-SVP BKZ ranks, gadget bases, e_rest counts, capsule byte lengths, and syndrome byte bounds, the high-denominator pair succeeds without u128 overflow, and each invalid arrangement fails with its exact typed C12MpKemError.
#[test]
fn parameter_descriptor_and_all_six_presets_enforce_rank_form_width_and_byte_bounds() {
    // Arrange
    let sub128_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let sub128_gad = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(sub128_ring),
        module_rank: Some(3),
        gadget_base: Some(64),
    });
    let prim_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let rank2_gad = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(prim_ring.clone()),
        module_rank: Some(2),
        gadget_base: Some(64),
    });
    let rank13_gad = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(prim_ring),
        module_rank: Some(13),
        gadget_base: Some(65_536),
    });
    let huge_trap_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(2_000),
        denominator: Some(1),
    });
    let tiny_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(2),
        denominator: Some(1),
    });

    let bad_deg = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            gadget_descriptor: Some(sub128_gad),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_rank = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            gadget_descriptor: Some(rank2_gad),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_non_lat = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_cat_form = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            security_category: Some(C12MpSecurityCategory::Cat3),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_trap_dist = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            trapdoor_distribution: Some(Mp12TrapdoorDistribution::ZeroCenteredGaussian {
                width: huge_trap_width,
            }),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_g_width = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            gadget_width: Some(tiny_width),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_reissue_w = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            reissue_width: Some(tiny_width),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let bad_bezout_w = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            hint_kind: Some(Mp12HintColumnKind::PlantedBezoutHint),
            bezout_d_tilde_weight: Some(0),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let rank13_comp =
        build_c12_mp_capsule_compression(C12MpCapsuleCompressionConstructorParamsOverrides {
            modulus_bits: Some(30),
            base_columns: Some(rank13_gad.base_columns()),
            c0_base_bits: Some(28),
            c0_hint_bits: Some(29),
            cu_bits: Some(16),
        });
    let bad_syndrome_bytes = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            gadget_descriptor: Some(rank13_gad),
            gadget_width: Some(build_gaussian_width(
                GaussianWidthConstructorParamsOverrides {
                    numerator: Some(65_537),
                    denominator: Some(1),
                },
            )),
            issuance_target_width: Some(build_gaussian_width(
                GaussianWidthConstructorParamsOverrides {
                    numerator: Some(200_000),
                    denominator: Some(1),
                },
            )),
            capsule_compression: Some(rank13_comp),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );
    let high_denom_valid = build_c12_mp_parameter_descriptor_constructor_params(
        C12MpParameterDescriptorConstructorParamsOverrides {
            gadget_width: Some(build_gaussian_width(
                GaussianWidthConstructorParamsOverrides {
                    numerator: Some(65_000_000_001),
                    denominator: Some(1_000_000_000),
                },
            )),
            issuance_target_width: Some(build_gaussian_width(
                GaussianWidthConstructorParamsOverrides {
                    numerator: Some(66_000_000_001),
                    denominator: Some(1_000_000_000),
                },
            )),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        },
    );

    // Act
    let preset_descriptors: Vec<_> = C12MpPresetProfile::ALL
        .into_iter()
        .map(|preset| {
            preset
                .to_parameter_descriptor()
                .expect("verified preset builds cleanly")
        })
        .collect();
    let res_high_denom = super::C12MpParameterDescriptor::try_new(high_denom_valid);
    let res_deg = super::C12MpParameterDescriptor::try_new(bad_deg);
    let res_rank = super::C12MpParameterDescriptor::try_new(bad_rank);
    let res_non_lat = super::C12MpParameterDescriptor::try_new(bad_non_lat);
    let res_cat_form = super::C12MpParameterDescriptor::try_new(bad_cat_form);
    let res_trap_dist = super::C12MpParameterDescriptor::try_new(bad_trap_dist);
    let res_g_width = super::C12MpParameterDescriptor::try_new(bad_g_width);
    let res_reissue_w = super::C12MpParameterDescriptor::try_new(bad_reissue_w);
    let res_bezout_w = super::C12MpParameterDescriptor::try_new(bad_bezout_w);
    let res_syndrome_bytes = super::C12MpParameterDescriptor::try_new(bad_syndrome_bytes);

    // Assert
    let expected_preset_specs = [
        (7_usize, 64_u64, 44_usize, 46_656_usize),
        (8, 128, 50, 54_944),
        (10, 256, 52, 62_624),
        (11, 128, 68, 77_568),
        (9, 512, 47, 55_776),
        (12, 609, 62, 73_632),
    ];
    for (desc, (exp_rank, exp_base, exp_erest_len, exp_cap_bytes)) in
        preset_descriptors.iter().zip(expected_preset_specs)
    {
        let gad = desc.gadget_descriptor();
        let comp = desc.capsule_compression();
        assert_eq!(gad.module_rank(), exp_rank);
        assert_eq!(gad.gadget_base(), exp_base);
        assert_eq!(
            gad.extended_columns().saturating_sub(gad.module_rank()),
            exp_erest_len
        );
        assert_eq!(
            comp.packed_c_a_byte_length()
                .saturating_add(comp.packed_c_u_byte_length()),
            exp_cap_bytes
        );
        assert!(
            (MIN_C12_MP_SYNDROME_U_BYTES..=MAX_C12_MP_SYNDROME_U_BYTES)
                .contains(&desc.packed_syndrome_u_byte_length())
        );
    }
    assert!(res_high_denom.is_ok());
    assert_eq!(
        res_deg,
        Err(C12MpKemError::Primary256DegreeRequired {
            actual_degree: CyclotomicDegree::Subring128,
        })
    );
    assert_eq!(
        res_rank,
        Err(C12MpKemError::RankOutOfBounds {
            min_rank: MIN_C12_MP_RANK,
            max_rank: MAX_C12_MP_RANK,
            actual_rank: 2,
        })
    );
    assert_eq!(
        res_non_lat,
        Err(C12MpKemError::NonLatticeCredentialForm {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        })
    );
    assert_eq!(
        res_cat_form,
        Err(C12MpKemError::CategoryCredentialFormMismatch {
            security_category: C12MpSecurityCategory::Cat3,
            credential_form: CredentialForm::C12MpCat5Asset,
        })
    );
    assert_eq!(
        res_trap_dist,
        Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound: 40_000,
            }
        ))
    );
    assert_eq!(
        res_g_width,
        Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
                gadget_base: 64,
                width_numerator: 2,
                width_denominator: 1,
            }
        ))
    );
    assert_eq!(
        res_reissue_w,
        Err(C12MpKemError::ReissueWidthMismatch {
            sale_numerator: 9,
            sale_denominator: 1,
            reissue_numerator: 2,
            reissue_denominator: 1,
        })
    );
    assert_eq!(
        res_bezout_w,
        Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::BezoutWeightOutOfBounds {
                min_weight: 1,
                max_weight: 256,
                actual_weight: 0,
            }
        ))
    );
    assert_eq!(
        res_syndrome_bytes,
        Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component: C12MpComponentKind::TargetSyndromeU,
            min_bytes: MIN_C12_MP_SYNDROME_U_BYTES,
            max_bytes: MAX_C12_MP_SYNDROME_U_BYTES,
            actual_bytes: 13 * 2_048,
        })
    );
} // parameter_descriptor_and_all_six_presets_enforce_rank_form_width_and_byte_bounds
