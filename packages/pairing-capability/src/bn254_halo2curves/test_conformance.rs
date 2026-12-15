//! Contract conformance suite execution (`run_pairing_capability_conformance`) for `Bn254Halo2CurvesPairing` against direct `num-bigint` `(p^12 - 1) / r` `EIP-197` reference vectors.

#![allow(clippy::expect_used)]

use halo2curves::bn256::Fq12;
use halo2curves::ff::Field;
use num_bigint::BigUint;

use crate::pairing_trait::{
    EncodePointParamsOverrides, IPairingCapability,
    PairingCapabilityDeclarationConstructorParamsOverrides, PairingConformanceDepsOverrides,
    PairingConformanceFixturesOverrides, PairingConformanceParamsOverrides,
    PairingConformanceSuccessReturn, PairingCurveIdentifier, PairingKnownAnswerPairOverrides,
    PairingKnownAnswerVectorOverrides, PairingPointFixtureOverrides, SourceGroupEncodingFormat,
    build_encode_point_params, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_payload, build_group_unary_params, build_group_unary_payload,
    build_pairing_capability_declaration, build_pairing_conformance_deps,
    build_pairing_conformance_fixtures, build_pairing_conformance_params,
    build_pairing_known_answer_pair, build_pairing_known_answer_vector,
    build_pairing_point_fixture, run_pairing_capability_conformance,
};

use super::test_pairing_and_conformance::{
    fq12_pow_biguint, reference_eip197_generator_pairing_exact_gt, serialize_fq12_eip197_be,
};
use super::test_point_codecs::deterministic_g2_outside_prime_subgroup_encodings;
use super::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairingConstructorParamsOverrides, build_bn254_halo2curves_g1_element,
    build_bn254_halo2curves_g2_element, build_bn254_halo2curves_pairing,
};

/// Covers: CR-10, E93, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-CAPABILITY-DECLARATION, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// Contract: Bn254Halo2CurvesPairing passes run_pairing_capability_conformance across all 13 single-backend obligation families, G2 cofactor-coset rejections, and EIP-197 exact (p^12 - 1) / r known-answer vectors.
/// Arrange: Bn254Halo2CurvesPairing adapter, direct num-bigint (p^12 - 1) / r EIP-197 reference GT vectors, and EvmPrecompile/Compressed G2 cofactor-coset fixtures.
/// Act: invoke run_pairing_capability_conformance over deps, expected BN254 declaration params, and conformance fixtures.
/// Assert: returns Ok(PairingConformanceSuccessReturn { curve: Bn254, checks_verified: 15 }).
#[test]
fn bn254_halo2curves_passes_full_pairing_capability_conformance_suite() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let expected_declaration = build_pairing_capability_declaration(
        PairingCapabilityDeclarationConstructorParamsOverrides {
            curve: Some(PairingCurveIdentifier::Bn254),
            ..Default::default()
        },
    );
    let reference_gen_gt = reference_eip197_generator_pairing_exact_gt();
    let expected_gen_gt_bytes = serialize_fq12_eip197_be(&reference_gen_gt);
    let expected_six_gt_bytes =
        serialize_fq12_eip197_be(&fq12_pow_biguint(reference_gen_gt, &BigUint::from(6_u8)));
    let expected_one_gt_bytes = serialize_fq12_eip197_be(&Fq12::ONE);

    let g1_two_evm = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
        }),
        build_group_inspect_payload(
            &build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                seed: Some(2),
            }),
            Default::default(),
        ),
    );
    let g2_three_evm = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
        }),
        build_group_inspect_payload(
            &build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
                seed: Some(3),
            }),
            Default::default(),
        ),
    );
    let g1_six_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(
            &build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                seed: Some(6),
            }),
            Default::default(),
        ),
    );
    let g1_neg_two_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(
            &capability.g1_neg(
                build_group_unary_params(Default::default()),
                build_group_unary_payload(
                    &build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                        seed: Some(2),
                    }),
                    Default::default(),
                ),
            ),
            Default::default(),
        ),
    );
    let g2_gen_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(
            &capability.g2_generator(
                build_group_constant_params(Default::default()),
                build_group_constant_payload(Default::default()),
            ),
            Default::default(),
        ),
    );
    let g2_three_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(
            &build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
                seed: Some(3),
            }),
            Default::default(),
        ),
    );

    let evm_scaled_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_two_evm.bytes),
            g2_bytes: Some(&g2_three_evm.bytes),
        },
    )];
    let comp_cancelling_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_six_comp.bytes),
            g2_bytes: Some(&g2_gen_comp.bytes),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_neg_two_comp.bytes),
            g2_bytes: Some(&g2_three_comp.bytes),
        }),
    ];
    let known_vectors = [
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("bn254_eip197_evm_scaled_2x3_exact_gt"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&evm_scaled_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&expected_six_gt_bytes)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("bn254_eip197_compressed_cancelling_bilinearity_exact_one"),
            format: Some(SourceGroupEncodingFormat::Compressed),
            pairs: Some(&comp_cancelling_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&expected_one_gt_bytes)),
        }),
    ];
    let coset_g2 = deterministic_g2_outside_prime_subgroup_encodings();
    let coset_g2_evm = coset_g2.evm;
    let coset_g2_comp = coset_g2.compressed;
    let g2_outside_samples = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            bytes: Some(&coset_g2_evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
            bytes: Some(&coset_g2_comp),
        }),
    ];

    // Act
    let outcome = run_pairing_capability_conformance(
        &build_pairing_conformance_deps(&capability, PairingConformanceDepsOverrides),
        build_pairing_conformance_params(PairingConformanceParamsOverrides {
            expected_declaration: Some(expected_declaration),
        }),
        build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
            expected_generator_pairing_gt_bytes: Some(&expected_gen_gt_bytes),
            known_answer_vectors: Some(&known_vectors),
            g1_outside_subgroup_samples: Some(&[]),
            g2_outside_subgroup_samples: Some(&g2_outside_samples),
        }),
    );

    // Assert
    assert_eq!(
        outcome,
        Ok(PairingConformanceSuccessReturn {
            curve: PairingCurveIdentifier::Bn254,
            checks_verified: 15,
        })
    );
} // bn254_halo2curves_passes_full_pairing_capability_conformance_suite
