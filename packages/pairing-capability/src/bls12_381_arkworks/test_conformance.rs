//! Unit test proving [`super::Bls12_381ArkworksCapability`] passes the full [`crate::pairing_trait::run_pairing_capability_conformance`] suite across `EIP-2537` and CFRG vectors.

use crate::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, EncodePointParamsOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupInspectPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, IPairingCapability,
    PairingCapabilityDeclarationConstructorParamsOverrides, PairingConformanceDepsOverrides,
    PairingConformanceFixturesOverrides, PairingConformanceParamsOverrides,
    PairingConformanceSuccessReturnOverrides, PairingCurveIdentifier,
    PairingKnownAnswerPairOverrides, PairingKnownAnswerVectorOverrides,
    PairingPointFixtureOverrides, SourceGroupEncodingFormat, build_encode_point_params,
    build_group_constant_params, build_group_constant_payload, build_group_inspect_payload,
    build_group_unary_params, build_group_unary_payload, build_pairing_capability_declaration,
    build_pairing_conformance_deps, build_pairing_conformance_fixtures,
    build_pairing_conformance_params, build_pairing_conformance_success_return,
    build_pairing_known_answer_pair, build_pairing_known_answer_vector,
    build_pairing_point_fixture, run_pairing_capability_conformance,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, build_bls12_381_arkworks_capability,
};
use super::test_groups_and_codecs::{
    CFRG_G1_GEN_X_BE, CFRG_G1_GEN_Y_BE, CFRG_G2_GEN_X_C0_BE, CFRG_G2_GEN_X_C1_BE,
    CFRG_G2_GEN_Y_C0_BE, CFRG_G2_GEN_Y_C1_BE,
};
use super::test_pairing_and_conformance::{CFRG_BLS12_381_BASE_POINT_GT_BE, identity_gt_576_bytes};
use super::test_subgroups::{g1_cofactor_coset_encodings, g2_cofactor_coset_encodings};

/// Covers: CR-10, E93, BRANCH-CAPABILITY-TRY-NEW-VALID, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// Contract: Bls12_381ArkworksCapability passes run_pairing_capability_conformance across declaration, Fr, G1/G2, MSM, EIP-2537 and CFRG wire codecs, G1 and G2 cofactor-coset rejections, and exact (p^12 - 1) / r GT vectors.
/// Arrange: Bls12_381ArkworksCapability, published CFRG_BLS12_381_BASE_POINT_GT_BE generator GT vector, five EIP-2537 and CFRG known-answer vectors (identity, generator, and 2-pair cancellation), and G1/G2 cofactor-coset subgroup fixtures.
/// Act: execute run_pairing_capability_conformance over Bls12_381ArkworksCapability.
/// Assert: returns Ok(PairingConformanceSuccessReturn { curve: Bls12_381, checks_verified: 18 }).
#[test]
fn bls12_381_arkworks_passes_full_pairing_capability_conformance_suite() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let generator_gt = CFRG_BLS12_381_BASE_POINT_GT_BE;
    let identity_gt = identity_gt_576_bytes();
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let mut g1_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    g1_evm[16..64].copy_from_slice(&CFRG_G1_GEN_X_BE);
    g1_evm[80..128].copy_from_slice(&CFRG_G1_GEN_Y_BE);
    let g1_neg_evm = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
        )
        .bytes;
    let mut g2_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    g2_evm[16..64].copy_from_slice(&CFRG_G2_GEN_X_C0_BE);
    g2_evm[80..128].copy_from_slice(&CFRG_G2_GEN_X_C1_BE);
    g2_evm[144..192].copy_from_slice(&CFRG_G2_GEN_Y_C0_BE);
    g2_evm[208..256].copy_from_slice(&CFRG_G2_GEN_Y_C1_BE);
    let g1_id_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    let g2_id_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    let g1_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_neg_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_comp = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let eip2537_id_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_id_evm),
            g2_bytes: Some(&g2_id_evm),
        },
    )];
    let eip2537_gen_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_evm),
            g2_bytes: Some(&g2_evm),
        },
    )];
    let eip2537_cancel_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_evm),
            g2_bytes: Some(&g2_evm),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_neg_evm),
            g2_bytes: Some(&g2_evm),
        }),
    ];
    let cfrg_gen_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_comp),
            g2_bytes: Some(&g2_comp),
        },
    )];
    let cfrg_cancel_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_comp),
            g2_bytes: Some(&g2_comp),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_neg_comp),
            g2_bytes: Some(&g2_comp),
        }),
    ];
    let vectors = [
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip2537_identity_pair"),
            format: Some(evm),
            pairs: Some(&eip2537_id_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&identity_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip2537_generator_exact_gt"),
            format: Some(evm),
            pairs: Some(&eip2537_gen_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&generator_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip2537_two_pair_cancellation"),
            format: Some(evm),
            pairs: Some(&eip2537_cancel_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&identity_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("cfrg_compressed_generator_exact_gt"),
            format: Some(comp),
            pairs: Some(&cfrg_gen_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&generator_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("cfrg_compressed_two_pair_cancellation"),
            format: Some(comp),
            pairs: Some(&cfrg_cancel_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&identity_gt)),
        }),
    ];
    let g1_coset = g1_cofactor_coset_encodings();
    let g2_coset = g2_cofactor_coset_encodings();
    let g1_cosets = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(evm),
            bytes: Some(&g1_coset.evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(comp),
            bytes: Some(&g1_coset.compressed),
        }),
    ];
    let g2_cosets = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(evm),
            bytes: Some(&g2_coset.evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(comp),
            bytes: Some(&g2_coset.compressed),
        }),
    ];
    let expected_declaration = build_pairing_capability_declaration(
        PairingCapabilityDeclarationConstructorParamsOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..Default::default()
        },
    );
    let deps = build_pairing_conformance_deps(&capability, PairingConformanceDepsOverrides);
    let params = build_pairing_conformance_params(PairingConformanceParamsOverrides {
        expected_declaration: Some(expected_declaration),
    });
    let fixtures = build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
        expected_generator_pairing_gt_bytes: Some(&generator_gt),
        known_answer_vectors: Some(&vectors),
        g1_outside_subgroup_samples: Some(&g1_cosets),
        g2_outside_subgroup_samples: Some(&g2_cosets),
    });

    // Act
    let outcome = run_pairing_capability_conformance(&deps, params, fixtures);

    // Assert
    assert_eq!(
        outcome,
        Ok(build_pairing_conformance_success_return(
            PairingConformanceSuccessReturnOverrides {
                curve: Some(PairingCurveIdentifier::Bls12_381),
                checks_verified: Some(18),
            },
        ))
    );
} // bls12_381_arkworks_passes_full_pairing_capability_conformance_suite
