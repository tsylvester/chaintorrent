//! Unit tests proving generic `test-support` element builders, `run_pairing_capability_conformance`, and `run_cross_library_pairing_parity` for [`super`].

use super::interface::{PairingCurveIdentifier, SourceGroupEncodingFormat};
use super::interface_capability::IPairingCapability;
use super::mock::{
    EncodeScalarParamsOverrides, PairingCapabilityDeclarationConstructorParamsOverrides,
    ScalarInspectPayloadOverrides, build_encode_scalar_params,
    build_pairing_capability_declaration, build_scalar_inspect_payload,
};
use super::mock_conformance::{
    CrossLibraryPairingParityDepsOverrides, CrossLibraryPairingParityParams,
    CrossLibraryPairingParityParamsOverrides, CrossLibraryPairingParityPayload,
    CrossLibraryPairingParityPayloadOverrides, CrossLibraryPairingParitySuccessReturnOverrides,
    PairingConformanceCheck, PairingConformanceDepsOverrides, PairingConformanceError,
    PairingConformanceFixtures, PairingConformanceFixturesOverrides, PairingConformanceParams,
    PairingConformanceParamsOverrides, PairingConformanceSuccessReturnOverrides,
    PairingKnownAnswerPairOverrides, PairingKnownAnswerVectorOverrides,
    PairingPointFixtureOverrides, build_cross_library_pairing_parity_deps,
    build_cross_library_pairing_parity_params, build_cross_library_pairing_parity_payload,
    build_cross_library_pairing_parity_success_return, build_pairing_conformance_deps,
    build_pairing_conformance_fixtures, build_pairing_conformance_params,
    build_pairing_conformance_success_return, build_pairing_known_answer_pair,
    build_pairing_known_answer_vector, build_pairing_point_fixture,
};
use super::mock_conformance_runner::run_pairing_capability_conformance;
use super::mock_groups::{
    EncodePointParamsOverrides, GroupConstantParamsOverrides, GroupConstantPayloadOverrides,
    GroupElementBuilderOverrides, GroupInspectPayloadOverrides, GroupScalarMulParamsOverrides,
    GroupScalarMulPayloadOverrides, MsmTermOverrides, PairingScalarBuilderOverrides,
    PairingTermOverrides, build_encode_point_params, build_g1_element, build_g1_msm_term,
    build_g2_element, build_g2_msm_term, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_pairing_scalar, build_pairing_term,
};
use super::mock_parity_runner::run_cross_library_pairing_parity;
use super::test_synthetic_alt::AltSyntheticBn254Capability;
use super::test_synthetic_codec::{
    SYNTHETIC_G2_COSET_EVM_BYTES, SyntheticFault, synthetic_generator_gt_bytes,
};
use super::test_synthetic_model::SyntheticBn254Capability;

/// Covers: CR-10, BRANCH-TEST-BUILD-GENERIC-ELEMENTS
/// Contract: build_pairing_scalar, build_g1_element, and build_g2_element construct deterministic prime-subgroup elements without requiring Default on P's associated types.
/// Arrange: SyntheticBn254Capability (whose associated types omit Default), default builder overrides, and overridden seed 42.
/// Act: build scalars, G1 elements, G2 elements, MsmTerm, and PairingTerm with default and overridden seeds.
/// Assert: default scalar encodes to [0,..,7], seed-42 scalar encodes to [0,..,42], seed-42 G1/G2 equal [42]G1 and [42]G2 while differing from default seed-11 elements, and generic MsmTerm/PairingTerm builders succeed.
#[test]
fn generic_element_builders_construct_deterministic_prime_subgroup_elements_without_default_bounds()
{
    // Arrange
    let capability = SyntheticBn254Capability::healthy();
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let mut expected_default_bytes = [0_u8; 32];
    expected_default_bytes[31] = 7;
    let mut expected_custom_bytes = [0_u8; 32];
    expected_custom_bytes[31] = 42;

    // Act
    let default_scalar =
        build_pairing_scalar(&capability, PairingScalarBuilderOverrides::default());
    let custom_scalar = build_pairing_scalar(
        &capability,
        PairingScalarBuilderOverrides { seed: Some(42) },
    );
    let default_g1 = build_g1_element(&capability, GroupElementBuilderOverrides::default());
    let custom_g1 = build_g1_element(&capability, GroupElementBuilderOverrides { seed: Some(42) });
    let default_g2 = build_g2_element(&capability, GroupElementBuilderOverrides::default());
    let custom_g2 = build_g2_element(&capability, GroupElementBuilderOverrides { seed: Some(42) });
    let g1_term = build_g1_msm_term(&capability, MsmTermOverrides::default());
    let g2_term = build_g2_msm_term(&capability, MsmTermOverrides::default());
    let pairing_term = build_pairing_term(&capability, PairingTermOverrides::default());

    // Assert
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&default_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_default_bytes
    );
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&custom_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_custom_bytes
    );
    assert_eq!(
        custom_g1,
        capability.g1_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g1_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
        )
    );
    assert_eq!(
        custom_g2,
        capability.g2_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g2_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
        )
    );
    assert_ne!(default_g1, custom_g1);
    assert_ne!(default_g2, custom_g2);
    assert_eq!(g1_term.base, default_g1);
    assert_eq!(g2_term.base, default_g2);
    assert_eq!(pairing_term.g1, default_g1);
    assert_eq!(pairing_term.g2, default_g2);
} // generic_element_builders_construct_deterministic_prime_subgroup_elements_without_default_bounds

/// Covers: CR-10, BRANCH-CONFORMANCE-RUNNER-PASS
/// Contract: run_pairing_capability_conformance returns Ok(PairingConformanceSuccessReturn) when capability satisfies declaration, Fr, G1/G2, MSM, subgroup, bilinearity, and GT vector contracts.
/// Arrange: healthy SyntheticBn254Capability, G2 cofactor-coset fixture, exact 384-byte generator GT vector, and an EVM precompile generator known-answer vector.
/// Act: invoke run_pairing_capability_conformance over the healthy capability and fixtures.
/// Assert: returns Ok equal to PairingConformanceSuccessReturn { curve: Bn254, checks_verified: 14 }.
#[test]
fn run_pairing_capability_conformance_passes_on_conformant_prime_order_capability() {
    // Arrange
    let capability = SyntheticBn254Capability::healthy();
    let generator_gt = synthetic_generator_gt_bytes();
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_evm = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides::default()),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_evm = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides::default()),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_evm),
            g2_bytes: Some(&g2_evm),
        },
    )];
    let vectors = [build_pairing_known_answer_vector(
        PairingKnownAnswerVectorOverrides {
            label: Some("bn254_generator_exact_gt"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&generator_gt)),
        },
    )];
    let cosets = [build_pairing_point_fixture(PairingPointFixtureOverrides {
        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
        bytes: Some(&SYNTHETIC_G2_COSET_EVM_BYTES),
    })];
    let deps = build_pairing_conformance_deps(&capability, PairingConformanceDepsOverrides);
    let params = build_pairing_conformance_params(PairingConformanceParamsOverrides::default());
    let fixtures = build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
        expected_generator_pairing_gt_bytes: Some(&generator_gt),
        known_answer_vectors: Some(&vectors),
        g2_outside_subgroup_samples: Some(&cosets),
        ..Default::default()
    });

    // Act
    let outcome = run_pairing_capability_conformance(&deps, params, fixtures);

    // Assert
    assert_eq!(
        outcome,
        Ok(build_pairing_conformance_success_return(
            PairingConformanceSuccessReturnOverrides {
                curve: Some(PairingCurveIdentifier::Bn254),
                checks_verified: Some(14),
            },
        ))
    );
} // run_pairing_capability_conformance_passes_on_conformant_prime_order_capability

struct ConformanceViolationCase<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    capability: SyntheticBn254Capability,
    params: PairingConformanceParams,
    fixtures: PairingConformanceFixtures<'a>,
    expected_error: PairingConformanceError,
}

/// Covers: CR-10, BRANCH-CONFORMANCE-RUNNER-VIOLATION
/// Contract: run_pairing_capability_conformance halts and classifies declaration, Fr, MSM, subgroup, bilinearity, and GT vector violations into PairingConformanceError.
/// Arrange: table of fault-injected SyntheticBn254Capability backends and a mismatched known-answer vector row with prebuilt params, fixtures, and deps.
/// Act: invoke run_pairing_capability_conformance across every staged case row.
/// Assert: every row returns Err matching the exact expected whole PairingConformanceError.
#[test]
fn run_pairing_capability_conformance_detects_contract_violations() {
    // Arrange
    let generator_gt = synthetic_generator_gt_bytes();
    let cosets = [build_pairing_point_fixture(PairingPointFixtureOverrides {
        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
        bytes: Some(&SYNTHETIC_G2_COSET_EVM_BYTES),
    })];
    let bad_vectors = [build_pairing_known_answer_vector(
        PairingKnownAnswerVectorOverrides {
            label: Some("wrong_identity_verdict"),
            expected_product_is_one: Some(false),
            ..Default::default()
        },
    )];
    let cases = [
        ConformanceViolationCase {
            case_name: "wrong_declaration",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(SyntheticFault::WrongDeclaration),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::DeclarationMismatch {
                expected: build_pairing_capability_declaration(
                    PairingCapabilityDeclarationConstructorParamsOverrides::default(),
                ),
                actual: build_pairing_capability_declaration(
                    PairingCapabilityDeclarationConstructorParamsOverrides {
                        curve: Some(PairingCurveIdentifier::Bls12_381),
                        ..Default::default()
                    },
                ),
            },
        },
        ConformanceViolationCase {
            case_name: "corrupt_scalar_addition",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(SyntheticFault::CorruptScalarAddition),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::ScalarFieldLaws,
                detail: "Fr ring identity or distributivity law failed",
            },
        },
        ConformanceViolationCase {
            case_name: "corrupt_g1_msm",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(SyntheticFault::CorruptG1Msm),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::MsmBoundsAndEquivalence,
                detail: "MSM accumulation disagreed with sequential scalar multiplication",
            },
        },
        ConformanceViolationCase {
            case_name: "accept_outside_subgroup_g2",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(
                SyntheticFault::AcceptOutsideSubgroupG2,
            ),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                detail: "G2 cofactor-coset fixture was not classified outside the prime subgroup",
            },
        },
        ConformanceViolationCase {
            case_name: "invert_pairing_verdict",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(SyntheticFault::InvertPairingVerdict),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::PairingArityAndBilinearity,
                detail: "pairing_product_is_one failed non-degeneracy, identity, or bilinearity check",
            },
        },
        ConformanceViolationCase {
            case_name: "corrupt_target_group_bytes",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::with_fault(
                SyntheticFault::CorruptTargetGroupBytes,
            ),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                g2_outside_subgroup_samples: Some(&cosets),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::GeneratorTargetGroupVector,
                detail: "generator pairing target-group bytes differed from expected_generator_pairing_gt_bytes",
            },
        },
        ConformanceViolationCase {
            case_name: "known_answer_verdict_mismatch",
            branch_tag: "BRANCH-CONFORMANCE-RUNNER-VIOLATION",
            capability: SyntheticBn254Capability::healthy(),
            params: build_pairing_conformance_params(PairingConformanceParamsOverrides::default()),
            fixtures: build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
                expected_generator_pairing_gt_bytes: Some(&generator_gt),
                known_answer_vectors: Some(&bad_vectors),
                ..Default::default()
            }),
            expected_error: PairingConformanceError::KnownAnswerFailed {
                check: PairingConformanceCheck::KnownAnswerVector,
                label: "wrong_identity_verdict".to_owned(),
                detail: "pairing_product_is_one verdict differed from expected_product_is_one",
            },
        },
    ];
    let deps_per_case = cases.each_ref().map(|case| {
        build_pairing_conformance_deps(&case.capability, PairingConformanceDepsOverrides)
    });

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .zip(&deps_per_case)
        .map(|(case, deps)| run_pairing_capability_conformance(deps, case.params, case.fixtures))
        .collect();

    // Assert
    for (case, outcome) in cases.into_iter().zip(outcomes) {
        let case_name = case.case_name;
        assert_eq!(
            outcome,
            Err(case.expected_error),
            "{case_name} ({})",
            case.branch_tag
        );
    }
} // run_pairing_capability_conformance_detects_contract_violations

/// Covers: CR-10, BRANCH-CROSS-LIBRARY-PARITY-PASS
/// Contract: run_cross_library_pairing_parity confirms bit-for-bit declaration, scalar, G1, G2, MSM, pairing-verdict, and GT parity across two independent IPairingCapability types.
/// Arrange: healthy SyntheticBn254Capability and healthy AltSyntheticBn254Capability with seeded scalar_seeds [1, 3, 9, 27, 81].
/// Act: invoke run_cross_library_pairing_parity across both backends.
/// Assert: returns Ok equal to CrossLibraryPairingParitySuccessReturn { curve: Bn254, samples_verified: 6 }.
#[test]
fn run_cross_library_pairing_parity_passes_across_matching_independent_backends() {
    // Arrange
    let left = SyntheticBn254Capability::healthy();
    let right = AltSyntheticBn254Capability::healthy();
    let seeds = [1_u64, 3, 9, 27, 81];
    let deps = build_cross_library_pairing_parity_deps(
        &left,
        &right,
        CrossLibraryPairingParityDepsOverrides,
    );
    let params =
        build_cross_library_pairing_parity_params(CrossLibraryPairingParityParamsOverrides);
    let payload =
        build_cross_library_pairing_parity_payload(CrossLibraryPairingParityPayloadOverrides {
            scalar_seeds: Some(&seeds),
        });

    // Act
    let outcome = run_cross_library_pairing_parity(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(build_cross_library_pairing_parity_success_return(
            CrossLibraryPairingParitySuccessReturnOverrides {
                curve: Some(PairingCurveIdentifier::Bn254),
                samples_verified: Some(6),
            },
        ))
    );
} // run_cross_library_pairing_parity_passes_across_matching_independent_backends

struct CrossLibraryMismatchCase<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    right: AltSyntheticBn254Capability,
    params: CrossLibraryPairingParityParams,
    payload: CrossLibraryPairingParityPayload<'a>,
    expected_error: PairingConformanceError,
}

/// Covers: CR-10, BRANCH-CROSS-LIBRARY-PARITY-MISMATCH
/// Contract: run_cross_library_pairing_parity detects declaration, canonical scalar, G1/G2 point, pairing-verdict, and exact GT divergences across two backends.
/// Arrange: healthy SyntheticBn254Capability paired against table of fault-injected AltSyntheticBn254Capability rows with prebuilt params, payload, and deps over scalar_seeds [5, 17].
/// Act: invoke run_cross_library_pairing_parity on each staged row.
/// Assert: every row returns Err equal to the exact expected whole PairingConformanceError.
#[test]
fn run_cross_library_pairing_parity_detects_representation_and_target_group_divergences() {
    // Arrange
    let left = SyntheticBn254Capability::healthy();
    let seeds = [5_u64, 17];
    let cases = [
        CrossLibraryMismatchCase {
            case_name: "declaration_divergence",
            branch_tag: "BRANCH-CROSS-LIBRARY-PARITY-MISMATCH",
            right: AltSyntheticBn254Capability::with_fault(SyntheticFault::WrongDeclaration),
            params: build_cross_library_pairing_parity_params(
                CrossLibraryPairingParityParamsOverrides,
            ),
            payload: build_cross_library_pairing_parity_payload(
                CrossLibraryPairingParityPayloadOverrides {
                    scalar_seeds: Some(&seeds),
                },
            ),
            expected_error: PairingConformanceError::DeclarationMismatch {
                expected: build_pairing_capability_declaration(
                    PairingCapabilityDeclarationConstructorParamsOverrides::default(),
                ),
                actual: build_pairing_capability_declaration(
                    PairingCapabilityDeclarationConstructorParamsOverrides {
                        curve: Some(PairingCurveIdentifier::Bls12_381),
                        ..Default::default()
                    },
                ),
            },
        },
        CrossLibraryMismatchCase {
            case_name: "scalar_encoding_divergence",
            branch_tag: "BRANCH-CROSS-LIBRARY-PARITY-MISMATCH",
            right: AltSyntheticBn254Capability::with_fault(SyntheticFault::CorruptScalarEncoding),
            params: build_cross_library_pairing_parity_params(
                CrossLibraryPairingParityParamsOverrides,
            ),
            payload: build_cross_library_pairing_parity_payload(
                CrossLibraryPairingParityPayloadOverrides {
                    scalar_seeds: Some(&seeds),
                },
            ),
            expected_error: PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                seed: Some(5),
                detail: "canonical 32-byte scalar encoding diverged across curve backends",
            },
        },
        CrossLibraryMismatchCase {
            case_name: "g1_encoding_divergence",
            branch_tag: "BRANCH-CROSS-LIBRARY-PARITY-MISMATCH",
            right: AltSyntheticBn254Capability::with_fault(SyntheticFault::CorruptG1Encoding),
            params: build_cross_library_pairing_parity_params(
                CrossLibraryPairingParityParamsOverrides,
            ),
            payload: build_cross_library_pairing_parity_payload(
                CrossLibraryPairingParityPayloadOverrides {
                    scalar_seeds: Some(&seeds),
                },
            ),
            expected_error: PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                seed: None,
                detail: "G1 or G2 wire encoding diverged across curve backends",
            },
        },
        CrossLibraryMismatchCase {
            case_name: "pairing_verdict_divergence",
            branch_tag: "BRANCH-CROSS-LIBRARY-PARITY-MISMATCH",
            right: AltSyntheticBn254Capability::with_fault(SyntheticFault::InvertPairingVerdict),
            params: build_cross_library_pairing_parity_params(
                CrossLibraryPairingParityParamsOverrides,
            ),
            payload: build_cross_library_pairing_parity_payload(
                CrossLibraryPairingParityPayloadOverrides {
                    scalar_seeds: Some(&seeds),
                },
            ),
            expected_error: PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibraryPairingVerdict,
                seed: None,
                detail: "pairing_product_is_one boolean verdict diverged across curve backends",
            },
        },
        CrossLibraryMismatchCase {
            case_name: "target_group_encoding_divergence",
            branch_tag: "BRANCH-CROSS-LIBRARY-PARITY-MISMATCH",
            right: AltSyntheticBn254Capability::with_fault(SyntheticFault::CorruptTargetGroupBytes),
            params: build_cross_library_pairing_parity_params(
                CrossLibraryPairingParityParamsOverrides,
            ),
            payload: build_cross_library_pairing_parity_payload(
                CrossLibraryPairingParityPayloadOverrides {
                    scalar_seeds: Some(&seeds),
                },
            ),
            expected_error: PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibraryTargetGroupEncoding,
                seed: None,
                detail: "encode_pairing_product exact (p^12 - 1) / r GT bytes diverged across curve backends",
            },
        },
    ];
    let deps_per_case = cases.each_ref().map(|case| {
        build_cross_library_pairing_parity_deps(
            &left,
            &case.right,
            CrossLibraryPairingParityDepsOverrides,
        )
    });

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .zip(&deps_per_case)
        .map(|(case, deps)| run_cross_library_pairing_parity(deps, case.params, case.payload))
        .collect();

    // Assert
    for (case, outcome) in cases.into_iter().zip(outcomes) {
        let case_name = case.case_name;
        assert_eq!(
            outcome,
            Err(case.expected_error),
            "{case_name} ({})",
            case.branch_tag
        );
    }
} // run_cross_library_pairing_parity_detects_representation_and_target_group_divergences
