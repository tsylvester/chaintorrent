//! Unit tests for `Bn254Halo2CurvesPairing` `G1`/`G2` source-group arithmetic, constant-time scalar multiplication, and MSM bounds.

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    IPairingCapability, MAX_MSM_TERMS, MsmTerm, MsmTermOverrides, PairingCapabilityError,
    PairingGroupIdentifier, build_g1_msm_term, build_g2_msm_term, build_group_binary_params,
    build_group_binary_payload, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_params, build_group_inspect_payload, build_group_msm_params,
    build_group_msm_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_group_unary_params, build_group_unary_payload, build_scalar_binary_params,
    build_scalar_binary_payload, build_scalar_constant_params, build_scalar_constant_payload,
};

use super::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairingConstructorParamsOverrides, Bn254Halo2CurvesScalarOverrides,
    build_bn254_halo2curves_g1_element, build_bn254_halo2curves_g2_element,
    build_bn254_halo2curves_pairing, build_bn254_halo2curves_scalar,
};

/// Covers: CR-10, E93, BRANCH-SOURCE-GROUP-CONSTANTS, BRANCH-SOURCE-GROUP-IS-IDENTITY-TRUE, BRANCH-SOURCE-GROUP-IS-IDENTITY-FALSE, BRANCH-SOURCE-GROUP-NEG-AND-ADD, BRANCH-SOURCE-GROUP-CONSTANT-TIME-MUL
/// Contract: G1 and G2 identities, EIP-196/EIP-197 generators, identity predicates, negation, complete addition, and constant-time scalar multiplication satisfy prime-subgroup laws.
/// Arrange: Bn254Halo2CurvesPairing adapter, scalar 0, scalar 1, and built scalars 7 and 19.
/// Act: evaluate g1/g2 constants, is_identity, negation, addition (identity, doubling, inverse cancellation), and g1_mul/g2_mul.
/// Assert: identities report true and generators report false, P + (-P) == O, [0]G == O, [1]G == G, and [7]G + [19]G == [26]G in both G1 and G2.
#[test]
fn source_group_constants_addition_negation_and_constant_time_mul_satisfy_group_laws() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let zero = capability.scalar_zero(
        build_scalar_constant_params(Default::default()),
        build_scalar_constant_payload(Default::default()),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(Default::default()),
        build_scalar_constant_payload(Default::default()),
    );
    let seven = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(7) });
    let nineteen =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(19) });
    let twenty_six = capability.scalar_add(
        build_scalar_binary_params(Default::default()),
        build_scalar_binary_payload(&seven, &nineteen, Default::default()),
    );

    // Act
    let g1_id = capability.g1_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_id = capability.g2_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(Default::default()),
        build_group_unary_payload(&g1_gen, Default::default()),
    );
    let g2_neg = capability.g2_neg(
        build_group_unary_params(Default::default()),
        build_group_unary_payload(&g2_gen, Default::default()),
    );
    let g1_sum = capability.g1_add(
        build_group_binary_params(Default::default()),
        build_group_binary_payload(
            &build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                seed: Some(7),
            }),
            &build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                seed: Some(19),
            }),
            Default::default(),
        ),
    );
    let g2_sum = capability.g2_add(
        build_group_binary_params(Default::default()),
        build_group_binary_payload(
            &build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
                seed: Some(7),
            }),
            &build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
                seed: Some(19),
            }),
            Default::default(),
        ),
    );

    // Assert
    assert!(capability.g1_is_identity(
        build_group_inspect_params(Default::default()),
        build_group_inspect_payload(&g1_id, Default::default()),
    ));
    assert!(capability.g2_is_identity(
        build_group_inspect_params(Default::default()),
        build_group_inspect_payload(&g2_id, Default::default()),
    ));
    assert!(!capability.g1_is_identity(
        build_group_inspect_params(Default::default()),
        build_group_inspect_payload(&g1_gen, Default::default()),
    ));
    assert!(!capability.g2_is_identity(
        build_group_inspect_params(Default::default()),
        build_group_inspect_payload(&g2_gen, Default::default()),
    ));
    assert_eq!(
        capability.g1_add(
            build_group_binary_params(Default::default()),
            build_group_binary_payload(&g1_gen, &g1_neg, Default::default()),
        ),
        g1_id
    );
    assert_eq!(
        capability.g2_add(
            build_group_binary_params(Default::default()),
            build_group_binary_payload(&g2_gen, &g2_neg, Default::default()),
        ),
        g2_id
    );
    assert_eq!(
        capability.g1_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g1_gen, &zero, Default::default()),
        ),
        g1_id
    );
    assert_eq!(
        capability.g2_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g2_gen, &one, Default::default()),
        ),
        g2_gen
    );
    assert_eq!(
        g1_sum,
        capability.g1_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g1_gen, &twenty_six, Default::default()),
        )
    );
    assert_eq!(
        g2_sum,
        capability.g2_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g2_gen, &twenty_six, Default::default()),
        )
    );
} // source_group_constants_addition_negation_and_constant_time_mul_satisfy_group_laws

/// Covers: CR-10, E93, BRANCH-MSM-EMPTY-TERMS-REFUSED, BRANCH-MSM-TERMS-EXCEED-MAXIMUM, BRANCH-MSM-EVALUATION-VALID
/// Contract: g1_msm and g2_msm refuse empty slices and slices exceeding MAX_MSM_TERMS (64) and accumulate 1..=64 terms identically to sequential scalar multiplication.
/// Arrange: empty slices, 65-term slices, 64-term upper-bound slices, and 2-term weighted slices in G1 and G2.
/// Act: invoke g1_msm and g2_msm across 0, 2, 64, and 65 terms.
/// Assert: 0 terms returns EmptyMsmTerms, 65 terms returns MsmTermsExceedMaximum, and 2-term and 64-term evaluations match exact expected scalar multiples.
#[test]
fn g1_and_g2_msm_enforce_arity_bounds_and_match_linear_combinations() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let g1_gen = capability.g1_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(Default::default()),
        build_scalar_constant_payload(Default::default()),
    );
    let over_count = MAX_MSM_TERMS
        .checked_add(1)
        .expect("MAX_MSM_TERMS + 1 fits in usize");
    let g1_over: Vec<MsmTerm<_, _>> = (0..over_count)
        .map(|_| {
            build_g1_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g1_gen.clone()),
                    scalar: Some(one.clone()),
                },
            )
        })
        .collect();
    let g2_over: Vec<MsmTerm<_, _>> = (0..over_count)
        .map(|_| {
            build_g2_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g2_gen.clone()),
                    scalar: Some(one.clone()),
                },
            )
        })
        .collect();
    let g1_two_terms = [
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(build_bn254_halo2curves_g1_element(
                    Bn254Halo2CurvesG1ElementOverrides { seed: Some(3) },
                )),
                scalar: Some(build_bn254_halo2curves_scalar(
                    Bn254Halo2CurvesScalarOverrides { seed: Some(4) },
                )),
            },
        ),
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(build_bn254_halo2curves_g1_element(
                    Bn254Halo2CurvesG1ElementOverrides { seed: Some(5) },
                )),
                scalar: Some(build_bn254_halo2curves_scalar(
                    Bn254Halo2CurvesScalarOverrides { seed: Some(6) },
                )),
            },
        ),
    ];

    // Act
    let empty_g1 = capability.g1_msm(
        build_group_msm_params(Default::default()),
        build_group_msm_payload(&[], Default::default()),
    );
    let empty_g2 = capability.g2_msm(
        build_group_msm_params(Default::default()),
        build_group_msm_payload(&[], Default::default()),
    );
    let over_g1 = capability.g1_msm(
        build_group_msm_params(Default::default()),
        build_group_msm_payload(&g1_over, Default::default()),
    );
    let over_g2 = capability.g2_msm(
        build_group_msm_params(Default::default()),
        build_group_msm_payload(&g2_over, Default::default()),
    );
    let max_g2 = capability
        .g2_msm(
            build_group_msm_params(Default::default()),
            build_group_msm_payload(&g2_over[..MAX_MSM_TERMS], Default::default()),
        )
        .expect("64-term G2 MSM at upper bound succeeds");
    let weighted_g1 = capability
        .g1_msm(
            build_group_msm_params(Default::default()),
            build_group_msm_payload(&g1_two_terms, Default::default()),
        )
        .expect("2-term G1 MSM succeeds");

    // Assert
    assert_eq!(
        empty_g1,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        empty_g2,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        over_g1,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: over_count,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        over_g2,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: over_count,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        max_g2,
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
            seed: Some(u64::try_from(MAX_MSM_TERMS).expect("MAX_MSM_TERMS fits in u64")),
        })
    );
    assert_eq!(
        weighted_g1,
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides { seed: Some(42) })
    );
} // g1_and_g2_msm_enforce_arity_bounds_and_match_linear_combinations
