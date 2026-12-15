//! Unit tests proving `IPairingCapability` `G1`/`G2` source-group laws, constant-time scalar multiplication, and bounded MSM on [`super::Bn254ArkworksPairingCapability`].

use crate::pairing_trait::{
    GroupBinaryParamsOverrides, GroupBinaryPayloadOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupInspectParamsOverrides, GroupInspectPayloadOverrides,
    GroupMsmParamsOverrides, GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides,
    GroupScalarMulPayloadOverrides, GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides,
    IPairingCapability, MAX_MSM_TERMS, MsmTermOverrides, PairingCapabilityError,
    PairingGroupIdentifier, ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides,
    ScalarConstantParamsOverrides, ScalarConstantPayloadOverrides, ScalarUnaryParamsOverrides,
    ScalarUnaryPayloadOverrides, build_g1_msm_term, build_g2_msm_term, build_group_binary_params,
    build_group_binary_payload, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_params, build_group_inspect_payload, build_group_msm_params,
    build_group_msm_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_group_unary_params, build_group_unary_payload, build_scalar_binary_params,
    build_scalar_binary_payload, build_scalar_constant_params, build_scalar_constant_payload,
    build_scalar_unary_params, build_scalar_unary_payload,
};

use super::{
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides, Bn254ArkworksScalarOverrides,
    build_bn254_arkworks_pairing_capability, build_bn254_arkworks_scalar,
};

/// Covers: CR-10, BRANCH-SOURCE-GROUP-CONSTANTS, BRANCH-SOURCE-GROUP-IS-IDENTITY-TRUE, BRANCH-SOURCE-GROUP-IS-IDENTITY-FALSE, BRANCH-SOURCE-GROUP-NEG-AND-ADD, BRANCH-SOURCE-GROUP-CONSTANT-TIME-MUL
/// Contract: G1 and G2 identity, EIP-196/EIP-197 generators, is_identity, negation, complete addition (identity, doubling, cancellation), and constant-time scalar multiplication satisfy prime-subgroup laws.
/// Arrange: capability, Fr scalars 0, 1, -1 (r - 1), a = 13, b = 19, and a + b.
/// Act: evaluate g1/g2 constants, is_identity, negation, addition, doubling, cancellation, and scalar multiplication by 0, 1, r - 1, a, b, and a + b.
/// Assert: identities classify true and generators false, G + O == G, G + G == [2]G, G + (-G) == O, [0]G == O, [1]G == G, [r - 1]G == -G, and [a]G + [b]G == [a + b]G on G1 and G2.
#[test]
fn bn254_arkworks_source_group_laws_and_constant_time_mul_hold() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let neg_one = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&one, ScalarUnaryPayloadOverrides),
    );
    let two = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&one, &one, ScalarBinaryPayloadOverrides),
    );
    let a = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(13) });
    let b = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(19) });
    let a_plus_b = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );

    // Act
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g1_plus_id = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_id, GroupBinaryPayloadOverrides),
    );
    let g1_double = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_gen, GroupBinaryPayloadOverrides),
    );
    let g1_cancel = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_neg, GroupBinaryPayloadOverrides),
    );
    let g1_mul_0 = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &zero, GroupScalarMulPayloadOverrides),
    );
    let g1_mul_1 = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &one, GroupScalarMulPayloadOverrides),
    );
    let g1_mul_2 = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &two, GroupScalarMulPayloadOverrides),
    );
    let g1_mul_neg1 = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &neg_one, GroupScalarMulPayloadOverrides),
    );
    let g1_a = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g1_b = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g1_ab = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &a_plus_b, GroupScalarMulPayloadOverrides),
    );

    let g2_id = capability.g2_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_neg = capability.g2_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );
    let g2_plus_id = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_id, GroupBinaryPayloadOverrides),
    );
    let g2_double = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_gen, GroupBinaryPayloadOverrides),
    );
    let g2_cancel = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_neg, GroupBinaryPayloadOverrides),
    );
    let g2_mul_0 = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &zero, GroupScalarMulPayloadOverrides),
    );
    let g2_mul_1 = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &one, GroupScalarMulPayloadOverrides),
    );
    let g2_mul_2 = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &two, GroupScalarMulPayloadOverrides),
    );
    let g2_mul_neg1 = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &neg_one, GroupScalarMulPayloadOverrides),
    );
    let g2_a = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g2_b = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g2_ab = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &a_plus_b, GroupScalarMulPayloadOverrides),
    );

    // Assert
    assert!(capability.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    ));
    assert_eq!(g1_plus_id, g1_gen);
    assert_eq!(g1_double, g1_mul_2);
    assert_eq!(g1_cancel, g1_id);
    assert_eq!(g1_mul_0, g1_id);
    assert_eq!(g1_mul_1, g1_gen);
    assert_eq!(g1_mul_neg1, g1_neg);
    assert_eq!(
        capability.g1_add(
            build_group_binary_params(GroupBinaryParamsOverrides),
            build_group_binary_payload(&g1_a, &g1_b, GroupBinaryPayloadOverrides),
        ),
        g1_ab
    );

    assert!(capability.g2_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g2_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    ));
    assert_eq!(g2_plus_id, g2_gen);
    assert_eq!(g2_double, g2_mul_2);
    assert_eq!(g2_cancel, g2_id);
    assert_eq!(g2_mul_0, g2_id);
    assert_eq!(g2_mul_1, g2_gen);
    assert_eq!(g2_mul_neg1, g2_neg);
    assert_eq!(
        capability.g2_add(
            build_group_binary_params(GroupBinaryParamsOverrides),
            build_group_binary_payload(&g2_a, &g2_b, GroupBinaryPayloadOverrides),
        ),
        g2_ab
    );
} // bn254_arkworks_source_group_laws_and_constant_time_mul_hold

/// Covers: CR-10, E93, BRANCH-MSM-EMPTY-TERMS-REFUSED, BRANCH-MSM-TERMS-EXCEED-MAXIMUM, BRANCH-MSM-EVALUATION-VALID
/// Contract: g1_msm and g2_msm refuse empty slices and slices exceeding MAX_MSM_TERMS (64) and accumulate 1..=64 (base, scalar) terms consistently with scalar multiplication.
/// Arrange: capability, G1/G2 generators, empty slices, 65-term slices, and exact 64-term slices summing 64 copies of [3]G.
/// Act: invoke g1_msm and g2_msm on 0 terms, 65 terms, and 64 terms.
/// Assert: 0 terms return EmptyMsmTerms, 65 terms return MsmTermsExceedMaximum { actual_terms: 65, max_terms: 64 }, and 64 terms equal [192]G1 and [192]G2.
#[test]
fn bn254_arkworks_msm_enforces_arity_bounds_and_accumulates_prime_subgroup_terms() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let s3 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(3) });
    let s192 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(192) });
    let g1_65: Vec<_> = (0..=MAX_MSM_TERMS)
        .map(|_| {
            build_g1_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g1_gen.clone()),
                    scalar: Some(s3.clone()),
                },
            )
        })
        .collect();
    let g2_65: Vec<_> = (0..=MAX_MSM_TERMS)
        .map(|_| {
            build_g2_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g2_gen.clone()),
                    scalar: Some(s3.clone()),
                },
            )
        })
        .collect();
    let expected_g1 = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &s192, GroupScalarMulPayloadOverrides),
    );
    let expected_g2 = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &s192, GroupScalarMulPayloadOverrides),
    );

    // Act
    let g1_empty = capability.g1_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g2_empty = capability.g2_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g1_over = capability.g1_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&g1_65, GroupMsmPayloadOverrides),
    );
    let g2_over = capability.g2_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&g2_65, GroupMsmPayloadOverrides),
    );
    let g1_64 = capability
        .g1_msm(
            build_group_msm_params(GroupMsmParamsOverrides),
            build_group_msm_payload(&g1_65[..MAX_MSM_TERMS], GroupMsmPayloadOverrides),
        )
        .expect("64-term G1 MSM within MAX_MSM_TERMS");
    let g2_64 = capability
        .g2_msm(
            build_group_msm_params(GroupMsmParamsOverrides),
            build_group_msm_payload(&g2_65[..MAX_MSM_TERMS], GroupMsmPayloadOverrides),
        )
        .expect("64-term G2 MSM within MAX_MSM_TERMS");

    // Assert
    assert_eq!(
        g1_empty,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        g2_empty,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        g1_over,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: MAX_MSM_TERMS + 1,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        g2_over,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: MAX_MSM_TERMS + 1,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(g1_64, expected_g1);
    assert_eq!(g2_64, expected_g2);
} // bn254_arkworks_msm_enforces_arity_bounds_and_accumulates_prime_subgroup_terms
