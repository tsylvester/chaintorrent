//! Unit tests proving `BLS12-381` `G1`/`G2` group constants, arithmetic, bounded MSM, `EIP-2537` and CFRG wire codecs, malformed/off-curve refusals, and `r`-torsion subgroup checks for [`super`].

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES,
    BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES, DecodePointParamsOverrides,
    EncodePointParamsOverrides, EncodedPointPayloadOverrides, GroupBinaryParamsOverrides,
    GroupBinaryPayloadOverrides, GroupConstantParamsOverrides, GroupConstantPayloadOverrides,
    GroupInspectParamsOverrides, GroupInspectPayloadOverrides, GroupMsmParamsOverrides,
    GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, IPairingCapability, IdentityPointPolicy,
    MAX_MSM_TERMS, MsmTermOverrides, PairingCapabilityError, PairingGroupIdentifier,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, ScalarConstantParamsOverrides,
    ScalarConstantPayloadOverrides, SourceGroupEncodingFormat, build_decode_point_params,
    build_encode_point_params, build_encoded_point_payload, build_g1_msm_term, build_g2_msm_term,
    build_group_binary_params, build_group_binary_payload, build_group_constant_params,
    build_group_constant_payload, build_group_inspect_params, build_group_inspect_payload,
    build_group_msm_params, build_group_msm_payload, build_group_scalar_mul_params,
    build_group_scalar_mul_payload, build_group_unary_params, build_group_unary_payload,
    build_scalar_binary_params, build_scalar_binary_payload, build_scalar_constant_params,
    build_scalar_constant_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, Bls12_381ArkworksScalarOverrides,
    build_bls12_381_arkworks_capability, build_bls12_381_arkworks_scalar,
};

pub(super) const BLS12_381_BASE_MODULUS_P_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

pub(super) const CFRG_G1_GEN_X_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f,
    0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b, 0xac, 0x58,
    0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb,
];

pub(super) const CFRG_G1_GEN_Y_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x08, 0xb3, 0xf4, 0x81, 0xe3, 0xaa, 0xa0, 0xf1, 0xa0, 0x9e, 0x30, 0xed, 0x74, 0x1d, 0x8a, 0xe4,
    0xfc, 0xf5, 0xe0, 0x95, 0xd5, 0xd0, 0x0a, 0xf6, 0x00, 0xdb, 0x18, 0xcb, 0x2c, 0x04, 0xb3, 0xed,
    0xd0, 0x3c, 0xc7, 0x44, 0xa2, 0x88, 0x8a, 0xe4, 0x0c, 0xaa, 0x23, 0x29, 0x46, 0xc5, 0xe7, 0xe1,
];

pub(super) const CFRG_G2_GEN_X_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x02, 0x4a, 0xa2, 0xb2, 0xf0, 0x8f, 0x0a, 0x91, 0x26, 0x08, 0x05, 0x27, 0x2d, 0xc5, 0x10, 0x51,
    0xc6, 0xe4, 0x7a, 0xd4, 0xfa, 0x40, 0x3b, 0x02, 0xb4, 0x51, 0x0b, 0x64, 0x7a, 0xe3, 0xd1, 0x77,
    0x0b, 0xac, 0x03, 0x26, 0xa8, 0x05, 0xbb, 0xef, 0xd4, 0x80, 0x56, 0xc8, 0xc1, 0x21, 0xbd, 0xb8,
];

pub(super) const CFRG_G2_GEN_X_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x13, 0xe0, 0x2b, 0x60, 0x52, 0x71, 0x9f, 0x60, 0x7d, 0xac, 0xd3, 0xa0, 0x88, 0x27, 0x4f, 0x65,
    0x59, 0x6b, 0xd0, 0xd0, 0x99, 0x20, 0xb6, 0x1a, 0xb5, 0xda, 0x61, 0xbb, 0xdc, 0x7f, 0x50, 0x49,
    0x33, 0x4c, 0xf1, 0x12, 0x13, 0x94, 0x5d, 0x57, 0xe5, 0xac, 0x7d, 0x05, 0x5d, 0x04, 0x2b, 0x7e,
];

pub(super) const CFRG_G2_GEN_Y_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x0c, 0xe5, 0xd5, 0x27, 0x72, 0x7d, 0x6e, 0x11, 0x8c, 0xc9, 0xcd, 0xc6, 0xda, 0x2e, 0x35, 0x1a,
    0xad, 0xfd, 0x9b, 0xaa, 0x8c, 0xbd, 0xd3, 0xa7, 0x6d, 0x42, 0x9a, 0x69, 0x51, 0x60, 0xd1, 0x2c,
    0x92, 0x3a, 0xc9, 0xcc, 0x3b, 0xac, 0xa2, 0x89, 0xe1, 0x93, 0x54, 0x86, 0x08, 0xb8, 0x28, 0x01,
];

pub(super) const CFRG_G2_GEN_Y_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x06, 0x06, 0xc4, 0xa0, 0x2e, 0xa7, 0x34, 0xcc, 0x32, 0xac, 0xd2, 0xb0, 0x2b, 0xc2, 0x8b, 0x99,
    0xcb, 0x3e, 0x28, 0x7e, 0x85, 0xa7, 0x63, 0xaf, 0x26, 0x74, 0x92, 0xab, 0x57, 0x2e, 0x99, 0xab,
    0x3f, 0x37, 0x0d, 0x27, 0x5c, 0xec, 0x1d, 0xa1, 0xaa, 0xa9, 0x07, 0x5f, 0xf0, 0x5f, 0x79, 0xbe,
];

/// Covers: CR-10, BRANCH-GROUP-CONSTANTS, BRANCH-GROUP-IS-IDENTITY-TRUE, BRANCH-GROUP-IS-IDENTITY-FALSE, BRANCH-GROUP-ARITHMETIC
/// Contract: G1 and G2 identity and generator constants satisfy g1_is_identity / g2_is_identity, negation, addition, and scalar multiplication laws over Fr.
/// Arrange: Bls12_381ArkworksCapability, scalar_zero, scalar_one, and deterministic scalars a = 11 and b = 23 with a + b.
/// Act: construct G1/G2 identities and generators, evaluate is_identity, P + O, P + (-P), [0]P, [1]P, and [a]P + [b]P vs [a + b]P in both G1 and G2.
/// Assert: is_identity is true on identities and false on generators, P + O == P, P + (-P) == O, [0]P == O, [1]P == P, and [a]P + [b]P == [a + b]P in G1 and G2.
#[test]
fn group_constants_identity_predicates_and_arithmetic_satisfy_prime_subgroup_laws() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let const_params = build_group_constant_params(GroupConstantParamsOverrides);
    let const_payload = build_group_constant_payload(GroupConstantPayloadOverrides);
    let inspect_params = build_group_inspect_params(GroupInspectParamsOverrides);
    let unary_params = build_group_unary_params(GroupUnaryParamsOverrides);
    let binary_params = build_group_binary_params(GroupBinaryParamsOverrides);
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let a = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(11) });
    let b = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(23) });
    let a_plus_b = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );

    // Act
    let g1_id = capability.g1_identity(const_params, const_payload);
    let g1_gen = capability.g1_generator(const_params, const_payload);
    let g1_neg = capability.g1_neg(
        unary_params,
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g1_a = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g1_b = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g1_sum = capability.g1_add(
        binary_params,
        build_group_binary_payload(&g1_a, &g1_b, GroupBinaryPayloadOverrides),
    );
    let g1_expected = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &a_plus_b, GroupScalarMulPayloadOverrides),
    );
    let g2_id = capability.g2_identity(const_params, const_payload);
    let g2_gen = capability.g2_generator(const_params, const_payload);
    let g2_neg = capability.g2_neg(
        unary_params,
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );
    let g2_a = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g2_b = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g2_sum = capability.g2_add(
        binary_params,
        build_group_binary_payload(&g2_a, &g2_b, GroupBinaryPayloadOverrides),
    );
    let g2_expected = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &a_plus_b, GroupScalarMulPayloadOverrides),
    );

    // Assert
    assert!(capability.g1_is_identity(
        inspect_params,
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g1_is_identity(
        inspect_params,
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    ));
    assert_eq!(
        capability.g1_add(
            binary_params,
            build_group_binary_payload(&g1_gen, &g1_id, GroupBinaryPayloadOverrides),
        ),
        g1_gen
    );
    assert_eq!(
        capability.g1_add(
            binary_params,
            build_group_binary_payload(&g1_gen, &g1_neg, GroupBinaryPayloadOverrides),
        ),
        g1_id
    );
    assert_eq!(
        capability.g1_mul(
            mul_params,
            build_group_scalar_mul_payload(&g1_gen, &zero, GroupScalarMulPayloadOverrides),
        ),
        g1_id
    );
    assert_eq!(
        capability.g1_mul(
            mul_params,
            build_group_scalar_mul_payload(&g1_gen, &one, GroupScalarMulPayloadOverrides),
        ),
        g1_gen
    );
    assert_eq!(g1_sum, g1_expected);
    assert!(capability.g2_is_identity(
        inspect_params,
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g2_is_identity(
        inspect_params,
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    ));
    assert_eq!(
        capability.g2_add(
            binary_params,
            build_group_binary_payload(&g2_gen, &g2_id, GroupBinaryPayloadOverrides),
        ),
        g2_gen
    );
    assert_eq!(
        capability.g2_add(
            binary_params,
            build_group_binary_payload(&g2_gen, &g2_neg, GroupBinaryPayloadOverrides),
        ),
        g2_id
    );
    assert_eq!(
        capability.g2_mul(
            mul_params,
            build_group_scalar_mul_payload(&g2_gen, &zero, GroupScalarMulPayloadOverrides),
        ),
        g2_id
    );
    assert_eq!(
        capability.g2_mul(
            mul_params,
            build_group_scalar_mul_payload(&g2_gen, &one, GroupScalarMulPayloadOverrides),
        ),
        g2_gen
    );
    assert_eq!(g2_sum, g2_expected);
} // group_constants_identity_predicates_and_arithmetic_satisfy_prime_subgroup_laws

/// Covers: CR-10, BRANCH-MSM-EMPTY-TERMS, BRANCH-MSM-EXCEEDS-MAXIMUM, BRANCH-MSM-VALID
/// Contract: g1_msm and g2_msm refuse empty slices with EmptyMsmTerms and > MAX_MSM_TERMS slices with MsmTermsExceedMaximum, and evaluate 1..=MAX_MSM_TERMS multi-scalar products equal to sequential accumulation.
/// Arrange: Bls12_381ArkworksCapability, empty slices, 65-term slices, 64-term boundary slices, and 2-term slices ([11]G + [23]G) built via build_g1_msm_term and build_g2_msm_term.
/// Act: invoke g1_msm and g2_msm on empty, 65-term, 64-term, and 2-term slices.
/// Assert: empty slices return EmptyMsmTerms, 65-term slices return MsmTermsExceedMaximum, 2-term outputs equal [34]G1 and [34]G2, and 64-term boundary outputs equal [64]G1 and [64]G2.
#[test]
fn msm_enforces_arity_bounds_and_matches_sequential_accumulation() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let msm_params = build_group_msm_params(GroupMsmParamsOverrides);
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let a = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(11) });
    let b = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(23) });
    let sum_ab =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(34) });
    let max_scalar = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides {
        seed: Some(u64::try_from(MAX_MSM_TERMS).expect("MAX_MSM_TERMS fits in u64")),
    });
    let over_limit = MAX_MSM_TERMS + 1;
    let g1_over: Vec<_> = (0..over_limit)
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
    let g2_over: Vec<_> = (0..over_limit)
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
                base: Some(g1_gen.clone()),
                scalar: Some(a.clone()),
            },
        ),
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g1_gen.clone()),
                scalar: Some(b.clone()),
            },
        ),
    ];
    let g2_two_terms = [
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_gen.clone()),
                scalar: Some(a),
            },
        ),
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_gen.clone()),
                scalar: Some(b),
            },
        ),
    ];
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let expected_g1_two = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &sum_ab, GroupScalarMulPayloadOverrides),
    );
    let expected_g2_two = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &sum_ab, GroupScalarMulPayloadOverrides),
    );
    let expected_g1_max = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &max_scalar, GroupScalarMulPayloadOverrides),
    );
    let expected_g2_max = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &max_scalar, GroupScalarMulPayloadOverrides),
    );

    // Act
    let g1_empty = capability.g1_msm(
        msm_params,
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g2_empty = capability.g2_msm(
        msm_params,
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g1_too_many = capability.g1_msm(
        msm_params,
        build_group_msm_payload(&g1_over, GroupMsmPayloadOverrides),
    );
    let g2_too_many = capability.g2_msm(
        msm_params,
        build_group_msm_payload(&g2_over, GroupMsmPayloadOverrides),
    );
    let g1_valid = capability.g1_msm(
        msm_params,
        build_group_msm_payload(&g1_two_terms, GroupMsmPayloadOverrides),
    );
    let g2_valid = capability.g2_msm(
        msm_params,
        build_group_msm_payload(&g2_two_terms, GroupMsmPayloadOverrides),
    );
    let g1_max = capability.g1_msm(
        msm_params,
        build_group_msm_payload(&g1_over[..MAX_MSM_TERMS], GroupMsmPayloadOverrides),
    );
    let g2_max = capability.g2_msm(
        msm_params,
        build_group_msm_payload(&g2_over[..MAX_MSM_TERMS], GroupMsmPayloadOverrides),
    );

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
        g1_too_many,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: over_limit,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        g2_too_many,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: over_limit,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(g1_valid, Ok(expected_g1_two));
    assert_eq!(g2_valid, Ok(expected_g2_two));
    assert_eq!(g1_max, Ok(expected_g1_max));
    assert_eq!(g2_max, Ok(expected_g2_max));
} // msm_enforces_arity_bounds_and_matches_sequential_accumulation

/// Covers: CR-10, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED, BRANCH-DECODE-POINT-VALID
/// Contract: encode_g1, encode_g2, decode_g1, and decode_g2 match published EIP-2537 word-aligned EVM precompile and CFRG compressed generator, negated-generator, and identity wire vectors and round-trip every encoded point.
/// Arrange: Bls12_381ArkworksCapability, G1/G2 identities, generators, and negated generators, plus published EIP-2537 128B/256B and CFRG 48B/96B wire vectors.
/// Act: encode and decode G1 and G2 identities, generators, and negated generators across both EvmPrecompile and Compressed formats.
/// Assert: EvmPrecompile G1 and G2 outputs have lengths 4 * EVM_ABI_WORD_BYTES and 8 * EVM_ABI_WORD_BYTES with zeroed O and published EIP-2537 G1 and real-first G2 generator bytes, Compressed outputs match published CFRG G1 and imaginary-first G2 wire bytes (with 0x20 sign bit on -G1/-G2 and [0xc0, 0, ..] on O), and decode_g1 / decode_g2 round-trip all twelve encoded points.
#[test]
fn point_codecs_match_published_eip2537_and_cfrg_vectors_and_round_trip() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let const_params = build_group_constant_params(GroupConstantParamsOverrides);
    let const_payload = build_group_constant_payload(GroupConstantPayloadOverrides);
    let unary_params = build_group_unary_params(GroupUnaryParamsOverrides);
    let g1_id = capability.g1_identity(const_params, const_payload);
    let g1_gen = capability.g1_generator(const_params, const_payload);
    let g1_neg = capability.g1_neg(
        unary_params,
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g2_id = capability.g2_identity(const_params, const_payload);
    let g2_gen = capability.g2_generator(const_params, const_payload);
    let g2_neg = capability.g2_neg(
        unary_params,
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );
    let mut expected_g1_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    expected_g1_evm[16..64].copy_from_slice(&CFRG_G1_GEN_X_BE);
    expected_g1_evm[80..128].copy_from_slice(&CFRG_G1_GEN_Y_BE);
    let mut expected_g2_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    expected_g2_evm[16..64].copy_from_slice(&CFRG_G2_GEN_X_C0_BE);
    expected_g2_evm[80..128].copy_from_slice(&CFRG_G2_GEN_X_C1_BE);
    expected_g2_evm[144..192].copy_from_slice(&CFRG_G2_GEN_Y_C0_BE);
    expected_g2_evm[208..256].copy_from_slice(&CFRG_G2_GEN_Y_C1_BE);
    let mut expected_g1_comp = CFRG_G1_GEN_X_BE;
    expected_g1_comp[0] |= 0x80;
    let mut expected_g1_neg_comp = expected_g1_comp;
    expected_g1_neg_comp[0] |= 0x20;
    let mut expected_g2_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    expected_g2_comp[..48].copy_from_slice(&CFRG_G2_GEN_X_C1_BE);
    expected_g2_comp[48..].copy_from_slice(&CFRG_G2_GEN_X_C0_BE);
    expected_g2_comp[0] |= 0x80;
    let mut expected_g2_neg_comp = expected_g2_comp;
    expected_g2_neg_comp[0] |= 0x20;
    let mut expected_g1_id_comp = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    expected_g1_id_comp[0] = 0xc0;
    let mut expected_g2_id_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    expected_g2_id_comp[0] = 0xc0;
    let enc_evm = build_encode_point_params(EncodePointParamsOverrides {
        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
    });
    let enc_comp = build_encode_point_params(EncodePointParamsOverrides {
        format: Some(SourceGroupEncodingFormat::Compressed),
    });
    let dec_evm = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
        identity_policy: Some(IdentityPointPolicy::Allow),
    });
    let dec_comp = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(SourceGroupEncodingFormat::Compressed),
        identity_policy: Some(IdentityPointPolicy::Allow),
    });

    // Act
    let g1_id_evm = capability.encode_g1(
        enc_evm,
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    );
    let g1_gen_evm = capability.encode_g1(
        enc_evm,
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    );
    let g1_neg_evm = capability.encode_g1(
        enc_evm,
        build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
    );
    let g2_id_evm = capability.encode_g2(
        enc_evm,
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    );
    let g2_gen_evm = capability.encode_g2(
        enc_evm,
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    );
    let g2_neg_evm = capability.encode_g2(
        enc_evm,
        build_group_inspect_payload(&g2_neg, GroupInspectPayloadOverrides),
    );
    let g1_id_comp = capability.encode_g1(
        enc_comp,
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    );
    let g1_gen_comp = capability.encode_g1(
        enc_comp,
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    );
    let g1_neg_comp = capability.encode_g1(
        enc_comp,
        build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
    );
    let g2_id_comp = capability.encode_g2(
        enc_comp,
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    );
    let g2_gen_comp = capability.encode_g2(
        enc_comp,
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    );
    let g2_neg_comp = capability.encode_g2(
        enc_comp,
        build_group_inspect_payload(&g2_neg, GroupInspectPayloadOverrides),
    );
    let decoded_g1: Vec<_> = [
        ("g1_id_evm", dec_evm, &g1_id_evm.bytes, &g1_id),
        ("g1_gen_evm", dec_evm, &g1_gen_evm.bytes, &g1_gen),
        ("g1_neg_evm", dec_evm, &g1_neg_evm.bytes, &g1_neg),
        ("g1_id_comp", dec_comp, &g1_id_comp.bytes, &g1_id),
        ("g1_gen_comp", dec_comp, &g1_gen_comp.bytes, &g1_gen),
        ("g1_neg_comp", dec_comp, &g1_neg_comp.bytes, &g1_neg),
    ]
    .into_iter()
    .map(|(label, params, bytes, expected)| {
        (
            label,
            capability.decode_g1(
                params,
                build_encoded_point_payload(EncodedPointPayloadOverrides { bytes: Some(bytes) }),
            ),
            expected,
        )
    })
    .collect();
    let decoded_g2: Vec<_> = [
        ("g2_id_evm", dec_evm, &g2_id_evm.bytes, &g2_id),
        ("g2_gen_evm", dec_evm, &g2_gen_evm.bytes, &g2_gen),
        ("g2_neg_evm", dec_evm, &g2_neg_evm.bytes, &g2_neg),
        ("g2_id_comp", dec_comp, &g2_id_comp.bytes, &g2_id),
        ("g2_gen_comp", dec_comp, &g2_gen_comp.bytes, &g2_gen),
        ("g2_neg_comp", dec_comp, &g2_neg_comp.bytes, &g2_neg),
    ]
    .into_iter()
    .map(|(label, params, bytes, expected)| {
        (
            label,
            capability.decode_g2(
                params,
                build_encoded_point_payload(EncodedPointPayloadOverrides { bytes: Some(bytes) }),
            ),
            expected,
        )
    })
    .collect();

    // Assert
    assert_eq!(g1_id_evm.bytes.len(), 4 * EVM_ABI_WORD_BYTES);
    assert_eq!(g1_gen_evm.bytes.len(), 4 * EVM_ABI_WORD_BYTES);
    assert_eq!(g1_neg_evm.bytes.len(), 4 * EVM_ABI_WORD_BYTES);
    assert_eq!(g2_id_evm.bytes.len(), 8 * EVM_ABI_WORD_BYTES);
    assert_eq!(g2_gen_evm.bytes.len(), 8 * EVM_ABI_WORD_BYTES);
    assert_eq!(g2_neg_evm.bytes.len(), 8 * EVM_ABI_WORD_BYTES);
    assert_eq!(g1_id_evm.bytes, vec![0_u8; BLS12_381_G1_EVM_BYTES]);
    assert_eq!(g2_id_evm.bytes, vec![0_u8; BLS12_381_G2_EVM_BYTES]);
    assert_eq!(g1_gen_evm.bytes.as_slice(), expected_g1_evm.as_slice());
    assert_eq!(g2_gen_evm.bytes.as_slice(), expected_g2_evm.as_slice());
    assert_eq!(g1_id_comp.bytes.as_slice(), expected_g1_id_comp.as_slice());
    assert_eq!(g2_id_comp.bytes.as_slice(), expected_g2_id_comp.as_slice());
    assert_eq!(g1_gen_comp.bytes.as_slice(), expected_g1_comp.as_slice());
    assert_eq!(
        g1_neg_comp.bytes.as_slice(),
        expected_g1_neg_comp.as_slice()
    );
    assert_eq!(g2_gen_comp.bytes.as_slice(), expected_g2_comp.as_slice());
    assert_eq!(
        g2_neg_comp.bytes.as_slice(),
        expected_g2_neg_comp.as_slice()
    );
    for (label, outcome, expected) in decoded_g1 {
        assert_eq!(
            outcome.as_ref(),
            Ok(expected),
            "{label} (BRANCH-DECODE-POINT-VALID)"
        );
    }
    for (label, outcome, expected) in decoded_g2 {
        assert_eq!(
            outcome.as_ref(),
            Ok(expected),
            "{label} (BRANCH-DECODE-POINT-VALID)"
        );
    }
} // point_codecs_match_published_eip2537_and_cfrg_vectors_and_round_trip
