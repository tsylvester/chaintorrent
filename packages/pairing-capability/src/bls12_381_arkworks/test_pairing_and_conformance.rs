//! Unit tests proving `BLS12-381` pairing-product arity bounds, boolean verification, `SecretWrapper` custody failure recovery, and exact `(p^12 - 1) / r` `num-bigint` Miller-loop equivalence for [`super`].

use std::error::Error;

use ark_ec::pairing::Pairing;
use ark_ff::{BigInteger, Field, PrimeField};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperError,
};
use num_bigint::BigUint;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_SCALAR_MODULUS_BE, BLS12_381_TARGET_GROUP_BYTES,
    EncodePairingProductParamsOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    IPairingCapability, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingCurveIdentifier,
    PairingProductParamsOverrides, PairingProductPayloadOverrides, PairingTermOverrides,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, ScalarUnaryParamsOverrides,
    ScalarUnaryPayloadOverrides, build_encode_pairing_product_params, build_group_constant_params,
    build_group_constant_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_pairing_product_params, build_pairing_product_payload, build_pairing_term,
    build_scalar_binary_params, build_scalar_binary_payload, build_scalar_unary_params,
    build_scalar_unary_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, Bls12_381ArkworksScalarOverrides,
    build_bls12_381_arkworks_capability, build_bls12_381_arkworks_scalar,
};
use super::test_groups_and_codecs::{
    BLS12_381_BASE_MODULUS_P_BE, CFRG_G1_GEN_X_BE, CFRG_G1_GEN_Y_BE, CFRG_G2_GEN_X_C0_BE,
    CFRG_G2_GEN_X_C1_BE, CFRG_G2_GEN_Y_C0_BE, CFRG_G2_GEN_Y_C1_BE,
};

/// Published IRTF CFRG `draft-irtf-cfrg-pairing-friendly-curves-11` Appendix B `BLS12_381` `e(BP, BP')` `576`-byte `GT` vector (`e_0 .. e_11` in inductive octet order `c0.c0.c0 .. c1.c2.c1`).
pub(super) const CFRG_BLS12_381_BASE_POINT_GT_BE: [u8; BLS12_381_TARGET_GROUP_BYTES] = [
    // e_0 (c0.c0.c0)
    0x11, 0x61, 0x9b, 0x45, 0xf6, 0x1e, 0xdf, 0xe3, 0xb4, 0x7a, 0x15, 0xfa, 0xc1, 0x94, 0x42, 0x52,
    0x6f, 0xf4, 0x89, 0xdc, 0xda, 0x25, 0xe5, 0x91, 0x21, 0xd9, 0x93, 0x14, 0x38, 0x90, 0x7d, 0xfd,
    0x44, 0x82, 0x99, 0xa8, 0x7d, 0xde, 0x3a, 0x64, 0x9b, 0xdb, 0xa9, 0x6e, 0x84, 0xd5, 0x45, 0x58,
    // e_1 (c0.c0.c1)
    0x15, 0x3c, 0xe1, 0x4a, 0x76, 0xa5, 0x3e, 0x20, 0x5b, 0xa8, 0xf2, 0x75, 0xef, 0x11, 0x37, 0xc5,
    0x6a, 0x56, 0x6f, 0x63, 0x8b, 0x52, 0xd3, 0x4b, 0xa3, 0xbf, 0x3b, 0xf2, 0x2f, 0x27, 0x7d, 0x70,
    0xf7, 0x63, 0x16, 0x21, 0x8c, 0x0d, 0xfd, 0x58, 0x3a, 0x39, 0x4b, 0x84, 0x48, 0xd2, 0xbe, 0x7f,
    // e_2 (c0.c1.c0)
    0x09, 0x56, 0x68, 0xfb, 0x4a, 0x02, 0xfe, 0x93, 0x0e, 0xd4, 0x47, 0x67, 0x83, 0x4c, 0x91, 0x5b,
    0x28, 0x3b, 0x1c, 0x6c, 0xa9, 0x8c, 0x04, 0x7b, 0xd4, 0xc2, 0x72, 0xe9, 0xac, 0x3f, 0x3b, 0xa6,
    0xff, 0x0b, 0x05, 0xa9, 0x3e, 0x59, 0xc7, 0x1f, 0xba, 0x77, 0xbc, 0xe9, 0x95, 0xf0, 0x46, 0x92,
    // e_3 (c0.c1.c1)
    0x16, 0xde, 0xed, 0xaa, 0x68, 0x31, 0x24, 0xfe, 0x72, 0x60, 0x08, 0x51, 0x84, 0xd8, 0x8f, 0x7d,
    0x03, 0x6b, 0x86, 0xf5, 0x3b, 0xb5, 0xb7, 0xf1, 0xfc, 0x5e, 0x24, 0x88, 0x14, 0x78, 0x20, 0x65,
    0x41, 0x3e, 0x7d, 0x95, 0x8d, 0x17, 0x96, 0x01, 0x09, 0xea, 0x00, 0x6b, 0x2a, 0xfd, 0xeb, 0x5f,
    // e_4 (c0.c2.c0)
    0x09, 0xc9, 0x2c, 0xf0, 0x2f, 0x3c, 0xd3, 0xd2, 0xf9, 0xd3, 0x4b, 0xc4, 0x4e, 0xee, 0x0d, 0xd5,
    0x03, 0x14, 0xed, 0x44, 0xca, 0x5d, 0x30, 0xce, 0x6a, 0x9e, 0xc0, 0x53, 0x9b, 0xe7, 0xa8, 0x6b,
    0x12, 0x1e, 0xdc, 0x61, 0x83, 0x9c, 0xcc, 0x90, 0x8c, 0x4b, 0xdd, 0xe2, 0x56, 0xcd, 0x60, 0x48,
    // e_5 (c0.c2.c1)
    0x11, 0x10, 0x61, 0xf3, 0x98, 0xef, 0xc2, 0xa9, 0x7f, 0xf8, 0x25, 0xb0, 0x4d, 0x21, 0x08, 0x9e,
    0x24, 0xfd, 0x8b, 0x93, 0xa4, 0x7e, 0x41, 0xe6, 0x0e, 0xae, 0x7e, 0x9b, 0x2a, 0x38, 0xd5, 0x4f,
    0xa4, 0xde, 0xdc, 0xed, 0x08, 0x11, 0xc3, 0x4c, 0xe5, 0x28, 0x78, 0x1a, 0xb9, 0xe9, 0x29, 0xc7,
    // e_6 (c1.c0.c0)
    0x01, 0xec, 0xfc, 0xf3, 0x1c, 0x86, 0x25, 0x7a, 0xb0, 0x0b, 0x47, 0x09, 0xc3, 0x3f, 0x1c, 0x9c,
    0x4e, 0x00, 0x76, 0x59, 0xdd, 0x5f, 0xfc, 0x4a, 0x73, 0x51, 0x92, 0x16, 0x7c, 0xe1, 0x97, 0x05,
    0x8c, 0xfb, 0x4c, 0x94, 0x22, 0x5e, 0x7f, 0x1b, 0x6c, 0x26, 0xad, 0x9b, 0xa6, 0x8f, 0x63, 0xbc,
    // e_7 (c1.c0.c1)
    0x08, 0x89, 0x07, 0x26, 0x74, 0x3a, 0x1f, 0x94, 0xa8, 0x19, 0x3a, 0x16, 0x68, 0x00, 0xb7, 0x78,
    0x77, 0x44, 0xa8, 0xad, 0x8e, 0x2f, 0x93, 0x65, 0xdb, 0x76, 0x86, 0x3e, 0x89, 0x4b, 0x7a, 0x11,
    0xd8, 0x3f, 0x90, 0xd8, 0x73, 0x56, 0x7e, 0x9d, 0x64, 0x5c, 0xcf, 0x72, 0x5b, 0x32, 0xd2, 0x6f,
    // e_8 (c1.c1.c0)
    0x0e, 0x61, 0xc7, 0x52, 0x41, 0x4c, 0xa5, 0xdf, 0xd2, 0x58, 0xe9, 0x60, 0x6b, 0xac, 0x08, 0xda,
    0xec, 0x29, 0xb3, 0xe2, 0xc5, 0x70, 0x62, 0x66, 0x95, 0x56, 0x95, 0x4f, 0xb2, 0x27, 0xd3, 0xf1,
    0x26, 0x0e, 0xed, 0xf2, 0x54, 0x46, 0xa0, 0x86, 0xb0, 0x84, 0x4b, 0xcd, 0x43, 0x64, 0x6c, 0x10,
    // e_9 (c1.c1.c1)
    0x0f, 0xe6, 0x3f, 0x18, 0x5f, 0x56, 0xdd, 0x29, 0x15, 0x0f, 0xc4, 0x98, 0xbb, 0xee, 0xa7, 0x89,
    0x69, 0xe7, 0xe7, 0x83, 0x04, 0x36, 0x20, 0xdb, 0x33, 0xf7, 0x5a, 0x05, 0xa0, 0xa2, 0xce, 0x5c,
    0x44, 0x2b, 0xea, 0xff, 0x9d, 0xa1, 0x95, 0xff, 0x15, 0x16, 0x4c, 0x00, 0xab, 0x66, 0xbd, 0xde,
    // e_10 (c1.c2.c0)
    0x10, 0x90, 0x03, 0x38, 0xa9, 0x2e, 0xd0, 0xb4, 0x7a, 0xf2, 0x11, 0x63, 0x6f, 0x7c, 0xfd, 0xec,
    0x71, 0x7b, 0x7e, 0xe4, 0x39, 0x00, 0xee, 0xe9, 0xb5, 0xfc, 0x24, 0xf0, 0x00, 0x0c, 0x58, 0x74,
    0xd4, 0x80, 0x13, 0x72, 0xdb, 0x47, 0x89, 0x87, 0x69, 0x1c, 0x56, 0x6a, 0x8c, 0x47, 0x49, 0x78,
    // e_11 (c1.c2.c1)
    0x14, 0x54, 0x81, 0x4f, 0x30, 0x85, 0xf0, 0xe6, 0x60, 0x22, 0x47, 0x67, 0x1b, 0xc4, 0x08, 0xbb,
    0xce, 0x20, 0x07, 0x20, 0x15, 0x36, 0x81, 0x8c, 0x90, 0x1d, 0xbd, 0x4d, 0x20, 0x95, 0xdd, 0x86,
    0xc1, 0xec, 0x8b, 0x88, 0x8e, 0x59, 0x61, 0x1f, 0x60, 0xa3, 0x01, 0xaf, 0x77, 0x76, 0xbe, 0x3d,
];

pub(super) fn identity_gt_576_bytes() -> [u8; BLS12_381_TARGET_GROUP_BYTES] {
    let mut bytes = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    bytes[BLS12_381_BASE_FIELD_BYTES.saturating_sub(1)] = 1;
    bytes
}

fn serialize_fq12_cfrg_be(element: &ark_bls12_381::Fq12) -> [u8; BLS12_381_TARGET_GROUP_BYTES] {
    let coeffs = [
        element.c0.c0.c0,
        element.c0.c0.c1,
        element.c0.c1.c0,
        element.c0.c1.c1,
        element.c0.c2.c0,
        element.c0.c2.c1,
        element.c1.c0.c0,
        element.c1.c0.c1,
        element.c1.c1.c0,
        element.c1.c1.c1,
        element.c1.c2.c0,
        element.c1.c2.c1,
    ];
    let mut out = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    for (slot, coeff) in out
        .as_chunks_mut::<BLS12_381_BASE_FIELD_BYTES>()
        .0
        .iter_mut()
        .zip(&coeffs)
    {
        let be = coeff.into_bigint().to_bytes_be();
        slot.copy_from_slice(&be);
    }
    out
}

pub(super) struct CfrgBasePointExactGtOracle {
    pub(super) exact_gt: ark_bls12_381::Fq12,
    pub(super) reduced_final_exp: ark_bls12_381::Fq12,
    pub(super) serialized_gt_bytes: [u8; BLS12_381_TARGET_GROUP_BYTES],
}

/// Evaluates the raw Miller loop on published CFRG `BLS12-381` base points and raises directly to `(p^12 - 1) / r` via `num-bigint`.
pub(super) fn cfrg_base_point_exact_gt_oracle() -> CfrgBasePointExactGtOracle {
    let p_big = BigUint::from_bytes_be(&BLS12_381_BASE_MODULUS_P_BE);
    let r_big = BigUint::from_bytes_be(&BLS12_381_SCALAR_MODULUS_BE);
    let p12_minus_one = core::ops::Sub::sub(p_big.pow(12_u32), 1_u32);
    assert_eq!(
        core::ops::Rem::rem(&p12_minus_one, &r_big),
        BigUint::from(0_u32)
    );
    let exact_exp = core::ops::Div::div(p12_minus_one, &r_big);

    let g1_cfrg = ark_bls12_381::G1Affine::new_unchecked(
        ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G1_GEN_X_BE),
        ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G1_GEN_Y_BE),
    );
    let g2_cfrg = ark_bls12_381::G2Affine::new_unchecked(
        ark_bls12_381::Fq2::new(
            ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G2_GEN_X_C0_BE),
            ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G2_GEN_X_C1_BE),
        ),
        ark_bls12_381::Fq2::new(
            ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G2_GEN_Y_C0_BE),
            ark_bls12_381::Fq::from_be_bytes_mod_order(&CFRG_G2_GEN_Y_C1_BE),
        ),
    );
    let miller = ark_bls12_381::Bls12_381::multi_miller_loop([g1_cfrg], [g2_cfrg]);
    let reduced_final_exp = ark_bls12_381::Bls12_381::final_exponentiation(miller)
        .expect("nonzero Miller-loop value admits final exponentiation")
        .0;
    let exact_gt = miller.0.pow(exact_exp.to_u64_digits());
    let serialized_gt_bytes = serialize_fq12_cfrg_be(&exact_gt);
    CfrgBasePointExactGtOracle {
        exact_gt,
        reduced_final_exp,
        serialized_gt_bytes,
    }
}

/// Covers: CR-10, BRANCH-PAIRING-PRODUCT-EMPTY-TERMS, BRANCH-PAIRING-PRODUCT-EXCEEDS-MAXIMUM, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE
/// Contract: pairing_product_is_one and encode_pairing_product refuse empty and > MAX_PAIRING_PRODUCT_PAIRS slices, while pairing_product_is_one returns true on identity/cancelling products and false on non-degenerate generator pairs.
/// Arrange: Bls12_381ArkworksCapability, empty pairs, 33-pair oversized slice, single identity pair (O, G2), bilinear cancelling pairs ([7]G1, [19]G2) * (-[133]G1, G2), and generator pair (G1, G2).
/// Act: invoke pairing_product_is_one and encode_pairing_product on empty and 33-pair slices, and pairing_product_is_one on identity, cancelling, and generator pairs.
/// Assert: empty slices return EmptyPairingTerms, 33-pair slices return PairingTermsExceedMaximum, identity and cancelling pairs return Ok(true), and generator pair returns Ok(false).
#[test]
fn pairing_products_enforce_arity_bounds_and_verify_boolean_product_identities() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let check_params = build_pairing_product_params(PairingProductParamsOverrides);
    let encode_params = build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
        form_descriptor: Some(
            PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form(),
        ),
    });
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let over_pairs = MAX_PAIRING_PRODUCT_PAIRS + 1;
    let oversized: Vec<_> = (0..over_pairs)
        .map(|_| {
            build_pairing_term(
                &capability,
                PairingTermOverrides {
                    g1: Some(g1_gen.clone()),
                    g2: Some(g2_gen.clone()),
                },
            )
        })
        .collect();
    let a = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(7) });
    let b = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(19) });
    let ab = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let neg_ab = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&ab, ScalarUnaryPayloadOverrides),
    );
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let g1_a = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g2_b = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g1_neg_ab = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &neg_ab, GroupScalarMulPayloadOverrides),
    );
    let identity_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_id),
            g2: Some(g2_gen.clone()),
        },
    )];
    let cancelling_terms = [
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_a),
                g2: Some(g2_b),
            },
        ),
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_neg_ab),
                g2: Some(g2_gen.clone()),
            },
        ),
    ];
    let generator_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen),
            g2: Some(g2_gen),
        },
    )];

    // Act
    let check_empty = capability.pairing_product_is_one(
        check_params,
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let encode_empty = capability.encode_pairing_product(
        encode_params,
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let check_over = capability.pairing_product_is_one(
        check_params,
        build_pairing_product_payload(&oversized, PairingProductPayloadOverrides),
    );
    let encode_over = capability.encode_pairing_product(
        encode_params,
        build_pairing_product_payload(&oversized, PairingProductPayloadOverrides),
    );
    let check_identity = capability.pairing_product_is_one(
        check_params,
        build_pairing_product_payload(&identity_terms, PairingProductPayloadOverrides),
    );
    let check_cancelling = capability.pairing_product_is_one(
        check_params,
        build_pairing_product_payload(&cancelling_terms, PairingProductPayloadOverrides),
    );
    let check_generator = capability.pairing_product_is_one(
        check_params,
        build_pairing_product_payload(&generator_terms, PairingProductPayloadOverrides),
    );

    // Assert
    assert_eq!(check_empty, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(encode_empty, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(
        check_over,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(
        encode_over,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(check_identity, Ok(true));
    assert_eq!(check_cancelling, Ok(true));
    assert_eq!(check_generator, Ok(false));
} // pairing_products_enforce_arity_bounds_and_verify_boolean_product_identities

/// Covers: CR-10, BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-FAILURE
/// Contract: encode_pairing_product wraps SecretWrapperError refusals unchanged (recoverable via Error::source) when form_descriptor violates 576-byte bounds.
/// Arrange: Bls12_381ArkworksCapability, single built PairingTerm, and three invalid EncodePairingProductParams descriptors (declared length 0, MAX + 1, and 384).
/// Act: invoke encode_pairing_product across all three invalid descriptors.
/// Assert: each call returns Err(PairingCapabilityError::SecretWrapper { source }) and Error::source() downcasts to the exact expected SecretWrapperError.
#[test]
fn encode_pairing_product_surfaces_secret_wrapper_custody_refusals_unchanged() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let terms = [build_pairing_term(
        &capability,
        PairingTermOverrides::default(),
    )];
    let payload = build_pairing_product_payload(&terms, PairingProductPayloadOverrides);
    let over_max = MAX_SECRET_BYTE_LENGTH + 1;
    let descriptors = [
        (
            "zero_declared_length",
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 0,
            },
            SecretWrapperError::ZeroDeclaredByteLength,
        ),
        (
            "exceeds_maximum_length",
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: over_max,
            },
            SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        ),
        (
            "bn254_width_mismatch_384",
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 384,
            },
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 384,
                actual_byte_length: BLS12_381_TARGET_GROUP_BYTES,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = descriptors
        .iter()
        .map(|(_, descriptor, _)| {
            capability.encode_pairing_product(
                build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                    form_descriptor: Some(*descriptor),
                }),
                payload.clone(),
            )
        })
        .collect();

    // Assert
    for ((label, _, expected_inner), outcome) in descriptors.into_iter().zip(outcomes) {
        let err = outcome.expect_err("mismatched GT SecretFormDescriptor must fail custody check");
        assert_eq!(
            err,
            PairingCapabilityError::SecretWrapper {
                source: expected_inner,
            },
            "{label} (BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-FAILURE)"
        );
        let recovered = err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied();
        assert_eq!(
            recovered,
            Some(expected_inner),
            "{label} source (BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-FAILURE)"
        );
    }
} // encode_pairing_product_surfaces_secret_wrapper_custody_refusals_unchanged

/// Covers: CR-10, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// Contract: encode_pairing_product adapts ark-bls12-381's reduced final-exponentiation multiple (3) via 3^{-1} mod r to match both raw CFRG Miller-loop^{(p^12 - 1) / r} via num-bigint and published CFRG Appendix B CFRG_BLS12_381_BASE_POINT_GT_BE bytes, serializes 1_{GT} when all pairs contain O, and preserves bilinearity.
/// Arrange: Bls12_381ArkworksCapability, direct num-bigint (p^12 - 1) / r Miller-loop oracle on published CFRG base points, published CFRG_BLS12_381_BASE_POINT_GT_BE vector, gt_descriptor, (G1, G2), ([2]G1, [3]G2), and (O, G2).
/// Act: evaluate encode_pairing_product on (G1, G2), ([2]G1, [3]G2), and (O, G2).
/// Assert: exact_gt != 1, exact_gt^r == 1, exact_gt^3 == reduced_final_exp, encoded_gen carries gt_descriptor, encode_pairing_product(G1, G2) matches both exact_gt bytes and CFRG_BLS12_381_BASE_POINT_GT_BE, encode_pairing_product([2]G1, [3]G2) matches exact_gt^6 bytes, and encode_pairing_product(O, G2) matches 576-byte 1_{GT}.
#[test]
fn encode_pairing_product_matches_exact_num_bigint_miller_loop_exponentiation_and_cfrg_tower_order()
{
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let oracle = cfrg_base_point_exact_gt_oracle();
    let exact_gt = oracle.exact_gt;
    let reduced_final_exp = oracle.reduced_final_exp;
    let expected_gen_bytes = oracle.serialized_gt_bytes;
    let r_limbs = BigUint::from_bytes_be(&BLS12_381_SCALAR_MODULUS_BE).to_u64_digits();
    let expected_six_bytes = serialize_fq12_cfrg_be(&exact_gt.pow([6_u64]));
    let expected_identity_bytes = identity_gt_576_bytes();
    let gt_descriptor = PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form();
    let encode_params = build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
        form_descriptor: Some(gt_descriptor),
    });
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let two = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(2) });
    let three = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(3) });
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let g1_two = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &two, GroupScalarMulPayloadOverrides),
    );
    let g2_three = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &three, GroupScalarMulPayloadOverrides),
    );
    let gen_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen),
            g2: Some(g2_gen.clone()),
        },
    )];
    let six_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_two),
            g2: Some(g2_three),
        },
    )];
    let id_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_id),
            g2: Some(g2_gen),
        },
    )];

    // Act
    let encoded_gen = capability
        .encode_pairing_product(
            encode_params,
            build_pairing_product_payload(&gen_terms, PairingProductPayloadOverrides),
        )
        .expect("generator pairing product encodes cleanly");
    let encoded_six = capability
        .encode_pairing_product(
            encode_params,
            build_pairing_product_payload(&six_terms, PairingProductPayloadOverrides),
        )
        .expect("scaled pairing product encodes cleanly");
    let encoded_id = capability
        .encode_pairing_product(
            encode_params,
            build_pairing_product_payload(&id_terms, PairingProductPayloadOverrides),
        )
        .expect("identity pairing product encodes cleanly");

    // Assert
    assert_ne!(exact_gt, ark_bls12_381::Fq12::ONE);
    assert_eq!(exact_gt.pow(&r_limbs), ark_bls12_381::Fq12::ONE);
    assert_eq!(exact_gt.pow([3_u64]), reduced_final_exp);
    assert_eq!(encoded_gen.form_descriptor(), gt_descriptor);
    assert_eq!(
        encoded_gen.expose_secret_bytes(),
        expected_gen_bytes.as_slice()
    );
    assert_eq!(
        encoded_gen.expose_secret_bytes(),
        CFRG_BLS12_381_BASE_POINT_GT_BE.as_slice()
    );
    assert_eq!(
        encoded_six.expose_secret_bytes(),
        expected_six_bytes.as_slice()
    );
    assert_eq!(
        encoded_id.expose_secret_bytes(),
        expected_identity_bytes.as_slice()
    );
} // encode_pairing_product_matches_exact_num_bigint_miller_loop_exponentiation_and_cfrg_tower_order
