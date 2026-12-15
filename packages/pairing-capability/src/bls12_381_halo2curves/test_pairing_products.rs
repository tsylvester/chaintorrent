//! Unit tests proving `pairing_product_is_one` verdicts/bounds, `SecretWrapper` custody refusals, and exact `(p^12 - 1) / r` `encode_pairing_product` parity against `num-bigint` and published IRTF CFRG `BLS12-381` base-point `GT` vectors for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperError,
};
use halo2curves::bls12381::{Fq12, G1Affine, G2Affine, multi_miller_loop};
use halo2curves::ff::Field as _;
use num_bigint::BigUint;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_SCALAR_MODULUS_BE, BLS12_381_TARGET_GROUP_BYTES,
    EncodePairingProductParamsOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, IPairingCapability,
    MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingCurveIdentifier,
    PairingProductParamsOverrides, PairingProductPayloadOverrides, PairingTermOverrides,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, build_encode_pairing_product_params,
    build_group_constant_params, build_group_constant_payload, build_group_scalar_mul_params,
    build_group_scalar_mul_payload, build_group_unary_params, build_group_unary_payload,
    build_pairing_product_params, build_pairing_product_payload, build_pairing_term,
    build_scalar_binary_params, build_scalar_binary_payload,
};

use super::test_groups_and_codecs::BLS12_381_BASE_MODULUS_BE;
use super::{
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, Bls12_381Halo2CurvesScalarOverrides,
    build_bls12_381_halo2curves_pairing, build_bls12_381_halo2curves_scalar,
};

/// Published `576`-byte IRTF CFRG `draft-irtf-cfrg-pairing-friendly-curves-11` Appendix B `BLS12_381` base-point `GT` vector (`e_0 .. e_11`, `12 * 48` big-endian octets).
pub(super) const CFRG_BLS12_381_BASE_POINT_GT_BYTES: [u8; BLS12_381_TARGET_GROUP_BYTES] = [
    // e_0
    0x11, 0x61, 0x9b, 0x45, 0xf6, 0x1e, 0xdf, 0xe3, 0xb4, 0x7a, 0x15, 0xfa, 0xc1, 0x94, 0x42, 0x52,
    0x6f, 0xf4, 0x89, 0xdc, 0xda, 0x25, 0xe5, 0x91, 0x21, 0xd9, 0x93, 0x14, 0x38, 0x90, 0x7d, 0xfd,
    0x44, 0x82, 0x99, 0xa8, 0x7d, 0xde, 0x3a, 0x64, 0x9b, 0xdb, 0xa9, 0x6e, 0x84, 0xd5, 0x45, 0x58,
    // e_1
    0x15, 0x3c, 0xe1, 0x4a, 0x76, 0xa5, 0x3e, 0x20, 0x5b, 0xa8, 0xf2, 0x75, 0xef, 0x11, 0x37, 0xc5,
    0x6a, 0x56, 0x6f, 0x63, 0x8b, 0x52, 0xd3, 0x4b, 0xa3, 0xbf, 0x3b, 0xf2, 0x2f, 0x27, 0x7d, 0x70,
    0xf7, 0x63, 0x16, 0x21, 0x8c, 0x0d, 0xfd, 0x58, 0x3a, 0x39, 0x4b, 0x84, 0x48, 0xd2, 0xbe, 0x7f,
    // e_2
    0x09, 0x56, 0x68, 0xfb, 0x4a, 0x02, 0xfe, 0x93, 0x0e, 0xd4, 0x47, 0x67, 0x83, 0x4c, 0x91, 0x5b,
    0x28, 0x3b, 0x1c, 0x6c, 0xa9, 0x8c, 0x04, 0x7b, 0xd4, 0xc2, 0x72, 0xe9, 0xac, 0x3f, 0x3b, 0xa6,
    0xff, 0x0b, 0x05, 0xa9, 0x3e, 0x59, 0xc7, 0x1f, 0xba, 0x77, 0xbc, 0xe9, 0x95, 0xf0, 0x46, 0x92,
    // e_3
    0x16, 0xde, 0xed, 0xaa, 0x68, 0x31, 0x24, 0xfe, 0x72, 0x60, 0x08, 0x51, 0x84, 0xd8, 0x8f, 0x7d,
    0x03, 0x6b, 0x86, 0xf5, 0x3b, 0xb5, 0xb7, 0xf1, 0xfc, 0x5e, 0x24, 0x88, 0x14, 0x78, 0x20, 0x65,
    0x41, 0x3e, 0x7d, 0x95, 0x8d, 0x17, 0x96, 0x01, 0x09, 0xea, 0x00, 0x6b, 0x2a, 0xfd, 0xeb, 0x5f,
    // e_4
    0x09, 0xc9, 0x2c, 0xf0, 0x2f, 0x3c, 0xd3, 0xd2, 0xf9, 0xd3, 0x4b, 0xc4, 0x4e, 0xee, 0x0d, 0xd5,
    0x03, 0x14, 0xed, 0x44, 0xca, 0x5d, 0x30, 0xce, 0x6a, 0x9e, 0xc0, 0x53, 0x9b, 0xe7, 0xa8, 0x6b,
    0x12, 0x1e, 0xdc, 0x61, 0x83, 0x9c, 0xcc, 0x90, 0x8c, 0x4b, 0xdd, 0xe2, 0x56, 0xcd, 0x60, 0x48,
    // e_5
    0x11, 0x10, 0x61, 0xf3, 0x98, 0xef, 0xc2, 0xa9, 0x7f, 0xf8, 0x25, 0xb0, 0x4d, 0x21, 0x08, 0x9e,
    0x24, 0xfd, 0x8b, 0x93, 0xa4, 0x7e, 0x41, 0xe6, 0x0e, 0xae, 0x7e, 0x9b, 0x2a, 0x38, 0xd5, 0x4f,
    0xa4, 0xde, 0xdc, 0xed, 0x08, 0x11, 0xc3, 0x4c, 0xe5, 0x28, 0x78, 0x1a, 0xb9, 0xe9, 0x29, 0xc7,
    // e_6
    0x01, 0xec, 0xfc, 0xf3, 0x1c, 0x86, 0x25, 0x7a, 0xb0, 0x0b, 0x47, 0x09, 0xc3, 0x3f, 0x1c, 0x9c,
    0x4e, 0x00, 0x76, 0x59, 0xdd, 0x5f, 0xfc, 0x4a, 0x73, 0x51, 0x92, 0x16, 0x7c, 0xe1, 0x97, 0x05,
    0x8c, 0xfb, 0x4c, 0x94, 0x22, 0x5e, 0x7f, 0x1b, 0x6c, 0x26, 0xad, 0x9b, 0xa6, 0x8f, 0x63, 0xbc,
    // e_7
    0x08, 0x89, 0x07, 0x26, 0x74, 0x3a, 0x1f, 0x94, 0xa8, 0x19, 0x3a, 0x16, 0x68, 0x00, 0xb7, 0x78,
    0x77, 0x44, 0xa8, 0xad, 0x8e, 0x2f, 0x93, 0x65, 0xdb, 0x76, 0x86, 0x3e, 0x89, 0x4b, 0x7a, 0x11,
    0xd8, 0x3f, 0x90, 0xd8, 0x73, 0x56, 0x7e, 0x9d, 0x64, 0x5c, 0xcf, 0x72, 0x5b, 0x32, 0xd2, 0x6f,
    // e_8
    0x0e, 0x61, 0xc7, 0x52, 0x41, 0x4c, 0xa5, 0xdf, 0xd2, 0x58, 0xe9, 0x60, 0x6b, 0xac, 0x08, 0xda,
    0xec, 0x29, 0xb3, 0xe2, 0xc5, 0x70, 0x62, 0x66, 0x95, 0x56, 0x95, 0x4f, 0xb2, 0x27, 0xd3, 0xf1,
    0x26, 0x0e, 0xed, 0xf2, 0x54, 0x46, 0xa0, 0x86, 0xb0, 0x84, 0x4b, 0xcd, 0x43, 0x64, 0x6c, 0x10,
    // e_9
    0x0f, 0xe6, 0x3f, 0x18, 0x5f, 0x56, 0xdd, 0x29, 0x15, 0x0f, 0xc4, 0x98, 0xbb, 0xee, 0xa7, 0x89,
    0x69, 0xe7, 0xe7, 0x83, 0x04, 0x36, 0x20, 0xdb, 0x33, 0xf7, 0x5a, 0x05, 0xa0, 0xa2, 0xce, 0x5c,
    0x44, 0x2b, 0xea, 0xff, 0x9d, 0xa1, 0x95, 0xff, 0x15, 0x16, 0x4c, 0x00, 0xab, 0x66, 0xbd, 0xde,
    // e_10
    0x10, 0x90, 0x03, 0x38, 0xa9, 0x2e, 0xd0, 0xb4, 0x7a, 0xf2, 0x11, 0x63, 0x6f, 0x7c, 0xfd, 0xec,
    0x71, 0x7b, 0x7e, 0xe4, 0x39, 0x00, 0xee, 0xe9, 0xb5, 0xfc, 0x24, 0xf0, 0x00, 0x0c, 0x58, 0x74,
    0xd4, 0x80, 0x13, 0x72, 0xdb, 0x47, 0x89, 0x87, 0x69, 0x1c, 0x56, 0x6a, 0x8c, 0x47, 0x49, 0x78,
    // e_11
    0x14, 0x54, 0x81, 0x4f, 0x30, 0x85, 0xf0, 0xe6, 0x60, 0x22, 0x47, 0x67, 0x1b, 0xc4, 0x08, 0xbb,
    0xce, 0x20, 0x07, 0x20, 0x15, 0x36, 0x81, 0x8c, 0x90, 0x1d, 0xbd, 0x4d, 0x20, 0x95, 0xdd, 0x86,
    0xc1, 0xec, 0x8b, 0x88, 0x8e, 0x59, 0x61, 0x1f, 0x60, 0xa3, 0x01, 0xaf, 0x77, 0x76, 0xbe, 0x3d,
];

fn fq12_pow_biguint(base: Fq12, exponent_be: &[u8]) -> Fq12 {
    let mut acc = Fq12::ONE;
    for &byte in exponent_be {
        for shift in (0_u8..8_u8).rev() {
            acc = acc.square();
            if ((byte >> shift) & 1_u8) == 1_u8 {
                acc = acc.mul(&base);
            }
        }
    }
    acc
}

fn serialize_halo2_fq12_cfrg(value: &Fq12) -> [u8; BLS12_381_TARGET_GROUP_BYTES] {
    let coeffs = [
        value.c0().c0().c0(),
        value.c0().c0().c1(),
        value.c0().c1().c0(),
        value.c0().c1().c1(),
        value.c0().c2().c0(),
        value.c0().c2().c1(),
        value.c1().c0().c0(),
        value.c1().c0().c1(),
        value.c1().c1().c0(),
        value.c1().c1().c1(),
        value.c1().c2().c0(),
        value.c1().c2().c1(),
    ];
    let mut out = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    for (index, coeff) in coeffs.into_iter().enumerate() {
        let start = index
            .checked_mul(BLS12_381_BASE_FIELD_BYTES)
            .expect("12 * 48 fits in usize");
        let end = start
            .checked_add(BLS12_381_BASE_FIELD_BYTES)
            .expect("end <= 576");
        out[start..end].copy_from_slice(&coeff.to_bytes());
    }
    out
}

fn exact_num_bigint_miller_gt_bytes(
    g1: &G1Affine,
    g2: &G2Affine,
) -> [u8; BLS12_381_TARGET_GROUP_BYTES] {
    let p = BigUint::from_bytes_be(&BLS12_381_BASE_MODULUS_BE);
    let r = BigUint::from_bytes_be(&BLS12_381_SCALAR_MODULUS_BE);
    let p12_minus_one = std::ops::Sub::sub(p.pow(12_u32), 1_u32);
    assert_eq!(std::ops::Rem::rem(&p12_minus_one, &r), BigUint::from(0_u32));
    let exact_exponent = std::ops::Div::div(p12_minus_one, r);
    let miller = multi_miller_loop(&[(g1, g2)]);
    let exact_gt = fq12_pow_biguint(miller, &exact_exponent.to_bytes_be());
    serialize_halo2_fq12_cfrg(&exact_gt)
}

/// Covers: CR-10, BRANCH-PAIRING-PRODUCT-EMPTY-TERMS, BRANCH-PAIRING-PRODUCT-EXCEEDS-MAXIMUM, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE, BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-FAILURE
/// Contract: pairing_product_is_one and encode_pairing_product enforce 1..=MAX_PAIRING_PRODUCT_PAIRS bounds, evaluate identity/cancelling/non-identity verdicts, and surface SecretWrapper refusals unchanged.
/// Arrange: Bls12_381Halo2CurvesPairing, empty and 33-pair slices, identity pairs, cancelling bilinear pair, single generator pair, and invalid 0B/>MAX/384B SecretFormDescriptors.
/// Act: invoke pairing_product_is_one and encode_pairing_product across empty, oversized, identity, cancelling, non-identity, and invalid-descriptor inputs.
/// Assert: arity bounds return EmptyPairingTerms and PairingTermsExceedMaximum, verdicts match true/false, and custody failures wrap SecretWrapperError unchanged via Error::source.
#[test]
fn pairing_product_verdicts_arity_bounds_and_custody_refusals_hold() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let gt_form = PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form();
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_id = capability.g2_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let over_pairs = MAX_PAIRING_PRODUCT_PAIRS
        .checked_add(1)
        .expect("33 fits in usize");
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
    let generator_pair = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen.clone()),
            g2: Some(g2_gen.clone()),
        },
    )];
    let identity_pairs = [
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_id),
                g2: Some(g2_gen.clone()),
            },
        ),
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_gen.clone()),
                g2: Some(g2_id),
            },
        ),
    ];
    let cancelling_pairs = [
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_gen),
                g2: Some(g2_gen.clone()),
            },
        ),
        build_pairing_term(
            &capability,
            PairingTermOverrides {
                g1: Some(g1_neg),
                g2: Some(g2_gen),
            },
        ),
    ];
    let over_max_secret = MAX_SECRET_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_SECRET_BYTE_LENGTH + 1 fits in usize");

    // Act
    let empty_check = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let empty_encode = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
            form_descriptor: Some(gt_form),
        }),
        build_pairing_product_payload(&[], PairingProductPayloadOverrides),
    );
    let exceed_check = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&oversized, PairingProductPayloadOverrides),
    );
    let exceed_encode = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
            form_descriptor: Some(gt_form),
        }),
        build_pairing_product_payload(&oversized, PairingProductPayloadOverrides),
    );
    let identity_verdict = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&identity_pairs, PairingProductPayloadOverrides),
    );
    let cancelling_verdict = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&cancelling_pairs, PairingProductPayloadOverrides),
    );
    let generator_verdict = capability.pairing_product_is_one(
        build_pairing_product_params(PairingProductParamsOverrides),
        build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
    );
    let zero_desc_err = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 0,
            }),
        }),
        build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
    );
    let over_max_desc_err = capability.encode_pairing_product(
        build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: over_max_secret,
            }),
        }),
        build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
    );
    let mismatch_desc_err = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: 384,
                }),
            }),
            build_pairing_product_payload(&generator_pair, PairingProductPayloadOverrides),
        )
        .expect_err("384B BN254 descriptor must be refused for 576B BLS12-381 GT");

    // Assert
    assert_eq!(empty_check, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(empty_encode, Err(PairingCapabilityError::EmptyPairingTerms));
    assert_eq!(
        exceed_check,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(
        exceed_encode,
        Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: over_pairs,
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        })
    );
    assert_eq!(identity_verdict, Ok(true));
    assert_eq!(cancelling_verdict, Ok(true));
    assert_eq!(generator_verdict, Ok(false));
    assert_eq!(
        zero_desc_err,
        Err(PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ZeroDeclaredByteLength,
        })
    );
    assert_eq!(
        over_max_desc_err,
        Err(PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max_secret,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        })
    );
    assert_eq!(
        mismatch_desc_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 384,
                actual_byte_length: BLS12_381_TARGET_GROUP_BYTES,
            },
        }
    );
    assert_eq!(
        mismatch_desc_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 384,
            actual_byte_length: BLS12_381_TARGET_GROUP_BYTES,
        })
    );
} // pairing_product_verdicts_arity_bounds_and_custody_refusals_hold

/// Covers: CR-10, E93, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// Contract: encode_pairing_product adapts halo2curves reduced final exponentiation by 3^{-1} mod r to match direct num-bigint (p^12 - 1) / r Miller-loop exponentiation and the published IRTF CFRG Appendix B BLS12_381 base-point GT vector bit-for-bit.
/// Arrange: Bls12_381Halo2CurvesPairing, base-point pair (G1_gen, G2_gen), scaled pair ([7]G1_gen, [19]G2_gen), and all-identity pair (O, G2_gen).
/// Act: evaluate encode_pairing_product on all three inputs and compare against exact_num_bigint_miller_gt_bytes and CFRG_BLS12_381_BASE_POINT_GT_BYTES.
/// Assert: base-point GT bytes match both num-bigint exact (p^12 - 1) / r and CFRG_BLS12_381_BASE_POINT_GT_BYTES in all 576 bytes, scaled pair matches e(G1, [133]G2), and identity pair encodes to 1_{GT} ([0..0, 1, 0..0]).
#[test]
fn encode_pairing_product_matches_exact_num_bigint_exponentiation_and_arkworks_cfrg_tower() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let gt_form = PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form();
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
    let seven =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(7) });
    let nineteen =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(19) });
    let prod_scalar = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&seven, &nineteen, ScalarBinaryPayloadOverrides),
    );
    let g1_seven = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &seven, GroupScalarMulPayloadOverrides),
    );
    let g2_nineteen = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &nineteen, GroupScalarMulPayloadOverrides),
    );
    let g2_prod = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &prod_scalar, GroupScalarMulPayloadOverrides),
    );
    let g1_affine_gen = G1Affine::generator();
    let g2_affine_gen = G2Affine::generator();
    let expected_num_bigint_gen = exact_num_bigint_miller_gt_bytes(&g1_affine_gen, &g2_affine_gen);
    let mut expected_identity_gt = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    expected_identity_gt[47] = 1;
    let generator_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen.clone()),
            g2: Some(g2_gen.clone()),
        },
    )];
    let scaled_lhs_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_seven),
            g2: Some(g2_nineteen),
        },
    )];
    let scaled_rhs_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_gen),
            g2: Some(g2_prod),
        },
    )];
    let identity_terms = [build_pairing_term(
        &capability,
        PairingTermOverrides {
            g1: Some(g1_id),
            g2: Some(g2_gen),
        },
    )];

    // Act
    let actual_gen = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(gt_form),
            }),
            build_pairing_product_payload(&generator_terms, PairingProductPayloadOverrides),
        )
        .expect("generator GT encodes");
    let actual_scaled_lhs = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(gt_form),
            }),
            build_pairing_product_payload(&scaled_lhs_terms, PairingProductPayloadOverrides),
        )
        .expect("scaled GT encodes");
    let actual_scaled_rhs = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(gt_form),
            }),
            build_pairing_product_payload(&scaled_rhs_terms, PairingProductPayloadOverrides),
        )
        .expect("product GT encodes");
    let actual_identity = capability
        .encode_pairing_product(
            build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                form_descriptor: Some(gt_form),
            }),
            build_pairing_product_payload(&identity_terms, PairingProductPayloadOverrides),
        )
        .expect("identity GT encodes");

    // Assert
    assert_eq!(expected_num_bigint_gen, CFRG_BLS12_381_BASE_POINT_GT_BYTES);
    assert_eq!(
        actual_gen.expose_secret_bytes(),
        &CFRG_BLS12_381_BASE_POINT_GT_BYTES
    );
    assert_eq!(actual_gen.expose_secret_bytes(), &expected_num_bigint_gen);
    assert_eq!(
        actual_scaled_lhs.expose_secret_bytes(),
        actual_scaled_rhs.expose_secret_bytes()
    );
    assert_eq!(actual_identity.expose_secret_bytes(), &expected_identity_gt);
} // encode_pairing_product_matches_exact_num_bigint_exponentiation_and_arkworks_cfrg_tower
