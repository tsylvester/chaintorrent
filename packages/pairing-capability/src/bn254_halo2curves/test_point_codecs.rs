//! Unit tests for `Bn254Halo2CurvesPairing` `EIP-196`/`EIP-197`/compressed point codecs, `G2` prime-subgroup enforcement, and identity policy.

#![allow(clippy::expect_used)]

use std::ops::{Add, Mul, Neg};

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use halo2curves::bn256::{Fq, Fq2};
use halo2curves::ff::Field;

use crate::pairing_trait::{
    BN254_BASE_FIELD_BYTES, BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES,
    CheckSubgroupParamsOverrides, CheckSubgroupSuccessReturn, DecodePointParamsOverrides,
    EncodePointParamsOverrides, EncodedPointPayloadOverrides, IPairingCapability,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SourceGroupEncodingFormat, build_check_subgroup_params, build_decode_point_params,
    build_encode_point_params, build_encoded_point_payload, build_group_constant_params,
    build_group_constant_payload, build_group_inspect_payload, build_group_unary_params,
    build_group_unary_payload,
};

use super::{Bn254Halo2CurvesPairingConstructorParamsOverrides, build_bn254_halo2curves_pairing};

const EIP197_G2_GEN_X_C1_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25,
    0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2,
];

const EIP197_G2_GEN_X_C0_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79,
    0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46, 0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed,
];

const EIP197_G2_GEN_Y_C1_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c, 0x33, 0x95,
    0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97, 0x5b,
];

const EIP197_G2_GEN_Y_C0_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f,
    0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa,
];

pub(super) struct G2OutsidePrimeSubgroupFixtures {
    pub(super) evm: [u8; BN254_G2_EVM_BYTES],
    pub(super) compressed: [u8; BN254_G2_COMPRESSED_BYTES],
}

/// Deterministically constructs an on-twist `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` cofactor-coset `G2` fixture (`[r]P != O`) in both `EvmPrecompile` (`128`B) and `Compressed` (`64`B) wire layouts.
pub(super) fn deterministic_g2_outside_prime_subgroup_encodings() -> G2OutsidePrimeSubgroupFixtures
{
    let u_plus_nine = Fq2::new(Fq::from(9_u64), Fq::ONE);
    let inv_u_plus_nine =
        Option::<Fq2>::from(u_plus_nine.invert()).expect("u + 9 is invertible in Fp2");
    let b_twist = Mul::mul(Fq2::new(Fq::from(3_u64), Fq::ZERO), inv_u_plus_nine);

    for candidate_c0 in 1_u64..64_u64 {
        let x = Fq2::new(Fq::from(candidate_c0), Fq::ONE);
        let rhs = Add::add(Mul::mul(x.square(), x), b_twist);
        if let Some(y) = Option::<Fq2>::from(rhs.sqrt()) {
            let mut x_c1_be = x.c1().to_bytes();
            x_c1_be.reverse();
            let mut x_c0_be = x.c0().to_bytes();
            x_c0_be.reverse();
            let mut y_c1_be = y.c1().to_bytes();
            y_c1_be.reverse();
            let mut y_c0_be = y.c0().to_bytes();
            y_c0_be.reverse();

            let neg_y = Neg::neg(y);
            let mut neg_y_c1_be = neg_y.c1().to_bytes();
            neg_y_c1_be.reverse();
            let mut neg_y_c0_be = neg_y.c0().to_bytes();
            neg_y_c0_be.reverse();
            let y_is_lex_positive = if *y.c1() == Fq::ZERO {
                y_c0_be > neg_y_c0_be
            } else {
                y_c1_be > neg_y_c1_be
            };

            let mut evm = [0_u8; BN254_G2_EVM_BYTES];
            evm[..32].copy_from_slice(&x_c1_be);
            evm[32..64].copy_from_slice(&x_c0_be);
            evm[64..96].copy_from_slice(&y_c1_be);
            evm[96..128].copy_from_slice(&y_c0_be);

            let mut compressed = [0_u8; BN254_G2_COMPRESSED_BYTES];
            compressed[..32].copy_from_slice(&x_c1_be);
            compressed[32..64].copy_from_slice(&x_c0_be);
            if y_is_lex_positive {
                compressed[0] |= 0x40;
            }
            return G2OutsidePrimeSubgroupFixtures { evm, compressed };
        }
    }
    unreachable!("small Fp2 sweep finds a quadratic residue on E'(Fp2)")
}

/// Covers: CR-10, E93, BRANCH-CHECK-SUBGROUP-G2-OUTSIDE-PRIME-SUBGROUP, BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP, BRANCH-DECODE-G2-OUTSIDE-PRIME-SUBGROUP-REFUSED, BRANCH-DECODE-POINT-IDENTITY-DISALLOWED, BRANCH-DECODE-POINT-VALID, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED
/// Contract: EIP-196/EIP-197 EvmPrecompile and Compressed point codecs match exact generator/identity wire layouts, enforce IdentityPointPolicy, and classify/reject G2 cofactor-coset points outside the prime subgroup.
/// Arrange: G1/G2 identities, generators, and negated generators plus deterministic on-twist cofactor-coset G2 samples in EvmPrecompile and Compressed formats.
/// Act: serialize points via encode_g1/encode_g2, check subgroup membership via check_g1_subgroup/check_g2_subgroup, and decode via decode_g1/decode_g2 under Allow and Reject identity policies.
/// Assert: G1/G2 generator EvmPrecompile encodings match exact EIP-196 (1, 2) and EIP-197 imaginary-first bytes, Compressed sign bits round-trip +G and -G, identity is refused under Reject and admitted under Allow, and cofactor-coset G2 points yield in_prime_subgroup == false and PointOutsidePrimeSubgroup.
#[test]
fn point_codecs_match_eip196_eip197_layouts_and_enforce_g2_prime_subgroup_and_identity_policy() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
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
    let coset_g2 = deterministic_g2_outside_prime_subgroup_encodings();
    let coset_g2_evm = coset_g2.evm;
    let coset_g2_comp = coset_g2.compressed;

    let mut expected_g1_evm = [0_u8; BN254_G1_EVM_BYTES];
    expected_g1_evm[31] = 0x01;
    expected_g1_evm[63] = 0x02;
    let mut expected_g2_evm = [0_u8; BN254_G2_EVM_BYTES];
    expected_g2_evm[..32].copy_from_slice(&EIP197_G2_GEN_X_C1_BE);
    expected_g2_evm[32..64].copy_from_slice(&EIP197_G2_GEN_X_C0_BE);
    expected_g2_evm[64..96].copy_from_slice(&EIP197_G2_GEN_Y_C1_BE);
    expected_g2_evm[96..128].copy_from_slice(&EIP197_G2_GEN_Y_C0_BE);

    // Act
    let g1_gen_evm = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
        build_group_inspect_payload(&g1_gen, Default::default()),
    );
    let g2_gen_evm = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
        build_group_inspect_payload(&g2_gen, Default::default()),
    );
    let g1_id_evm = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
        build_group_inspect_payload(&g1_id, Default::default()),
    );
    let g1_id_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
        build_group_inspect_payload(&g1_id, Default::default()),
    );
    let g2_id_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
        build_group_inspect_payload(&g2_id, Default::default()),
    );
    let g1_neg_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
        build_group_inspect_payload(&g1_neg, Default::default()),
    );
    let g2_neg_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
        build_group_inspect_payload(&g2_neg, Default::default()),
    );
    let coset_check_evm = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_g2_evm),
        }),
    );
    let coset_check_comp = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_g2_comp),
        }),
    );
    let coset_decode_evm = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(evm),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_g2_evm),
        }),
    );
    let coset_decode_comp = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_g2_comp),
        }),
    );

    // Assert
    assert_eq!(g1_gen_evm.bytes.len(), 2 * EVM_ABI_WORD_BYTES);
    assert_eq!(g2_gen_evm.bytes.len(), 4 * EVM_ABI_WORD_BYTES);
    assert_eq!(g1_gen_evm.bytes.as_slice(), expected_g1_evm.as_slice());
    assert_eq!(g2_gen_evm.bytes.as_slice(), expected_g2_evm.as_slice());
    assert_eq!(g1_id_evm.bytes, vec![0_u8; BN254_G1_EVM_BYTES]);
    assert_eq!(g1_id_comp.bytes[0], 0x80);
    assert!(g1_id_comp.bytes[1..].iter().all(|&b| b == 0));
    assert_eq!(g2_id_comp.bytes[0], 0x80);
    assert!(g2_id_comp.bytes[1..].iter().all(|&b| b == 0));
    assert_eq!(g1_neg_comp.bytes[0] & 0x40, 0x40);
    assert_eq!(g2_neg_comp.bytes[0] & 0x40, 0x40);
    assert_eq!(
        capability.check_g1_subgroup(
            build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_gen_evm.bytes),
            }),
        ),
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: true,
        })
    );
    assert_eq!(
        capability.check_g2_subgroup(
            build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g2_gen_evm.bytes),
            }),
        ),
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: true,
        })
    );
    assert_eq!(
        coset_check_evm,
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        })
    );
    assert_eq!(
        coset_check_comp,
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        })
    );
    assert_eq!(
        coset_decode_evm,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        coset_decode_comp,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        capability.decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_id_comp.bytes),
            }),
        ),
        Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        capability.decode_g2(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g2_id_comp.bytes),
            }),
        ),
        Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        capability.decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                identity_policy: Some(IdentityPointPolicy::Allow),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_id_comp.bytes),
            }),
        ),
        Ok(g1_id)
    );
    assert_eq!(
        capability.decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_neg_comp.bytes),
            }),
        ),
        Ok(g1_neg)
    );
    assert_eq!(
        capability.decode_g2(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g2_neg_comp.bytes),
            }),
        ),
        Ok(g2_neg)
    );
} // point_codecs_match_eip196_eip197_layouts_and_enforce_g2_prime_subgroup_and_identity_policy
