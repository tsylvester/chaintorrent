//! Unit tests proving `G1`/`G2` `EIP-2537` and CFRG wire codecs, malformed-point error classification, subgroup verification, and `IdentityPointPolicy` for [`super`].

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use crate::pairing_trait::{
    BLS12_381_EVM_PADDED_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES,
    BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES, CheckSubgroupParamsOverrides,
    CheckSubgroupSuccessReturn, DecodePointParamsOverrides, EncodePointParamsOverrides,
    EncodedPointPayloadOverrides, GroupConstantParamsOverrides, GroupConstantPayloadOverrides,
    GroupInspectPayloadOverrides, GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides,
    IPairingCapability, IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SourceGroupEncodingFormat, build_check_subgroup_params,
    build_decode_point_params, build_encode_point_params, build_encoded_point_payload,
    build_group_constant_params, build_group_constant_payload, build_group_inspect_payload,
    build_group_unary_params, build_group_unary_payload,
};

use super::test_groups_and_codecs::{
    BLS12_381_BASE_MODULUS_BE, g1_outside_subgroup_compressed_bytes, g1_outside_subgroup_evm_bytes,
    g2_outside_subgroup_compressed_bytes, g2_outside_subgroup_evm_bytes,
};
use super::{
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, build_bls12_381_halo2curves_pairing,
};

struct PointRefusalCase<'a> {
    label: &'static str,
    group: PairingGroupIdentifier,
    format: SourceGroupEncodingFormat,
    bytes: &'a [u8],
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-POINT-INVALID-BYTE-LENGTH, BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING, BRANCH-POINT-COORDINATE-OUT-OF-FIELD, BRANCH-POINT-NOT-ON-CURVE-OR-TWIST
/// Contract: G1 and G2 subgroup checks and point decoders classify wrong lengths, dirty EVM padding or malformed CFRG flags, >= p coordinates, and off-curve/off-twist coordinates in exact order.
/// Arrange: table of malformed G1 and G2 EvmPrecompile and Compressed wire slices spanning all four failure classes.
/// Act: invoke check_g1_subgroup/decode_g1 or check_g2_subgroup/decode_g2 on every table entry.
/// Assert: both check_*_subgroup and decode_* return the exact expected PairingCapabilityError variant on every row.
#[test]
fn point_codecs_and_subgroup_checks_classify_length_framing_field_and_locus_refusals() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let curve = PairingCurveIdentifier::Bls12_381;
    let short_47 = [0_u8; 47];
    let short_127 = [0_u8; 127];
    let short_95 = [0_u8; 95];
    let short_255 = [0_u8; 255];

    let mut g1_dirty_y_pad = [0_u8; BLS12_381_G1_EVM_BYTES];
    g1_dirty_y_pad[BLS12_381_EVM_PADDED_FIELD_BYTES] = 1;
    let mut g2_dirty_yc1_pad = [0_u8; BLS12_381_G2_EVM_BYTES];
    g2_dirty_yc1_pad[192] = 0x80;
    let g1_uncompressed_flag = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    let mut g1_infinity_with_sign = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    g1_infinity_with_sign[0] = 0xe0;
    let mut g1_infinity_dirty_tail = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    g1_infinity_dirty_tail[0] = 0xc0;
    g1_infinity_dirty_tail[47] = 1;
    let mut g2_xc0_top_bits_dirty = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    g2_xc0_top_bits_dirty[0] = 0x80;
    g2_xc0_top_bits_dirty[48] = 0x20;

    let mut g1_evm_y_eq_p = [0_u8; BLS12_381_G1_EVM_BYTES];
    g1_evm_y_eq_p[80..128].copy_from_slice(&BLS12_381_BASE_MODULUS_BE);
    let mut g2_evm_yc1_eq_p = [0_u8; BLS12_381_G2_EVM_BYTES];
    g2_evm_yc1_eq_p[208..256].copy_from_slice(&BLS12_381_BASE_MODULUS_BE);
    let mut g1_comp_x_eq_p = BLS12_381_BASE_MODULUS_BE;
    g1_comp_x_eq_p[0] |= 0x80;
    let mut g2_comp_xc0_eq_p = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    g2_comp_xc0_eq_p[0] = 0x80;
    g2_comp_xc0_eq_p[48..96].copy_from_slice(&BLS12_381_BASE_MODULUS_BE);

    let mut g1_evm_off_curve = [0_u8; BLS12_381_G1_EVM_BYTES];
    g1_evm_off_curve[63] = 1;
    g1_evm_off_curve[127] = 1;
    let mut g1_comp_off_curve = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    g1_comp_off_curve[0] = 0x80;
    g1_comp_off_curve[47] = 1;
    let mut g2_evm_off_twist = [0_u8; BLS12_381_G2_EVM_BYTES];
    g2_evm_off_twist[63] = 1;
    g2_evm_off_twist[191] = 1;
    let mut g2_comp_off_twist = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    g2_comp_off_twist[0] = 0x80;
    g2_comp_off_twist[95] = 1;

    let cases = [
        PointRefusalCase {
            label: "g1_comp_wrong_len",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &short_47,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::Compressed,
                expected_bytes: BLS12_381_G1_COMPRESSED_BYTES,
                actual_bytes: 47,
            },
        },
        PointRefusalCase {
            label: "g1_evm_wrong_len",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &short_127,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::EvmPrecompile,
                expected_bytes: BLS12_381_G1_EVM_BYTES,
                actual_bytes: 127,
            },
        },
        PointRefusalCase {
            label: "g2_comp_wrong_len",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &short_95,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G2,
                format: SourceGroupEncodingFormat::Compressed,
                expected_bytes: BLS12_381_G2_COMPRESSED_BYTES,
                actual_bytes: 95,
            },
        },
        PointRefusalCase {
            label: "g2_evm_wrong_len",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &short_255,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G2,
                format: SourceGroupEncodingFormat::EvmPrecompile,
                expected_bytes: BLS12_381_G2_EVM_BYTES,
                actual_bytes: 255,
            },
        },
        PointRefusalCase {
            label: "g1_evm_dirty_padding",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g1_dirty_y_pad,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
        },
        PointRefusalCase {
            label: "g2_evm_dirty_padding",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g2_dirty_yc1_pad,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
        },
        PointRefusalCase {
            label: "g1_comp_missing_compression_bit",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g1_uncompressed_flag,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::Compressed,
            },
        },
        PointRefusalCase {
            label: "g1_comp_infinity_with_sign_bit",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g1_infinity_with_sign,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::Compressed,
            },
        },
        PointRefusalCase {
            label: "g1_comp_infinity_dirty_tail",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g1_infinity_dirty_tail,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: SourceGroupEncodingFormat::Compressed,
            },
        },
        PointRefusalCase {
            label: "g2_comp_xc0_top_bits_dirty",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g2_xc0_top_bits_dirty,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: SourceGroupEncodingFormat::Compressed,
            },
        },
        PointRefusalCase {
            label: "g1_evm_y_equals_p",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g1_evm_y_eq_p,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalCase {
            label: "g2_evm_yc1_equals_p",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g2_evm_yc1_eq_p,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalCase {
            label: "g1_comp_x_equals_p",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g1_comp_x_eq_p,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalCase {
            label: "g2_comp_xc0_equals_p",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g2_comp_xc0_eq_p,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalCase {
            label: "g1_evm_off_curve",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g1_evm_off_curve,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalCase {
            label: "g1_comp_off_curve",
            group: PairingGroupIdentifier::G1,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g1_comp_off_curve,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalCase {
            label: "g2_evm_off_twist",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            bytes: &g2_evm_off_twist,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalCase {
            label: "g2_comp_off_twist",
            group: PairingGroupIdentifier::G2,
            format: SourceGroupEncodingFormat::Compressed,
            bytes: &g2_comp_off_twist,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
    ];

    // Act & Assert
    for case in cases {
        let check_params = build_check_subgroup_params(CheckSubgroupParamsOverrides {
            format: Some(case.format),
        });
        let decode_params = build_decode_point_params(DecodePointParamsOverrides {
            format: Some(case.format),
            identity_policy: Some(IdentityPointPolicy::Allow),
        });
        let payload = build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(case.bytes),
        });

        // Act
        let (check_err, decode_err) = match case.group {
            PairingGroupIdentifier::G1 => (
                capability.check_g1_subgroup(check_params, payload),
                capability
                    .decode_g1(decode_params, payload)
                    .map(|_| CheckSubgroupSuccessReturn {
                        in_prime_subgroup: true,
                    }),
            ),
            PairingGroupIdentifier::G2 => (
                capability.check_g2_subgroup(check_params, payload),
                capability
                    .decode_g2(decode_params, payload)
                    .map(|_| CheckSubgroupSuccessReturn {
                        in_prime_subgroup: true,
                    }),
            ),
        };

        // Assert
        assert_eq!(check_err, Err(case.expected_error), "{}", case.label);
        assert_eq!(decode_err, Err(case.expected_error), "{}", case.label);
    }
} // point_codecs_and_subgroup_checks_classify_length_framing_field_and_locus_refusals

/// Covers: CR-10, BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP, BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP, BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP, BRANCH-DECODE-POINT-IDENTITY-DISALLOWED, BRANCH-DECODE-POINT-VALID, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED
/// Contract: point codecs and subgroup checks classify cofactor-coset points as outside G1/G2, enforce IdentityPointPolicy, and serialize exact EIP-2537 real-first and CFRG imaginary-first wire layouts.
/// Arrange: G1/G2 identities, generators, and negated generators, plus G1 cofactor point (0, 2) and G2 cofactor point (-1, 2 + u) in EvmPrecompile and Compressed formats.
/// Act: check subgroup membership, decode cofactor and identity points under Allow/Reject, and serialize generators and negated generators in both formats.
/// Assert: cofactor points yield in_prime_subgroup == false and PointOutsidePrimeSubgroup, identity obeys IdentityPointPolicy, and generator bytes match published CFRG/EIP-2537 prefixes and word alignment.
#[test]
fn subgroup_checks_identity_policy_and_eip_2537_cfrg_wire_layouts_match_published_conventions() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let curve = PairingCurveIdentifier::Bls12_381;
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
    let g1_coset_evm = g1_outside_subgroup_evm_bytes();
    let g1_coset_comp = g1_outside_subgroup_compressed_bytes();
    let g2_coset_evm = g2_outside_subgroup_evm_bytes();
    let g2_coset_comp = g2_outside_subgroup_compressed_bytes();

    // Act
    let g1_coset_check = capability.check_g1_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&g1_coset_comp),
        }),
    );
    let g1_coset_decode = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&g1_coset_evm),
        }),
    );
    let g2_coset_check = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&g2_coset_comp),
        }),
    );
    let g2_coset_decode = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&g2_coset_evm),
        }),
    );
    let g1_gen_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_neg_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_gen_evm = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_gen_comp = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_neg_comp = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g2_neg, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_id_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_id_evm = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            }),
            build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
        )
        .bytes;

    // Assert
    assert_eq!(
        g1_coset_check,
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        })
    );
    assert_eq!(
        g1_coset_decode,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        g2_coset_check,
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        })
    );
    assert_eq!(
        g2_coset_decode,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        capability.check_g1_subgroup(
            build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_gen_comp),
            }),
        ),
        Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: true,
        })
    );
    assert_eq!(
        capability.decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_id_comp),
            }),
        ),
        Err(PairingCapabilityError::IdentityPointDisallowed {
            curve,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        capability.decode_g2(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::EvmPrecompile),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g2_id_evm),
            }),
        ),
        Err(PairingCapabilityError::IdentityPointDisallowed {
            curve,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        capability.decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
                identity_policy: Some(IdentityPointPolicy::Allow),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g1_id_comp),
            }),
        ),
        Ok(g1_id)
    );
    assert_eq!(
        capability.decode_g2(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&g2_neg_comp),
            }),
        ),
        Ok(g2_neg)
    );
    assert_eq!(g2_gen_evm.len().checked_rem(EVM_ABI_WORD_BYTES), Some(0));
    assert_eq!(&g1_gen_comp[..4], &[0x97, 0xf1, 0xd3, 0xa7]);
    assert_eq!(&g1_neg_comp[..4], &[0xb7, 0xf1, 0xd3, 0xa7]);
    assert_eq!(&g2_gen_evm[16..20], &[0x02, 0x4a, 0xa2, 0xb2]);
    assert_eq!(&g2_gen_evm[80..84], &[0x13, 0xe0, 0x2b, 0x60]);
    assert_eq!(&g2_gen_comp[..4], &[0x93, 0xe0, 0x2b, 0x60]);
    assert_eq!(&g2_gen_comp[48..52], &[0x02, 0x4a, 0xa2, 0xb2]);
    assert_eq!(&g2_neg_comp[..4], &[0xb3, 0xe0, 0x2b, 0x60]);
} // subgroup_checks_identity_policy_and_eip_2537_cfrg_wire_layouts_match_published_conventions
