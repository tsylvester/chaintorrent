//! Unit tests proving `BLS12-381` point-codec wire-length, framing/flag, out-of-field coordinate, and curve/twist locus refusal branches for [`super`].

use crate::pairing_trait::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES,
    BLS12_381_G2_EVM_BYTES, CheckSubgroupParams, CheckSubgroupParamsOverrides, DecodePointParams,
    DecodePointParamsOverrides, EncodePointParamsOverrides, EncodedPointPayload,
    EncodedPointPayloadOverrides, GroupConstantParamsOverrides, GroupConstantPayloadOverrides,
    GroupInspectPayloadOverrides, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, SourceGroupEncodingFormat,
    build_check_subgroup_params, build_decode_point_params, build_encode_point_params,
    build_encoded_point_payload, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, build_bls12_381_arkworks_capability,
};
use super::test_groups_and_codecs::BLS12_381_BASE_MODULUS_P_BE;

struct PointRefusalRow<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    group: PairingGroupIdentifier,
    check_params: CheckSubgroupParams,
    decode_params: DecodePointParams,
    payload: EncodedPointPayload<'a>,
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-POINT-INVALID-BYTE-LENGTH, BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING, BRANCH-POINT-COORDINATE-OUT-OF-FIELD, BRANCH-POINT-NOT-ON-CURVE-OR-TWIST
/// Contract: check_g1_subgroup, check_g2_subgroup, decode_g1, and decode_g2 refuse wrong lengths, dirty EIP-2537 padding or malformed CFRG flags, >= p coordinates, and off-curve/off-twist coordinates.
/// Arrange: Bls12_381ArkworksCapability and a table of wrong-length, dirty-padding, bad-flag, >= p coordinate, and off-curve/off-twist G1 and G2 inputs across EvmPrecompile and Compressed formats.
/// Act: invoke both check_g*_subgroup and decode_g* on every staged refusal row.
/// Assert: both check_g*_subgroup and decode_g* return Err equal to the exact expected whole PairingCapabilityError on every row.
#[test]
fn point_codecs_and_subgroup_checks_refuse_malformed_out_of_field_and_off_curve_encodings() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let mut dirty_g1_evm = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    dirty_g1_evm[15] = 0x01;
    let mut dirty_g2_evm = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    dirty_g2_evm[192] = 0x01;
    let bad_g1_uncompressed_flag = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    let mut bad_g1_infinity_sign = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    bad_g1_infinity_sign[0] = 0xe0;
    let mut bad_g1_infinity_trailing = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    bad_g1_infinity_trailing[0] = 0xc0;
    bad_g1_infinity_trailing[47] = 0x01;
    let mut bad_g2_byte48_flags = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    bad_g2_byte48_flags[0] = 0x80;
    bad_g2_byte48_flags[48] = 0x20;
    let mut oof_g1_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    oof_g1_evm[16..64].copy_from_slice(&BLS12_381_BASE_MODULUS_P_BE);
    let mut oof_g2_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    oof_g2_evm[80..128].copy_from_slice(&BLS12_381_BASE_MODULUS_P_BE);
    let mut oof_g1_comp = BLS12_381_BASE_MODULUS_P_BE;
    oof_g1_comp[0] |= 0x80;
    let mut oof_g2_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    oof_g2_comp[0] = 0x80;
    oof_g2_comp[48..96].copy_from_slice(&BLS12_381_BASE_MODULUS_P_BE);
    let mut off_curve_g1_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    off_curve_g1_evm[63] = 1;
    off_curve_g1_evm[127] = 1;
    let mut off_twist_g2_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    off_twist_g2_evm[63] = 1;
    off_twist_g2_evm[191] = 1;
    let mut off_curve_g1_comp = BLS12_381_BASE_MODULUS_P_BE;
    off_curve_g1_comp[47] = 0xa9;
    off_curve_g1_comp[0] |= 0x80;
    let mut off_twist_g2_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    off_twist_g2_comp[0] = 0x80;
    let short_g1_evm = [0_u8; 127];
    let short_g2_comp = [0_u8; 95];
    let curve = PairingCurveIdentifier::Bls12_381;
    let rows = [
        PointRefusalRow {
            case_name: "g1_evm_wrong_length_127",
            branch_tag: "BRANCH-POINT-INVALID-BYTE-LENGTH",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&short_g1_evm),
            }),
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G1,
                format: evm,
                expected_bytes: BLS12_381_G1_EVM_BYTES,
                actual_bytes: 127,
            },
        },
        PointRefusalRow {
            case_name: "g2_compressed_wrong_length_95",
            branch_tag: "BRANCH-POINT-INVALID-BYTE-LENGTH",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&short_g2_comp),
            }),
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
                expected_bytes: BLS12_381_G2_COMPRESSED_BYTES,
                actual_bytes: 95,
            },
        },
        PointRefusalRow {
            case_name: "g1_evm_dirty_padding",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&dirty_g1_evm),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: evm,
            },
        },
        PointRefusalRow {
            case_name: "g2_evm_dirty_padding",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&dirty_g2_evm),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: evm,
            },
        },
        PointRefusalRow {
            case_name: "g1_compressed_missing_0x80_flag",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&bad_g1_uncompressed_flag),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            },
        },
        PointRefusalRow {
            case_name: "g1_compressed_infinity_with_sign_bit",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&bad_g1_infinity_sign),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            },
        },
        PointRefusalRow {
            case_name: "g1_compressed_infinity_with_nonzero_tail",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&bad_g1_infinity_trailing),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            },
        },
        PointRefusalRow {
            case_name: "g2_compressed_byte48_top_bits_nonzero",
            branch_tag: "BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&bad_g2_byte48_flags),
            }),
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
            },
        },
        PointRefusalRow {
            case_name: "g1_evm_coordinate_equals_p",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&oof_g1_evm),
            }),
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalRow {
            case_name: "g2_evm_coordinate_equals_p",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&oof_g2_evm),
            }),
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalRow {
            case_name: "g1_compressed_coordinate_equals_p",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&oof_g1_comp),
            }),
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalRow {
            case_name: "g2_compressed_x_c0_equals_p",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&oof_g2_comp),
            }),
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalRow {
            case_name: "g1_evm_off_curve_1_1",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&off_curve_g1_evm),
            }),
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalRow {
            case_name: "g2_evm_off_twist_1_0_1_0",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(evm),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(evm),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&off_twist_g2_evm),
            }),
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        PointRefusalRow {
            case_name: "g1_compressed_x_p_minus_2_nonresidue",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            group: PairingGroupIdentifier::G1,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&off_curve_g1_comp),
            }),
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        PointRefusalRow {
            case_name: "g2_compressed_x_zero_nonresidue_4_u_plus_1",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            group: PairingGroupIdentifier::G2,
            check_params: build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(comp),
            }),
            decode_params: build_decode_point_params(DecodePointParamsOverrides {
                format: Some(comp),
                ..Default::default()
            }),
            payload: build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(&off_twist_g2_comp),
            }),
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
    ];

    // Act
    let outcomes: Vec<_> = rows
        .iter()
        .map(|row| match row.group {
            PairingGroupIdentifier::G1 => (
                capability.check_g1_subgroup(row.check_params, row.payload),
                capability.decode_g1(row.decode_params, row.payload).err(),
            ),
            PairingGroupIdentifier::G2 => (
                capability.check_g2_subgroup(row.check_params, row.payload),
                capability.decode_g2(row.decode_params, row.payload).err(),
            ),
        })
        .collect();

    // Assert
    for (row, (check_outcome, decode_err)) in rows.into_iter().zip(outcomes) {
        assert_eq!(
            check_outcome,
            Err(row.expected_error),
            "{} check_subgroup ({})",
            row.case_name,
            row.branch_tag
        );
        assert_eq!(
            decode_err,
            Some(row.expected_error),
            "{} decode ({})",
            row.case_name,
            row.branch_tag
        );
    }
} // point_codecs_and_subgroup_checks_refuse_malformed_out_of_field_and_off_curve_encodings
