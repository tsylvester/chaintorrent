//! Unit tests for `Bn254Halo2CurvesPairing` `G1`/`G2` wire-length, compressed-flag, base-field bound, and curve/twist locus refusals.

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    BN254_BASE_FIELD_BYTES, BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES,
    BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, CheckSubgroupParamsOverrides,
    DecodePointParamsOverrides, EncodedPointPayloadOverrides, IPairingCapability,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SourceGroupEncodingFormat, build_check_subgroup_params, build_decode_point_params,
    build_encoded_point_payload,
};

use super::{Bn254Halo2CurvesPairingConstructorParamsOverrides, build_bn254_halo2curves_pairing};

const BN254_FIELD_MODULUS_P_BE: [u8; BN254_BASE_FIELD_BYTES] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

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

/// Covers: CR-10, E93, BRANCH-POINT-INVALID-BYTE-LENGTH, BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS, BRANCH-POINT-COORDINATE-OUT-OF-FIELD, BRANCH-POINT-NOT-ON-CURVE-OR-TWIST
/// Contract: point subgroup checks and decoders reject wrong wire lengths, dirty compressed infinity flags, base-field coordinates >= p, and off-curve/off-twist coordinates.
/// Arrange: wrong-length slices, compressed infinity slices with 0x40 or trailing nonzero bytes, >= p coordinates in EvmPrecompile and Compressed G1/G2, and non-residue/off-locus G1/G2 encodings.
/// Act: invoke check_g1_subgroup, check_g2_subgroup, decode_g1, and decode_g2 across each malformed sample.
/// Assert: each call returns the exact InvalidPointByteLength, MalformedPointEncodingFlags, CoordinateOutOfField, or PointNotOnCurve variant.
#[test]
fn point_codecs_and_subgroup_checks_reject_invalid_lengths_flags_field_bounds_and_off_locus_points()
{
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let short_g1 = [0_u8; 31];
    let long_g2 = [0_u8; 129];
    let mut dirty_g1_sign_inf = [0_u8; BN254_G1_COMPRESSED_BYTES];
    dirty_g1_sign_inf[0] = 0xc0;
    let mut dirty_g2_tail_inf = [0_u8; BN254_G2_COMPRESSED_BYTES];
    dirty_g2_tail_inf[0] = 0x80;
    dirty_g2_tail_inf[63] = 0x01;

    let mut oof_g1_evm = [0_u8; BN254_G1_EVM_BYTES];
    oof_g1_evm[..32].copy_from_slice(&BN254_FIELD_MODULUS_P_BE);
    let mut oof_g1_comp = BN254_FIELD_MODULUS_P_BE;
    oof_g1_comp[0] |= 0x40;
    let mut oof_g2_evm = [0_u8; BN254_G2_EVM_BYTES];
    oof_g2_evm[32..64].copy_from_slice(&BN254_FIELD_MODULUS_P_BE);
    let mut oof_g2_comp_x_c0 = [0_u8; BN254_G2_COMPRESSED_BYTES];
    oof_g2_comp_x_c0[32] = 0x40;

    let mut off_curve_g1_evm = [0_u8; BN254_G1_EVM_BYTES];
    off_curve_g1_evm[31] = 0x01;
    off_curve_g1_evm[63] = 0x03;
    let mut off_curve_g1_comp = [0_u8; BN254_G1_COMPRESSED_BYTES];
    off_curve_g1_comp[31] = 0x04;
    let mut off_twist_g2_evm = [0_u8; BN254_G2_EVM_BYTES];
    off_twist_g2_evm[..32].copy_from_slice(&EIP197_G2_GEN_X_C1_BE);
    off_twist_g2_evm[32..64].copy_from_slice(&EIP197_G2_GEN_X_C0_BE);
    off_twist_g2_evm[64..96].copy_from_slice(&EIP197_G2_GEN_Y_C1_BE);
    off_twist_g2_evm[96..128].copy_from_slice(&EIP197_G2_GEN_Y_C0_BE);
    off_twist_g2_evm[127] ^= 0x01;
    let mut off_twist_g2_comp = [0_u8; BN254_G2_COMPRESSED_BYTES];
    off_twist_g2_comp[63] = 0x03;

    // Act
    let len_g1_err = capability.check_g1_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&short_g1),
        }),
    );
    let len_g2_err = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&long_g2),
        }),
    );
    let flag_g1_err = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&dirty_g1_sign_inf),
        }),
    );
    let flag_g2_err = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&dirty_g2_tail_inf),
        }),
    );
    let oof_g1_evm_err = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(evm),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&oof_g1_evm),
        }),
    );
    let oof_g1_comp_err = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&oof_g1_comp),
        }),
    );
    let oof_g2_evm_err = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(evm),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&oof_g2_evm),
        }),
    );
    let oof_g2_comp_err = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&oof_g2_comp_x_c0),
        }),
    );
    let locus_g1_evm_err = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(evm),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&off_curve_g1_evm),
        }),
    );
    let locus_g1_comp_err = capability.decode_g1(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&off_curve_g1_comp),
        }),
    );
    let locus_g2_evm_err = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(evm),
            identity_policy: Some(IdentityPointPolicy::Allow),
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&off_twist_g2_evm),
        }),
    );
    let locus_g2_comp_err = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&off_twist_g2_comp),
        }),
    );

    // Assert
    assert_eq!(
        len_g1_err,
        Err(PairingCapabilityError::InvalidPointByteLength {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
            format: comp,
            expected_bytes: BN254_G1_COMPRESSED_BYTES,
            actual_bytes: 31,
        })
    );
    assert_eq!(
        len_g2_err,
        Err(PairingCapabilityError::InvalidPointByteLength {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
            format: evm,
            expected_bytes: BN254_G2_EVM_BYTES,
            actual_bytes: 129,
        })
    );
    assert_eq!(
        flag_g1_err,
        Err(PairingCapabilityError::MalformedPointEncodingFlags {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
            format: comp,
        })
    );
    assert_eq!(
        flag_g2_err,
        Err(PairingCapabilityError::MalformedPointEncodingFlags {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
            format: comp,
        })
    );
    assert_eq!(
        oof_g1_evm_err,
        Err(PairingCapabilityError::CoordinateOutOfField {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        oof_g1_comp_err,
        Err(PairingCapabilityError::CoordinateOutOfField {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        oof_g2_evm_err,
        Err(PairingCapabilityError::CoordinateOutOfField {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        oof_g2_comp_err,
        Err(PairingCapabilityError::CoordinateOutOfField {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        locus_g1_evm_err,
        Err(PairingCapabilityError::PointNotOnCurve {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        locus_g1_comp_err,
        Err(PairingCapabilityError::PointNotOnCurve {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        locus_g2_evm_err,
        Err(PairingCapabilityError::PointNotOnCurve {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        locus_g2_comp_err,
        Err(PairingCapabilityError::PointNotOnCurve {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        })
    );
} // point_codecs_and_subgroup_checks_reject_invalid_lengths_flags_field_bounds_and_off_locus_points
