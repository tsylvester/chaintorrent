//! Unit test proving `run_pairing_capability_conformance` and `EIP-2537` / CFRG known-answer vectors over [`super::Bls12_381Halo2CurvesPairing`].

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES,
    BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES, BLS12_381_TARGET_GROUP_BYTES,
    DeclarationParamsOverrides, DeclarationPayloadOverrides, IPairingCapability,
    PairingConformanceDepsOverrides, PairingConformanceFixturesOverrides,
    PairingConformanceParamsOverrides, PairingConformanceSuccessReturn, PairingCurveIdentifier,
    PairingKnownAnswerPairOverrides, PairingKnownAnswerVectorOverrides,
    PairingPointFixtureOverrides, SourceGroupEncodingFormat, build_declaration_params,
    build_declaration_payload, build_pairing_conformance_deps, build_pairing_conformance_fixtures,
    build_pairing_conformance_params, build_pairing_known_answer_pair,
    build_pairing_known_answer_vector, build_pairing_point_fixture,
    run_pairing_capability_conformance,
};

use super::test_groups_and_codecs::{
    g1_outside_subgroup_compressed_bytes, g1_outside_subgroup_evm_bytes,
    g2_outside_subgroup_compressed_bytes, g2_outside_subgroup_evm_bytes,
};
use super::test_pairing_products::CFRG_BLS12_381_BASE_POINT_GT_BYTES;
use super::{
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, build_bls12_381_halo2curves_pairing,
};

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G1` generator `x` (`48` big-endian bytes).
const CFRG_G1_GENERATOR_X_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f,
    0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b, 0xac, 0x58,
    0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb,
];

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G1` generator `y` (`48` big-endian bytes).
const CFRG_G1_GENERATOR_Y_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x08, 0xb3, 0xf4, 0x81, 0xe3, 0xaa, 0xa0, 0xf1, 0xa0, 0x9e, 0x30, 0xed, 0x74, 0x1d, 0x8a, 0xe4,
    0xfc, 0xf5, 0xe0, 0x95, 0xd5, 0xd0, 0x0a, 0xf6, 0x00, 0xdb, 0x18, 0xcb, 0x2c, 0x04, 0xb3, 0xed,
    0xd0, 0x3c, 0xc7, 0x44, 0xa2, 0x88, 0x8a, 0xe4, 0x0c, 0xaa, 0x23, 0x29, 0x46, 0xc5, 0xe7, 0xe1,
];

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G2` generator `x'_0` (`48` big-endian bytes).
const CFRG_G2_GENERATOR_X_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x02, 0x4a, 0xa2, 0xb2, 0xf0, 0x8f, 0x0a, 0x91, 0x26, 0x08, 0x05, 0x27, 0x2d, 0xc5, 0x10, 0x51,
    0xc6, 0xe4, 0x7a, 0xd4, 0xfa, 0x40, 0x3b, 0x02, 0xb4, 0x51, 0x0b, 0x64, 0x7a, 0xe3, 0xd1, 0x77,
    0x0b, 0xac, 0x03, 0x26, 0xa8, 0x05, 0xbb, 0xef, 0xd4, 0x80, 0x56, 0xc8, 0xc1, 0x21, 0xbd, 0xb8,
];

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G2` generator `x'_1` (`48` big-endian bytes).
const CFRG_G2_GENERATOR_X_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x13, 0xe0, 0x2b, 0x60, 0x52, 0x71, 0x9f, 0x60, 0x7d, 0xac, 0xd3, 0xa0, 0x88, 0x27, 0x4f, 0x65,
    0x59, 0x6b, 0xd0, 0xd0, 0x99, 0x20, 0xb6, 0x1a, 0xb5, 0xda, 0x61, 0xbb, 0xdc, 0x7f, 0x50, 0x49,
    0x33, 0x4c, 0xf1, 0x12, 0x13, 0x94, 0x5d, 0x57, 0xe5, 0xac, 0x7d, 0x05, 0x5d, 0x04, 0x2b, 0x7e,
];

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G2` generator `y'_0` (`48` big-endian bytes).
const CFRG_G2_GENERATOR_Y_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x0c, 0xe5, 0xd5, 0x27, 0x72, 0x7d, 0x6e, 0x11, 0x8c, 0xc9, 0xcd, 0xc6, 0xda, 0x2e, 0x35, 0x1a,
    0xad, 0xfd, 0x9b, 0xaa, 0x8c, 0xbd, 0xd3, 0xa7, 0x6d, 0x42, 0x9a, 0x69, 0x51, 0x60, 0xd1, 0x2c,
    0x92, 0x3a, 0xc9, 0xcc, 0x3b, 0xac, 0xa2, 0x89, 0xe1, 0x93, 0x54, 0x86, 0x08, 0xb8, 0x28, 0x01,
];

/// Published IRTF CFRG Section 4.2.1 / `EIP-2537` `BLS12-381` `G2` generator `y'_1` (`48` big-endian bytes).
const CFRG_G2_GENERATOR_Y_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x06, 0x06, 0xc4, 0xa0, 0x2e, 0xa7, 0x34, 0xcc, 0x32, 0xac, 0xd2, 0xb0, 0x2b, 0xc2, 0x8b, 0x99,
    0xcb, 0x3e, 0x28, 0x7e, 0x85, 0xa7, 0x63, 0xaf, 0x26, 0x74, 0x92, 0xab, 0x57, 0x2e, 0x99, 0xab,
    0x3f, 0x37, 0x0d, 0x27, 0x5c, 0xec, 0x1d, 0xa1, 0xaa, 0xa9, 0x07, 0x5f, 0xf0, 0x5f, 0x79, 0xbe,
];

/// Published `EIP-2537` `bls_pairing_e(2*G1,3*G2)=e(6*G1,G2)` negated `G2` generator `p - y'_0` (`48` big-endian bytes).
const EIP_2537_NEG_G2_Y_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x0d, 0x1b, 0x3c, 0xc2, 0xc7, 0x02, 0x78, 0x88, 0xbe, 0x51, 0xd9, 0xef, 0x69, 0x1d, 0x77, 0xbc,
    0xb6, 0x79, 0xaf, 0xda, 0x66, 0xc7, 0x3f, 0x17, 0xf9, 0xee, 0x38, 0x37, 0xa5, 0x50, 0x24, 0xf7,
    0x8c, 0x71, 0x36, 0x32, 0x75, 0xa7, 0x5d, 0x75, 0xd8, 0x6b, 0xab, 0x79, 0xf7, 0x47, 0x82, 0xaa,
];

/// Published `EIP-2537` `bls_pairing_e(2*G1,3*G2)=e(6*G1,G2)` negated `G2` generator `p - y'_1` (`48` big-endian bytes).
const EIP_2537_NEG_G2_Y_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x13, 0xfa, 0x4d, 0x4a, 0x0a, 0xd8, 0xb1, 0xce, 0x18, 0x6e, 0xd5, 0x06, 0x17, 0x89, 0x21, 0x3d,
    0x99, 0x39, 0x23, 0x06, 0x6d, 0xdd, 0xaf, 0x10, 0x40, 0xbc, 0x3f, 0xf5, 0x9f, 0x82, 0x5c, 0x78,
    0xdf, 0x74, 0xf2, 0xd7, 0x54, 0x67, 0xe2, 0x5e, 0x0f, 0x55, 0xf8, 0xa0, 0x0f, 0xa0, 0x30, 0xed,
];

/// Published `EIP-2537` `[2]G1` `x` coordinate (`48` big-endian bytes).
const EIP_2537_TWO_G1_X_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x05, 0x72, 0xcb, 0xea, 0x90, 0x4d, 0x67, 0x46, 0x88, 0x08, 0xc8, 0xeb, 0x50, 0xa9, 0x45, 0x0c,
    0x97, 0x21, 0xdb, 0x30, 0x91, 0x28, 0x01, 0x25, 0x43, 0x90, 0x2d, 0x0a, 0xc3, 0x58, 0xa6, 0x2a,
    0xe2, 0x8f, 0x75, 0xbb, 0x8f, 0x1c, 0x7c, 0x42, 0xc3, 0x9a, 0x8c, 0x55, 0x29, 0xbf, 0x0f, 0x4e,
];

/// Published `EIP-2537` `[2]G1` `y` coordinate (`48` big-endian bytes).
const EIP_2537_TWO_G1_Y_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x16, 0x6a, 0x9d, 0x8c, 0xab, 0xc6, 0x73, 0xa3, 0x22, 0xfd, 0xa6, 0x73, 0x77, 0x9d, 0x8e, 0x38,
    0x22, 0xba, 0x3e, 0xcb, 0x86, 0x70, 0xe4, 0x61, 0xf7, 0x3b, 0xb9, 0x02, 0x1d, 0x5f, 0xd7, 0x6a,
    0x4c, 0x56, 0xd9, 0xd4, 0xcd, 0x16, 0xbd, 0x1b, 0xba, 0x86, 0x88, 0x19, 0x79, 0x74, 0x9d, 0x28,
];

/// Published `EIP-2537` `[6]G1` `x` coordinate (`48` big-endian bytes).
const EIP_2537_SIX_G1_X_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x06, 0xe8, 0x2f, 0x6d, 0xa4, 0x52, 0x0f, 0x85, 0xc5, 0xd2, 0x7d, 0x8f, 0x32, 0x9e, 0xcc, 0xfa,
    0x05, 0x94, 0x4f, 0xd1, 0x09, 0x6b, 0x20, 0x73, 0x4c, 0x89, 0x49, 0x66, 0xd1, 0x2a, 0x9e, 0x2a,
    0x9a, 0x97, 0x44, 0x52, 0x9d, 0x72, 0x12, 0xd3, 0x38, 0x83, 0x11, 0x3a, 0x0c, 0xad, 0xb9, 0x09,
];

/// Published `EIP-2537` `[6]G1` `y` coordinate (`48` big-endian bytes).
const EIP_2537_SIX_G1_Y_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x17, 0xd8, 0x10, 0x38, 0xf7, 0xd6, 0x0b, 0xee, 0x91, 0x10, 0xd9, 0xc0, 0xd6, 0xd1, 0x10, 0x2f,
    0xe2, 0xd9, 0x98, 0xc9, 0x57, 0xf2, 0x8e, 0x31, 0xec, 0x28, 0x4c, 0xc0, 0x41, 0x34, 0xdf, 0x8e,
    0x47, 0xe8, 0xf8, 0x2f, 0xf3, 0xaf, 0x2e, 0x60, 0xa6, 0xd9, 0x68, 0x8a, 0x45, 0x63, 0x47, 0x7c,
];

/// Published `EIP-2537` `[3]G2` `x'_0` coordinate (`48` big-endian bytes).
const EIP_2537_THREE_G2_X_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x12, 0x29, 0x15, 0xc8, 0x24, 0xa0, 0x85, 0x7e, 0x2e, 0xe4, 0x14, 0xa3, 0xdc, 0xcb, 0x23, 0xae,
    0x69, 0x1a, 0xe5, 0x43, 0x29, 0x78, 0x13, 0x15, 0xa0, 0xc7, 0x5d, 0xf1, 0xc0, 0x4d, 0x6d, 0x7a,
    0x50, 0xa0, 0x30, 0xfc, 0x86, 0x6f, 0x09, 0xd5, 0x16, 0x02, 0x0e, 0xf8, 0x23, 0x24, 0xaf, 0xae,
];

/// Published `EIP-2537` `[3]G2` `x'_1` coordinate (`48` big-endian bytes).
const EIP_2537_THREE_G2_X_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x09, 0x38, 0x02, 0x75, 0xbb, 0xc8, 0xe5, 0xdc, 0xea, 0x7d, 0xc4, 0xdd, 0x7e, 0x05, 0x50, 0xff,
    0x2a, 0xc4, 0x80, 0x90, 0x53, 0x96, 0xed, 0xa5, 0x50, 0x62, 0x65, 0x0f, 0x8d, 0x25, 0x1c, 0x96,
    0xeb, 0x48, 0x06, 0x73, 0x93, 0x7c, 0xc6, 0xd9, 0xd6, 0xa4, 0x4a, 0xaa, 0x56, 0xca, 0x66, 0xdc,
];

/// Published `EIP-2537` `[3]G2` `y'_0` coordinate (`48` big-endian bytes).
const EIP_2537_THREE_G2_Y_C0_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x0b, 0x21, 0xda, 0x79, 0x55, 0x96, 0x9e, 0x61, 0x01, 0x0c, 0x7a, 0x1a, 0xbc, 0x1a, 0x6f, 0x01,
    0x36, 0x96, 0x1d, 0x1e, 0x3b, 0x20, 0xb1, 0xa7, 0x32, 0x6a, 0xc7, 0x38, 0xfe, 0xf5, 0xc7, 0x21,
    0x47, 0x9d, 0xfd, 0x94, 0x8b, 0x52, 0xfd, 0xf2, 0x45, 0x5e, 0x44, 0x81, 0x3e, 0xcf, 0xd8, 0x92,
];

/// Published `EIP-2537` `[3]G2` `y'_1` coordinate (`48` big-endian bytes).
const EIP_2537_THREE_G2_Y_C1_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x08, 0xf2, 0x39, 0xba, 0x32, 0x9b, 0x39, 0x67, 0xfe, 0x48, 0xd7, 0x18, 0xa3, 0x6c, 0xfe, 0x5f,
    0x62, 0xa7, 0xe4, 0x2e, 0x0b, 0xf1, 0xc1, 0xed, 0x71, 0x41, 0x50, 0xa1, 0x66, 0xbf, 0xbd, 0x6b,
    0xcf, 0x6b, 0x3b, 0x58, 0xb9, 0x75, 0xb9, 0xed, 0xea, 0x56, 0xd5, 0x3f, 0x23, 0xa0, 0xe8, 0x49,
];

struct Eip2537G1Coordinates {
    x: [u8; BLS12_381_BASE_FIELD_BYTES],
    y: [u8; BLS12_381_BASE_FIELD_BYTES],
}

struct Eip2537G2Coordinates {
    x_c0: [u8; BLS12_381_BASE_FIELD_BYTES],
    x_c1: [u8; BLS12_381_BASE_FIELD_BYTES],
    y_c0: [u8; BLS12_381_BASE_FIELD_BYTES],
    y_c1: [u8; BLS12_381_BASE_FIELD_BYTES],
}

fn pack_eip_2537_g1_coordinates(coords: &Eip2537G1Coordinates) -> [u8; BLS12_381_G1_EVM_BYTES] {
    let mut out = [0_u8; BLS12_381_G1_EVM_BYTES];
    out[16..64].copy_from_slice(&coords.x);
    out[80..128].copy_from_slice(&coords.y);
    out
}

fn pack_eip_2537_g2_coordinates(coords: &Eip2537G2Coordinates) -> [u8; BLS12_381_G2_EVM_BYTES] {
    let mut out = [0_u8; BLS12_381_G2_EVM_BYTES];
    out[16..64].copy_from_slice(&coords.x_c0);
    out[80..128].copy_from_slice(&coords.x_c1);
    out[144..192].copy_from_slice(&coords.y_c0);
    out[208..256].copy_from_slice(&coords.y_c1);
    out
}

fn pack_cfrg_compressed_g1(
    x_be: &[u8; BLS12_381_BASE_FIELD_BYTES],
    lexicographically_largest_y: bool,
) -> [u8; BLS12_381_G1_COMPRESSED_BYTES] {
    let mut out = *x_be;
    out[0] |= 0x80;
    if lexicographically_largest_y {
        out[0] |= 0x20;
    }
    out
}

fn pack_cfrg_compressed_g2(
    x_c1_be: &[u8; BLS12_381_BASE_FIELD_BYTES],
    x_c0_be: &[u8; BLS12_381_BASE_FIELD_BYTES],
    lexicographically_largest_y: bool,
) -> [u8; BLS12_381_G2_COMPRESSED_BYTES] {
    let mut out = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    out[..48].copy_from_slice(x_c1_be);
    out[48..96].copy_from_slice(x_c0_be);
    out[0] |= 0x80;
    if lexicographically_largest_y {
        out[0] |= 0x20;
    }
    out
}

/// Covers: CR-10, BRANCH-PAIRING-TRY-NEW-VALID, BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// Contract: Bls12_381Halo2CurvesPairing passes run_pairing_capability_conformance across all 13 single-backend obligations, cofactor-coset fixtures, and 5 independent published EIP-2537 / CFRG known-answer vectors.
/// Arrange: Bls12_381Halo2CurvesPairing, G1 (0, 2) and G2 (-1, 2 + u) cofactor-coset samples in EvmPrecompile and Compressed, and 5 EIP-2537/CFRG wire vectors packed directly from published CFRG Section 4.2.1 and EIP-2537 48-byte coordinate literals paired against 1_{GT} and CFRG_BLS12_381_BASE_POINT_GT_BYTES.
/// Act: execute run_pairing_capability_conformance over Bls12_381Halo2CurvesPairing.
/// Assert: returns Ok(PairingConformanceSuccessReturn { curve: Bls12_381, checks_verified: 18 }).
#[test]
fn bls12_381_halo2curves_passes_full_pairing_capability_conformance_and_eip_2537_vectors() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let declaration = capability.declaration(
        build_declaration_params(DeclarationParamsOverrides),
        build_declaration_payload(DeclarationPayloadOverrides),
    );
    let g1_id_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    let g1_gen_evm = pack_eip_2537_g1_coordinates(&Eip2537G1Coordinates {
        x: CFRG_G1_GENERATOR_X_BE,
        y: CFRG_G1_GENERATOR_Y_BE,
    });
    let g1_two_evm = pack_eip_2537_g1_coordinates(&Eip2537G1Coordinates {
        x: EIP_2537_TWO_G1_X_BE,
        y: EIP_2537_TWO_G1_Y_BE,
    });
    let g1_six_evm = pack_eip_2537_g1_coordinates(&Eip2537G1Coordinates {
        x: EIP_2537_SIX_G1_X_BE,
        y: EIP_2537_SIX_G1_Y_BE,
    });
    let g2_gen_evm = pack_eip_2537_g2_coordinates(&Eip2537G2Coordinates {
        x_c0: CFRG_G2_GENERATOR_X_C0_BE,
        x_c1: CFRG_G2_GENERATOR_X_C1_BE,
        y_c0: CFRG_G2_GENERATOR_Y_C0_BE,
        y_c1: CFRG_G2_GENERATOR_Y_C1_BE,
    });
    let g2_neg_evm = pack_eip_2537_g2_coordinates(&Eip2537G2Coordinates {
        x_c0: CFRG_G2_GENERATOR_X_C0_BE,
        x_c1: CFRG_G2_GENERATOR_X_C1_BE,
        y_c0: EIP_2537_NEG_G2_Y_C0_BE,
        y_c1: EIP_2537_NEG_G2_Y_C1_BE,
    });
    let g2_three_evm = pack_eip_2537_g2_coordinates(&Eip2537G2Coordinates {
        x_c0: EIP_2537_THREE_G2_X_C0_BE,
        x_c1: EIP_2537_THREE_G2_X_C1_BE,
        y_c0: EIP_2537_THREE_G2_Y_C0_BE,
        y_c1: EIP_2537_THREE_G2_Y_C1_BE,
    });
    let g1_gen_comp = pack_cfrg_compressed_g1(&CFRG_G1_GENERATOR_X_BE, false);
    let g1_neg_comp = pack_cfrg_compressed_g1(&CFRG_G1_GENERATOR_X_BE, true);
    let g2_gen_comp = pack_cfrg_compressed_g2(
        &CFRG_G2_GENERATOR_X_C1_BE,
        &CFRG_G2_GENERATOR_X_C0_BE,
        false,
    );

    let mut expected_one_gt = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    expected_one_gt[47] = 1;

    let eip_2537_identity_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_id_evm),
            g2_bytes: Some(&g2_gen_evm),
        },
    )];
    let eip_2537_base_point_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_gen_evm),
            g2_bytes: Some(&g2_gen_evm),
        },
    )];
    let eip_2537_bilinear_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_two_evm),
            g2_bytes: Some(&g2_three_evm),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_six_evm),
            g2_bytes: Some(&g2_neg_evm),
        }),
    ];
    let cfrg_generator_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_gen_comp),
            g2_bytes: Some(&g2_gen_comp),
        },
    )];
    let cfrg_cancelling_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_gen_comp),
            g2_bytes: Some(&g2_gen_comp),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_neg_comp),
            g2_bytes: Some(&g2_gen_comp),
        }),
    ];
    let vectors = [
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip_2537_identity_pair"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&eip_2537_identity_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&expected_one_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip_2537_base_point_gt_vector"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&eip_2537_base_point_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&CFRG_BLS12_381_BASE_POINT_GT_BYTES)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip_2537_bilinear_2g1_3g2_eq_6g1_g2"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&eip_2537_bilinear_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&expected_one_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("cfrg_compressed_base_point_gt_vector"),
            format: Some(SourceGroupEncodingFormat::Compressed),
            pairs: Some(&cfrg_generator_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&CFRG_BLS12_381_BASE_POINT_GT_BYTES)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("cfrg_compressed_negated_cancellation"),
            format: Some(SourceGroupEncodingFormat::Compressed),
            pairs: Some(&cfrg_cancelling_pairs),
            expected_product_is_one: Some(true),
            expected_gt_bytes: Some(Some(&expected_one_gt)),
        }),
    ];

    let g1_coset_evm = g1_outside_subgroup_evm_bytes();
    let g1_coset_comp = g1_outside_subgroup_compressed_bytes();
    let g2_coset_evm = g2_outside_subgroup_evm_bytes();
    let g2_coset_comp = g2_outside_subgroup_compressed_bytes();
    let g1_outside = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            bytes: Some(&g1_coset_evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
            bytes: Some(&g1_coset_comp),
        }),
    ];
    let g2_outside = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            bytes: Some(&g2_coset_evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
            bytes: Some(&g2_coset_comp),
        }),
    ];

    // Act
    let outcome = run_pairing_capability_conformance(
        &build_pairing_conformance_deps(&capability, PairingConformanceDepsOverrides),
        build_pairing_conformance_params(PairingConformanceParamsOverrides {
            expected_declaration: Some(declaration),
        }),
        build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
            expected_generator_pairing_gt_bytes: Some(&CFRG_BLS12_381_BASE_POINT_GT_BYTES),
            known_answer_vectors: Some(&vectors),
            g1_outside_subgroup_samples: Some(&g1_outside),
            g2_outside_subgroup_samples: Some(&g2_outside),
        }),
    );

    // Assert
    assert_eq!(
        outcome,
        Ok(PairingConformanceSuccessReturn {
            curve: PairingCurveIdentifier::Bls12_381,
            checks_verified: 18,
        })
    );
} // bls12_381_halo2curves_passes_full_pairing_capability_conformance_and_eip_2537_vectors
