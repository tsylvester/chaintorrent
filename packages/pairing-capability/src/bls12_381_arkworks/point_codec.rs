//! Private `BLS12-381` `EIP-2537` (`EvmPrecompile`) and IRTF CFRG (`Compressed`) `G1` and `G2` point wire codecs and prime-subgroup checks for [`super`].

use core::ops::{Add, Mul, Neg};

use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use subtle::Choice;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_EVM_PADDED_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES,
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES,
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DecodePointParams,
    EncodePointParams, EncodedPoint, EncodedPointPayload, GroupInspectPayload, GroupValueReturn,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SourceGroupEncodingFormat,
};

use super::interface::{Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element};

/// Canonical `48`-byte big-endian `BLS12-381` base-field prime `p`.
const BLS12_381_BASE_FIELD_MODULUS_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

const BLS12_381_EVM_PADDING_PREFIX_BYTES: usize = 16;
const COMPRESSED_FLAG_MASK: u8 = 0x80;
const INFINITY_FLAG_MASK: u8 = 0x40;
const SIGN_FLAG_MASK: u8 = 0x20;
const TOP_THREE_FLAGS_MASK: u8 = 0xe0;
const COORDINATE_PAYLOAD_MASK: u8 = 0x1f;
const CANONICAL_COMPRESSED_INFINITY_LEADING_BYTE: u8 = 0xc0;

/// Compares two fixed-width big-endian unsigned byte arrays `lhs < rhs` in constant time without `as` casts.
pub(super) fn ct_be_bytes_lt<const N: usize>(lhs: &[u8; N], rhs: &[u8; N]) -> Choice {
    let mut borrow: u16 = 0;
    for (&lhs_byte, &rhs_byte) in lhs.iter().rev().zip(rhs.iter().rev()) {
        let lhs_wide = u16::from(lhs_byte);
        let rhs_plus_borrow = u16::from(rhs_byte).wrapping_add(borrow);
        let diff = lhs_wide.wrapping_sub(rhs_plus_borrow);
        borrow = diff.wrapping_shr(15_u32) & 1_u16;
    }
    Choice::from(u8::try_from(borrow).unwrap_or(0_u8))
}

/// Serializes a `BLS12-381` base-field element `Fq` into its canonical `48`-byte big-endian array.
pub(super) fn encode_fq_be(element: &ark_bls12_381::Fq) -> [u8; BLS12_381_BASE_FIELD_BYTES] {
    let raw = element.into_bigint().to_bytes_be();
    let mut out = [0_u8; BLS12_381_BASE_FIELD_BYTES];
    if let Some(start) = BLS12_381_BASE_FIELD_BYTES.checked_sub(raw.len())
        && let Some(dest) = out.get_mut(start..)
    {
        dest.copy_from_slice(&raw);
    }
    out
}

/// Parses a `48`-byte big-endian slice into `ark_bls12_381::Fq` iff strictly `< p`.
fn decode_canonical_fq_be(bytes: &[u8]) -> Option<ark_bls12_381::Fq> {
    let fixed: [u8; BLS12_381_BASE_FIELD_BYTES] = bytes.try_into().ok()?;
    if !bool::from(ct_be_bytes_lt(&fixed, &BLS12_381_BASE_FIELD_MODULUS_BE)) {
        return None;
    }
    Some(ark_bls12_381::Fq::from_be_bytes_mod_order(&fixed))
}

/// Returns `true` iff `y > -y` (`y > (p - 1) / 2`) in `Fp` under canonical big-endian ordering (`false` when `y == 0`).
fn fq_is_lexicographically_largest(y: &ark_bls12_381::Fq) -> bool {
    let neg_y = Neg::neg(*y);
    encode_fq_be(y) > encode_fq_be(&neg_y)
}

/// Returns `true` iff `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` (`false` when `y == 0`).
fn fq2_is_lexicographically_largest(y: &ark_bls12_381::Fq2) -> bool {
    if y.c1 == ark_bls12_381::Fq::ZERO {
        fq_is_lexicographically_largest(&y.c0)
    } else {
        fq_is_lexicographically_largest(&y.c1)
    }
}

enum ParsedG1Point {
    Point(ark_bls12_381::G1Affine),
    Failure(PairingCapabilityError),
}

enum ParsedG2Point {
    Point(ark_bls12_381::G2Affine),
    Failure(PairingCapabilityError),
}

fn has_dirty_evm_padding(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<BLS12_381_EVM_PADDED_FIELD_BYTES>()
        .0
        .iter()
        .any(|slot| {
            slot[..BLS12_381_EVM_PADDING_PREFIX_BYTES]
                .iter()
                .any(|&byte| byte != 0)
        })
}

fn write_evm_padded_fq(dest_slot: &mut [u8], coord: &ark_bls12_381::Fq) {
    let be = encode_fq_be(coord);
    if let Some(coord_dest) =
        dest_slot.get_mut(BLS12_381_EVM_PADDING_PREFIX_BYTES..BLS12_381_EVM_PADDED_FIELD_BYTES)
    {
        coord_dest.copy_from_slice(&be);
    }
}

fn parse_g1_on_curve(format: SourceGroupEncodingFormat, bytes: &[u8]) -> ParsedG1Point {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G1;
    let expected_bytes = curve.g1_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return ParsedG1Point::Failure(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if has_dirty_evm_padding(bytes) {
                return ParsedG1Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            if bytes.iter().all(|&byte| byte == 0) {
                return ParsedG1Point::Point(ark_bls12_381::G1Affine::identity());
            }
            let Some(x) = bytes.get(16..64).and_then(decode_canonical_fq_be) else {
                return ParsedG1Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let Some(y) = bytes.get(80..128).and_then(decode_canonical_fq_be) else {
                return ParsedG1Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let rhs = Add::add(Mul::mul(x.square(), x), ark_bls12_381::Fq::from(4_u64));
            if y.square() != rhs {
                return ParsedG1Point::Failure(PairingCapabilityError::PointNotOnCurve {
                    curve,
                    group,
                });
            }
            ParsedG1Point::Point(ark_bls12_381::G1Affine::new_unchecked(x, y))
        }
        SourceGroupEncodingFormat::Compressed => {
            let Some(&first_byte) = bytes.first() else {
                return ParsedG1Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            };
            if (first_byte & COMPRESSED_FLAG_MASK) == 0 {
                return ParsedG1Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            if (first_byte & INFINITY_FLAG_MASK) != 0 {
                let tail_nonzero = bytes
                    .get(1..)
                    .is_none_or(|tail| tail.iter().any(|&byte| byte != 0));
                if first_byte != CANONICAL_COMPRESSED_INFINITY_LEADING_BYTE || tail_nonzero {
                    return ParsedG1Point::Failure(
                        PairingCapabilityError::MalformedPointEncodingFlags {
                            curve,
                            group,
                            format,
                        },
                    );
                }
                return ParsedG1Point::Point(ark_bls12_381::G1Affine::identity());
            }
            let sign_flag = (first_byte & SIGN_FLAG_MASK) != 0;
            let mut masked = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
            masked.copy_from_slice(bytes);
            masked[0] &= COORDINATE_PAYLOAD_MASK;
            let Some(x) = decode_canonical_fq_be(&masked) else {
                return ParsedG1Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let rhs = Add::add(Mul::mul(x.square(), x), ark_bls12_381::Fq::from(4_u64));
            let Some(y_root) = rhs.sqrt() else {
                return ParsedG1Point::Failure(PairingCapabilityError::PointNotOnCurve {
                    curve,
                    group,
                });
            };
            if y_root == ark_bls12_381::Fq::ZERO && sign_flag {
                return ParsedG1Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            let y = if fq_is_lexicographically_largest(&y_root) == sign_flag {
                y_root
            } else {
                Neg::neg(y_root)
            };
            ParsedG1Point::Point(ark_bls12_381::G1Affine::new_unchecked(x, y))
        }
    }
}

fn twist_b_fq2() -> ark_bls12_381::Fq2 {
    let four = ark_bls12_381::Fq::from(4_u64);
    ark_bls12_381::Fq2::new(four, four)
}

fn parse_g2_on_twist(format: SourceGroupEncodingFormat, bytes: &[u8]) -> ParsedG2Point {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G2;
    let expected_bytes = curve.g2_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return ParsedG2Point::Failure(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if has_dirty_evm_padding(bytes) {
                return ParsedG2Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            if bytes.iter().all(|&byte| byte == 0) {
                return ParsedG2Point::Point(ark_bls12_381::G2Affine::identity());
            }
            let Some(x_c0) = bytes.get(16..64).and_then(decode_canonical_fq_be) else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let Some(x_c1) = bytes.get(80..128).and_then(decode_canonical_fq_be) else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let Some(y_c0) = bytes.get(144..192).and_then(decode_canonical_fq_be) else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let Some(y_c1) = bytes.get(208..256).and_then(decode_canonical_fq_be) else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let x = ark_bls12_381::Fq2::new(x_c0, x_c1);
            let y = ark_bls12_381::Fq2::new(y_c0, y_c1);
            let rhs = Add::add(Mul::mul(x.square(), x), twist_b_fq2());
            if y.square() != rhs {
                return ParsedG2Point::Failure(PairingCapabilityError::PointNotOnCurve {
                    curve,
                    group,
                });
            }
            ParsedG2Point::Point(ark_bls12_381::G2Affine::new_unchecked(x, y))
        }
        SourceGroupEncodingFormat::Compressed => {
            let Some(&first_byte) = bytes.first() else {
                return ParsedG2Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            };
            let Some(&second_limb_first_byte) = bytes.get(BLS12_381_BASE_FIELD_BYTES) else {
                return ParsedG2Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            };
            if (first_byte & COMPRESSED_FLAG_MASK) == 0
                || (second_limb_first_byte & TOP_THREE_FLAGS_MASK) != 0
            {
                return ParsedG2Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            if (first_byte & INFINITY_FLAG_MASK) != 0 {
                let tail_nonzero = bytes
                    .get(1..)
                    .is_none_or(|tail| tail.iter().any(|&byte| byte != 0));
                if first_byte != CANONICAL_COMPRESSED_INFINITY_LEADING_BYTE || tail_nonzero {
                    return ParsedG2Point::Failure(
                        PairingCapabilityError::MalformedPointEncodingFlags {
                            curve,
                            group,
                            format,
                        },
                    );
                }
                return ParsedG2Point::Point(ark_bls12_381::G2Affine::identity());
            }
            let sign_flag = (first_byte & SIGN_FLAG_MASK) != 0;
            let mut x_c1_bytes = [0_u8; BLS12_381_BASE_FIELD_BYTES];
            if let Some(c1_slice) = bytes.get(..BLS12_381_BASE_FIELD_BYTES) {
                x_c1_bytes.copy_from_slice(c1_slice);
            }
            x_c1_bytes[0] &= COORDINATE_PAYLOAD_MASK;
            let Some(x_c1) = decode_canonical_fq_be(&x_c1_bytes) else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let Some(x_c0) = bytes
                .get(BLS12_381_BASE_FIELD_BYTES..BLS12_381_G2_COMPRESSED_BYTES)
                .and_then(decode_canonical_fq_be)
            else {
                return ParsedG2Point::Failure(PairingCapabilityError::CoordinateOutOfField {
                    curve,
                    group,
                });
            };
            let x = ark_bls12_381::Fq2::new(x_c0, x_c1);
            let rhs = Add::add(Mul::mul(x.square(), x), twist_b_fq2());
            let Some(y_root) = rhs.sqrt() else {
                return ParsedG2Point::Failure(PairingCapabilityError::PointNotOnCurve {
                    curve,
                    group,
                });
            };
            if y_root == ark_bls12_381::Fq2::ZERO && sign_flag {
                return ParsedG2Point::Failure(
                    PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    },
                );
            }
            let y = if fq2_is_lexicographically_largest(&y_root) == sign_flag {
                y_root
            } else {
                Neg::neg(y_root)
            };
            ParsedG2Point::Point(ark_bls12_381::G2Affine::new_unchecked(x, y))
        }
    }
}

pub(super) fn check_g1_subgroup_impl(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    match parse_g1_on_curve(params.format, payload.bytes) {
        ParsedG1Point::Point(affine) => {
            let in_prime_subgroup =
                affine.is_zero() || affine.is_in_correct_subgroup_assuming_on_curve();
            Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })
        }
        ParsedG1Point::Failure(err) => Err(err),
    }
}

pub(super) fn check_g2_subgroup_impl(
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    match parse_g2_on_twist(params.format, payload.bytes) {
        ParsedG2Point::Point(affine) => {
            let in_prime_subgroup =
                affine.is_zero() || affine.is_in_correct_subgroup_assuming_on_curve();
            Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })
        }
        ParsedG2Point::Failure(err) => Err(err),
    }
}

pub(super) fn decode_g1_impl(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bls12_381ArkworksG1Element> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G1;
    let affine = match parse_g1_on_curve(params.format, payload.bytes) {
        ParsedG1Point::Point(point) => point,
        ParsedG1Point::Failure(err) => return Err(err),
    };
    if affine.is_zero() {
        return match params.identity_policy {
            IdentityPointPolicy::Allow => Ok(Bls12_381ArkworksG1Element {
                inner: ark_bls12_381::G1Projective::ZERO,
            }),
            IdentityPointPolicy::Reject => {
                Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
            }
        };
    }
    if !affine.is_in_correct_subgroup_assuming_on_curve() {
        return Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group });
    }
    Ok(Bls12_381ArkworksG1Element {
        inner: affine.into_group(),
    })
}

pub(super) fn decode_g2_impl(
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> GroupValueReturn<Bls12_381ArkworksG2Element> {
    let curve = PairingCurveIdentifier::Bls12_381;
    let group = PairingGroupIdentifier::G2;
    let affine = match parse_g2_on_twist(params.format, payload.bytes) {
        ParsedG2Point::Point(point) => point,
        ParsedG2Point::Failure(err) => return Err(err),
    };
    if affine.is_zero() {
        return match params.identity_policy {
            IdentityPointPolicy::Allow => Ok(Bls12_381ArkworksG2Element {
                inner: ark_bls12_381::G2Projective::ZERO,
            }),
            IdentityPointPolicy::Reject => {
                Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
            }
        };
    }
    if !affine.is_in_correct_subgroup_assuming_on_curve() {
        return Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group });
    }
    Ok(Bls12_381ArkworksG2Element {
        inner: affine.into_group(),
    })
}

pub(super) fn encode_g1_compressed_array(
    point: &ark_bls12_381::G1Projective,
) -> [u8; BLS12_381_G1_COMPRESSED_BYTES] {
    let affine = point.into_affine();
    if affine.is_zero() {
        let mut out = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
        out[0] = CANONICAL_COMPRESSED_INFINITY_LEADING_BYTE;
        return out;
    }
    let mut out = encode_fq_be(&affine.x);
    out[0] |= COMPRESSED_FLAG_MASK;
    if fq_is_lexicographically_largest(&affine.y) {
        out[0] |= SIGN_FLAG_MASK;
    }
    out
}

pub(super) fn encode_g2_compressed_array(
    point: &ark_bls12_381::G2Projective,
) -> [u8; BLS12_381_G2_COMPRESSED_BYTES] {
    let affine = point.into_affine();
    if affine.is_zero() {
        let mut out = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
        out[0] = CANONICAL_COMPRESSED_INFINITY_LEADING_BYTE;
        return out;
    }
    let mut out = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    let x_c1_be = encode_fq_be(&affine.x.c1);
    let x_c0_be = encode_fq_be(&affine.x.c0);
    if let Some(c1_dest) = out.get_mut(..BLS12_381_BASE_FIELD_BYTES) {
        c1_dest.copy_from_slice(&x_c1_be);
    }
    if let Some(c0_dest) = out.get_mut(BLS12_381_BASE_FIELD_BYTES..BLS12_381_G2_COMPRESSED_BYTES) {
        c0_dest.copy_from_slice(&x_c0_be);
    }
    out[0] |= COMPRESSED_FLAG_MASK;
    if fq2_is_lexicographically_largest(&affine.y) {
        out[0] |= SIGN_FLAG_MASK;
    }
    out
}

pub(super) fn encode_g1_impl(
    params: EncodePointParams,
    payload: GroupInspectPayload<'_, Bls12_381ArkworksG1Element>,
) -> EncodedPoint {
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let word_aligned_width = EVM_ABI_WORD_BYTES.saturating_mul(4);
            debug_assert_eq!(word_aligned_width, BLS12_381_G1_EVM_BYTES);
            let mut bytes = vec![0_u8; BLS12_381_G1_EVM_BYTES];
            let affine = payload.element.inner.into_affine();
            if !affine.is_zero() {
                if let Some(slot_x) = bytes.get_mut(..BLS12_381_EVM_PADDED_FIELD_BYTES) {
                    write_evm_padded_fq(slot_x, &affine.x);
                }
                if let Some(slot_y) =
                    bytes.get_mut(BLS12_381_EVM_PADDED_FIELD_BYTES..BLS12_381_G1_EVM_BYTES)
                {
                    write_evm_padded_fq(slot_y, &affine.y);
                }
            }
            EncodedPoint { bytes }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g1_compressed_array(&payload.element.inner).to_vec(),
        },
    }
}

pub(super) fn encode_g2_impl(
    params: EncodePointParams,
    payload: GroupInspectPayload<'_, Bls12_381ArkworksG2Element>,
) -> EncodedPoint {
    match params.format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let word_aligned_width = EVM_ABI_WORD_BYTES.saturating_mul(8);
            debug_assert_eq!(word_aligned_width, BLS12_381_G2_EVM_BYTES);
            let mut bytes = vec![0_u8; BLS12_381_G2_EVM_BYTES];
            let affine = payload.element.inner.into_affine();
            if !affine.is_zero() {
                let coords = [&affine.x.c0, &affine.x.c1, &affine.y.c0, &affine.y.c1];
                for (slot, coord) in bytes
                    .as_chunks_mut::<BLS12_381_EVM_PADDED_FIELD_BYTES>()
                    .0
                    .iter_mut()
                    .zip(coords)
                {
                    write_evm_padded_fq(slot, coord);
                }
            }
            EncodedPoint { bytes }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g2_compressed_array(&payload.element.inner).to_vec(),
        },
    }
}
