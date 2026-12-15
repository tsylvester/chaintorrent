//! `BN254` `EIP-196` / `EIP-197` `EvmPrecompile` and `Compressed` `G1`/`G2` point codecs and `r`-torsion subgroup checks.

use core::ops::{Add, Mul, Neg};

use ark_bn254::{Fq, Fq2, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ec::{AdditiveGroup, AffineRepr, CurveGroup};
use ark_ff::{BigInt, Field, PrimeField};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use crate::pairing_trait::{
    BN254_BASE_FIELD_BYTES, BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES,
    BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, BN254_SCALAR_MODULUS_BE, CheckSubgroupReturn,
    CheckSubgroupSuccessReturn, EncodedPoint, GroupValueReturn, IdentityPointPolicy,
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SourceGroupEncodingFormat,
};

use super::interface::{Bn254ArkworksG1Element, Bn254ArkworksG2Element};
use super::scalar_ops::be_32_to_u64_limbs;

const COMPRESSED_INFINITY_FLAG: u8 = 0x80;
const COMPRESSED_SIGN_FLAG: u8 = 0x40;
const COMPRESSED_COORDINATE_MASK: u8 = 0x3f;
const BIT_SHIFTS_MSB_TO_LSB: [u8; 8] = [7, 6, 5, 4, 3, 2, 1, 0];

/// Serializes an `ark_bn254::Fq` element into its canonical `32`-byte big-endian representation.
pub(super) fn fq_to_be_bytes(value: &Fq) -> [u8; BN254_BASE_FIELD_BYTES] {
    let bigint = value.into_bigint();
    let mut out = [0_u8; BN254_BASE_FIELD_BYTES];
    out[0..8].copy_from_slice(&bigint.0[3].to_be_bytes());
    out[8..16].copy_from_slice(&bigint.0[2].to_be_bytes());
    out[16..24].copy_from_slice(&bigint.0[1].to_be_bytes());
    out[24..32].copy_from_slice(&bigint.0[0].to_be_bytes());
    out
}

fn decode_canonical_fq(
    bytes: &[u8; BN254_BASE_FIELD_BYTES],
    group: PairingGroupIdentifier,
) -> Result<Fq, PairingCapabilityError> {
    let limbs = be_32_to_u64_limbs(bytes);
    Fq::from_bigint(BigInt(limbs)).ok_or(PairingCapabilityError::CoordinateOutOfField {
        curve: PairingCurveIdentifier::Bn254,
        group,
    })
}

fn fq_lexicographic_sign(y: &Fq) -> bool {
    let neg_y = Neg::neg(*y);
    fq_to_be_bytes(y) > fq_to_be_bytes(&neg_y)
}

fn fq2_lexicographic_sign(y: &Fq2) -> bool {
    if y.c1 == Fq::ZERO {
        fq_lexicographic_sign(&y.c0)
    } else {
        fq_lexicographic_sign(&y.c1)
    }
}

/// Encodes a `G1Projective` point into `32` compressed bytes (`[0x80, 0, ..]` for `O`, else `x_be_32` with `0x40` `y`-sign bit).
pub(super) fn encode_g1_compressed_array(
    element: &G1Projective,
) -> [u8; BN254_G1_COMPRESSED_BYTES] {
    let affine = element.into_affine();
    let mut out = [0_u8; BN254_G1_COMPRESSED_BYTES];
    if affine.is_zero() {
        out[0] = COMPRESSED_INFINITY_FLAG;
        return out;
    }
    out.copy_from_slice(&fq_to_be_bytes(&affine.x));
    if fq_lexicographic_sign(&affine.y) {
        out[0] |= COMPRESSED_SIGN_FLAG;
    }
    out
}

/// Encodes a `G2Projective` point into `64` compressed bytes (`[0x80, 0, ..]` for `O`, else `x_c1_be_32 || x_c0_be_32` with `0x40` `Fp2` `y`-sign bit).
pub(super) fn encode_g2_compressed_array(
    element: &G2Projective,
) -> [u8; BN254_G2_COMPRESSED_BYTES] {
    let affine = element.into_affine();
    let mut out = [0_u8; BN254_G2_COMPRESSED_BYTES];
    if affine.is_zero() {
        out[0] = COMPRESSED_INFINITY_FLAG;
        return out;
    }
    out[0..EVM_ABI_WORD_BYTES].copy_from_slice(&fq_to_be_bytes(&affine.x.c1));
    out[EVM_ABI_WORD_BYTES..BN254_G2_COMPRESSED_BYTES]
        .copy_from_slice(&fq_to_be_bytes(&affine.x.c0));
    if fq2_lexicographic_sign(&affine.y) {
        out[0] |= COMPRESSED_SIGN_FLAG;
    }
    out
}

/// Deterministically serializes a `Bn254ArkworksG1Element` under `format`.
pub(super) fn encode_g1_point(
    format: SourceGroupEncodingFormat,
    element: &Bn254ArkworksG1Element,
) -> EncodedPoint {
    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let affine = element.inner.into_affine();
            let mut out = [0_u8; BN254_G1_EVM_BYTES];
            if !affine.is_zero() {
                out[0..EVM_ABI_WORD_BYTES].copy_from_slice(&fq_to_be_bytes(&affine.x));
                out[EVM_ABI_WORD_BYTES..BN254_G1_EVM_BYTES]
                    .copy_from_slice(&fq_to_be_bytes(&affine.y));
            }
            EncodedPoint {
                bytes: out.to_vec(),
            }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g1_compressed_array(&element.inner).to_vec(),
        },
    }
}

/// Deterministically serializes a `Bn254ArkworksG2Element` under `format`.
pub(super) fn encode_g2_point(
    format: SourceGroupEncodingFormat,
    element: &Bn254ArkworksG2Element,
) -> EncodedPoint {
    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            let affine = element.inner.into_affine();
            let mut out = [0_u8; BN254_G2_EVM_BYTES];
            if !affine.is_zero() {
                let words = [
                    fq_to_be_bytes(&affine.x.c1),
                    fq_to_be_bytes(&affine.x.c0),
                    fq_to_be_bytes(&affine.y.c1),
                    fq_to_be_bytes(&affine.y.c0),
                ];
                for (dst, word) in out
                    .as_chunks_mut::<EVM_ABI_WORD_BYTES>()
                    .0
                    .iter_mut()
                    .zip(words.iter())
                {
                    dst.copy_from_slice(word);
                }
            }
            EncodedPoint {
                bytes: out.to_vec(),
            }
        }
        SourceGroupEncodingFormat::Compressed => EncodedPoint {
            bytes: encode_g2_compressed_array(&element.inner).to_vec(),
        },
    }
}

fn fixed_word(slice: &[u8]) -> Option<&[u8; BN254_BASE_FIELD_BYTES]> {
    <&[u8; BN254_BASE_FIELD_BYTES]>::try_from(slice).ok()
}

fn validate_compressed_infinity_tail(bytes: &[u8]) -> bool {
    bytes.first().copied() == Some(COMPRESSED_INFINITY_FLAG)
        && bytes
            .get(1..)
            .is_some_and(|rest| rest.iter().all(|&b| b == 0_u8))
}

fn parse_on_curve_g1(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> Result<G1Affine, PairingCapabilityError> {
    let curve = PairingCurveIdentifier::Bn254;
    let group = PairingGroupIdentifier::G1;
    let expected_bytes = curve.g1_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if bytes.iter().all(|&b| b == 0_u8) {
                return Ok(G1Affine::zero());
            }
            let (Some(x_word), Some(y_word)) = (
                bytes.get(0..EVM_ABI_WORD_BYTES).and_then(fixed_word),
                bytes
                    .get(EVM_ABI_WORD_BYTES..BN254_G1_EVM_BYTES)
                    .and_then(fixed_word),
            ) else {
                return Err(PairingCapabilityError::InvalidPointByteLength {
                    curve,
                    group,
                    format,
                    expected_bytes,
                    actual_bytes: bytes.len(),
                });
            };
            let x = decode_canonical_fq(x_word, group)?;
            let y = decode_canonical_fq(y_word, group)?;
            let point = G1Affine::new_unchecked(x, y);
            if !point.is_on_curve() {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            Ok(point)
        }
        SourceGroupEncodingFormat::Compressed => {
            let head = bytes.first().copied().unwrap_or(0_u8);
            if (head & COMPRESSED_INFINITY_FLAG) != 0_u8 {
                if !validate_compressed_infinity_tail(bytes) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
                return Ok(G1Affine::zero());
            }
            let sign_flag = (head & COMPRESSED_SIGN_FLAG) != 0_u8;
            let mut x_bytes = [0_u8; BN254_BASE_FIELD_BYTES];
            x_bytes.copy_from_slice(bytes);
            x_bytes[0] &= COMPRESSED_COORDINATE_MASK;
            let x = decode_canonical_fq(&x_bytes, group)?;
            let rhs = Add::add(
                Mul::mul(x.square(), x),
                <ark_bn254::g1::Config as SWCurveConfig>::COEFF_B,
            );
            let Some(mut y) = rhs.sqrt() else {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            };
            if y == Fq::ZERO && sign_flag {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if fq_lexicographic_sign(&y) != sign_flag {
                y = Neg::neg(y);
            }
            Ok(G1Affine::new_unchecked(x, y))
        }
    }
}

fn parse_on_twist_g2(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> Result<G2Affine, PairingCapabilityError> {
    let curve = PairingCurveIdentifier::Bn254;
    let group = PairingGroupIdentifier::G2;
    let expected_bytes = curve.g2_encoded_byte_length(format);
    if bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }

    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if bytes.iter().all(|&b| b == 0_u8) {
                return Ok(G2Affine::zero());
            }
            let [xc1_s, xc0_s, yc1_s, yc0_s] = bytes.as_chunks::<EVM_ABI_WORD_BYTES>().0 else {
                return Err(PairingCapabilityError::InvalidPointByteLength {
                    curve,
                    group,
                    format,
                    expected_bytes,
                    actual_bytes: bytes.len(),
                });
            };
            let x_c1 = decode_canonical_fq(xc1_s, group)?;
            let x_c0 = decode_canonical_fq(xc0_s, group)?;
            let y_c1 = decode_canonical_fq(yc1_s, group)?;
            let y_c0 = decode_canonical_fq(yc0_s, group)?;
            let x = Fq2::new(x_c0, x_c1);
            let y = Fq2::new(y_c0, y_c1);
            let point = G2Affine::new_unchecked(x, y);
            if !point.is_on_curve() {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            Ok(point)
        }
        SourceGroupEncodingFormat::Compressed => {
            let head = bytes.first().copied().unwrap_or(0_u8);
            if (head & COMPRESSED_INFINITY_FLAG) != 0_u8 {
                if !validate_compressed_infinity_tail(bytes) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
                return Ok(G2Affine::zero());
            }
            let sign_flag = (head & COMPRESSED_SIGN_FLAG) != 0_u8;
            let (Some(xc1_raw), Some(xc0_word)) = (
                bytes.get(0..EVM_ABI_WORD_BYTES),
                bytes
                    .get(EVM_ABI_WORD_BYTES..BN254_G2_COMPRESSED_BYTES)
                    .and_then(fixed_word),
            ) else {
                return Err(PairingCapabilityError::InvalidPointByteLength {
                    curve,
                    group,
                    format,
                    expected_bytes,
                    actual_bytes: bytes.len(),
                });
            };
            let mut xc1_masked = [0_u8; BN254_BASE_FIELD_BYTES];
            xc1_masked.copy_from_slice(xc1_raw);
            xc1_masked[0] &= COMPRESSED_COORDINATE_MASK;
            let x_c1 = decode_canonical_fq(&xc1_masked, group)?;
            let x_c0 = decode_canonical_fq(xc0_word, group)?;
            let x = Fq2::new(x_c0, x_c1);
            let rhs = Add::add(
                Mul::mul(x.square(), x),
                <ark_bn254::g2::Config as SWCurveConfig>::COEFF_B,
            );
            let Some(mut y) = rhs.sqrt() else {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            };
            if y == Fq2::ZERO && sign_flag {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if fq2_lexicographic_sign(&y) != sign_flag {
                y = Neg::neg(y);
            }
            Ok(G2Affine::new_unchecked(x, y))
        }
    }
}

fn is_g2_in_prime_subgroup(point: &G2Affine) -> bool {
    if point.is_zero() {
        return true;
    }
    let base = G2Projective::from(*point);
    let mut acc = G2Projective::ZERO;
    for byte in BN254_SCALAR_MODULUS_BE {
        for shift in BIT_SHIFTS_MSB_TO_LSB {
            acc = acc.double();
            if ((byte >> shift) & 1_u8) == 1_u8 {
                acc = Add::add(acc, base);
            }
        }
    }
    acc == G2Projective::ZERO
}

/// Verifies `G1` framing, curve membership, and prime-order `r`-torsion subgroup membership (cofactor `1`).
pub(super) fn check_g1_subgroup_bytes(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> CheckSubgroupReturn {
    let _point = parse_on_curve_g1(format, bytes)?;
    Ok(CheckSubgroupSuccessReturn {
        in_prime_subgroup: true,
    })
}

/// Verifies `G2` framing, twist membership, and prime-order `r`-torsion subgroup membership (`[r]P == O`).
pub(super) fn check_g2_subgroup_bytes(
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> CheckSubgroupReturn {
    let point = parse_on_twist_g2(format, bytes)?;
    Ok(CheckSubgroupSuccessReturn {
        in_prime_subgroup: is_g2_in_prime_subgroup(&point),
    })
}

/// Decodes and subgroup-verifies a `G1` point under `format` and `identity_policy`.
pub(super) fn decode_g1_bytes(
    format: SourceGroupEncodingFormat,
    identity_policy: IdentityPointPolicy,
    bytes: &[u8],
) -> GroupValueReturn<Bn254ArkworksG1Element> {
    let point = parse_on_curve_g1(format, bytes)?;
    if point.is_zero() && identity_policy == IdentityPointPolicy::Reject {
        return Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G1,
        });
    }
    Ok(Bn254ArkworksG1Element {
        inner: G1Projective::from(point),
    })
}

/// Decodes and subgroup-verifies a `G2` point under `format` and `identity_policy`.
pub(super) fn decode_g2_bytes(
    format: SourceGroupEncodingFormat,
    identity_policy: IdentityPointPolicy,
    bytes: &[u8],
) -> GroupValueReturn<Bn254ArkworksG2Element> {
    let point = parse_on_twist_g2(format, bytes)?;
    if !is_g2_in_prime_subgroup(&point) {
        return Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        });
    }
    if point.is_zero() && identity_policy == IdentityPointPolicy::Reject {
        return Err(PairingCapabilityError::IdentityPointDisallowed {
            curve: PairingCurveIdentifier::Bn254,
            group: PairingGroupIdentifier::G2,
        });
    }
    Ok(Bn254ArkworksG2Element {
        inner: G2Projective::from(point),
    })
}
