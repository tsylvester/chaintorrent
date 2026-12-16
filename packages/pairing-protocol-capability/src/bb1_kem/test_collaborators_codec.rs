//! `#[cfg(test)]` prime-field modular arithmetic, cyclic element types, and wire-codec helpers for [`super::test_collaborators::TestCyclicPairingCapability`].

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use std::fmt::{Debug, Formatter};

use pairing_capability::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, CheckSubgroupParams, CheckSubgroupReturn,
    CheckSubgroupSuccessReturn, DecodePointParams, EncodedPointPayload, IdentityPointPolicy,
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
    SourceGroupEncodingFormat,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

const OFF_CURVE_TAG_MARKER: u8 = 0xFF;
const OUTSIDE_SUBGROUP_TAG_MARKER: u8 = 0xFE;
const G1_TAG_MARKER: u8 = 0x01;
const G2_TAG_MARKER: u8 = 0x02;

pub(super) const fn modulus_for_curve(
    curve: PairingCurveIdentifier,
) -> [u8; SCALAR_CANONICAL_BYTES] {
    match curve {
        PairingCurveIdentifier::Bn254 => BN254_SCALAR_MODULUS_BE,
        PairingCurveIdentifier::Bls12_381 => BLS12_381_SCALAR_MODULUS_BE,
    }
}

fn sub_be_32(
    lhs: [u8; SCALAR_CANONICAL_BYTES],
    rhs: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut borrow: i16 = 0;
    for rev in 0..SCALAR_CANONICAL_BYTES {
        let idx = SCALAR_CANONICAL_BYTES - 1 - rev;
        let diff = i16::from(lhs[idx]) - i16::from(rhs[idx]) - borrow;
        if diff < 0 {
            out[idx] = u8::try_from(diff + 256).expect("adjusted byte in 0..256");
            borrow = 1;
        } else {
            out[idx] = u8::try_from(diff).expect("non-negative byte in 0..256");
            borrow = 0;
        }
    }
    out
}

pub(super) fn add_mod_32(
    lhs: [u8; SCALAR_CANONICAL_BYTES],
    rhs: [u8; SCALAR_CANONICAL_BYTES],
    modulus: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut carry: u16 = 0;
    for rev in 0..SCALAR_CANONICAL_BYTES {
        let idx = SCALAR_CANONICAL_BYTES - 1 - rev;
        let sum = u16::from(lhs[idx]) + u16::from(rhs[idx]) + carry;
        out[idx] = u8::try_from(sum & 0xFF).expect("masked byte fits in u8");
        carry = sum >> 8;
    }
    if carry != 0 || out >= modulus {
        sub_be_32(out, modulus)
    } else {
        out
    }
}

pub(super) fn neg_mod_32(
    value: [u8; SCALAR_CANONICAL_BYTES],
    modulus: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    if value == [0_u8; SCALAR_CANONICAL_BYTES] {
        [0_u8; SCALAR_CANONICAL_BYTES]
    } else {
        sub_be_32(modulus, value)
    }
}

pub(super) fn mul_mod_32(
    lhs: [u8; SCALAR_CANONICAL_BYTES],
    rhs: [u8; SCALAR_CANONICAL_BYTES],
    modulus: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for byte in rhs {
        for shift in (0..8).rev() {
            acc = add_mod_32(acc, acc, modulus);
            if ((byte >> shift) & 1) == 1 {
                acc = add_mod_32(acc, lhs, modulus);
            }
        }
    }
    acc
}

pub(super) fn reduce_bytes_mod_32(
    bytes: &[u8],
    modulus: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut one = [0_u8; SCALAR_CANONICAL_BYTES];
    one[SCALAR_CANONICAL_BYTES - 1] = 1;
    for &byte in bytes {
        for shift in (0..8).rev() {
            acc = add_mod_32(acc, acc, modulus);
            if ((byte >> shift) & 1) == 1 {
                acc = add_mod_32(acc, one, modulus);
            }
        }
    }
    acc
}

pub(super) fn inv_mod_32(
    value: [u8; SCALAR_CANONICAL_BYTES],
    modulus: [u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut two = [0_u8; SCALAR_CANONICAL_BYTES];
    two[SCALAR_CANONICAL_BYTES - 1] = 2;
    let exp = sub_be_32(modulus, two);
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    acc[SCALAR_CANONICAL_BYTES - 1] = 1;
    for byte in exp {
        for shift in (0..8).rev() {
            acc = mul_mod_32(acc, acc, modulus);
            if ((byte >> shift) & 1) == 1 {
                acc = mul_mod_32(acc, value, modulus);
            }
        }
    }
    acc
}

/// Redacted, constant-time-comparable, zeroize-on-drop `Fr` test scalar (omitting `Default`).
#[derive(Clone)]
pub(super) struct TestScalar {
    pub(super) bytes: [u8; SCALAR_CANONICAL_BYTES],
}

impl Debug for TestScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestScalar([REDACTED])")
    }
}

impl ConstantTimeEq for TestScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for TestScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for TestScalar {}

impl Zeroize for TestScalar {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for TestScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Prime-order `G1` cyclic model element `[d] G1` (omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestG1 {
    pub(super) dlog: [u8; SCALAR_CANONICAL_BYTES],
}

/// Prime-order `G2` cyclic model element `[d] G2` (omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestG2 {
    pub(super) dlog: [u8; SCALAR_CANONICAL_BYTES],
}

/// Closed fault injection selector for [`super::test_collaborators::TestCyclicPairingCapability`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestPairingFault {
    /// Conformant prime-order bilinear behavior.
    Healthy,
    /// Reports the opposite curve in `declaration`.
    WrongDeclarationCurve,
    /// Corrupts `g2_mul` by adding `[1] G2`.
    CorruptG2Mul,
    /// Suppresses `g1_is_identity` so identity points appear non-identity.
    SuppressG1IdentityCheck,
    /// Corrupts `encode_pairing_product` on 2-pair decapsulation calls.
    CorruptTwoPairTargetEncoding,
    /// Corrupts `g2_add` once the `0`-based `g2_add` invocation count reaches `start_call`.
    CorruptG2AddFromCall(usize),
    /// Forces `pairing_product_is_one` to return `Ok(true)` regardless of operands.
    AlwaysAcceptPairingCheck,
    /// Forces `pairing_product_is_one` to return `Ok(false)` regardless of operands.
    AlwaysRejectPairingCheck,
}

pub(super) fn off_curve_evm_bytes(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
) -> Vec<u8> {
    let width = match group {
        PairingGroupIdentifier::G1 => {
            curve.g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile)
        }
        PairingGroupIdentifier::G2 => {
            curve.g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile)
        }
    };
    let mut out = vec![0_u8; width];
    match curve {
        PairingCurveIdentifier::Bn254 => {
            out[31] = OFF_CURVE_TAG_MARKER;
            out[width - 1] = 1;
        }
        PairingCurveIdentifier::Bls12_381 => {
            out[63] = OFF_CURVE_TAG_MARKER;
            out[width - 1] = 1;
        }
    }
    out
}

pub(super) fn off_curve_compressed_bytes(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
) -> Vec<u8> {
    let width = match group {
        PairingGroupIdentifier::G1 => {
            curve.g1_encoded_byte_length(SourceGroupEncodingFormat::Compressed)
        }
        PairingGroupIdentifier::G2 => {
            curve.g2_encoded_byte_length(SourceGroupEncodingFormat::Compressed)
        }
    };
    let mut out = vec![0_u8; width];
    match curve {
        PairingCurveIdentifier::Bn254 => {
            out[0] = 0x3F;
            out[width - 1] = OFF_CURVE_TAG_MARKER;
        }
        PairingCurveIdentifier::Bls12_381 => {
            out[0] = 0x80;
            out[15] = OFF_CURVE_TAG_MARKER;
            out[width - 1] = 1;
        }
    }
    out
}

pub(super) fn encode_test_point(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    format: SourceGroupEncodingFormat,
    dlog: [u8; SCALAR_CANONICAL_BYTES],
) -> Vec<u8> {
    let width = match group {
        PairingGroupIdentifier::G1 => curve.g1_encoded_byte_length(format),
        PairingGroupIdentifier::G2 => curve.g2_encoded_byte_length(format),
    };
    let is_zero = dlog == [0_u8; SCALAR_CANONICAL_BYTES];
    let tag_marker = match group {
        PairingGroupIdentifier::G1 => G1_TAG_MARKER,
        PairingGroupIdentifier::G2 => G2_TAG_MARKER,
    };
    let mut out = vec![0_u8; width];
    match (curve, format) {
        (PairingCurveIdentifier::Bn254, SourceGroupEncodingFormat::EvmPrecompile) => {
            if !is_zero {
                match group {
                    PairingGroupIdentifier::G1 => {
                        out[31] = tag_marker;
                        out[32..64].copy_from_slice(&dlog);
                    }
                    PairingGroupIdentifier::G2 => {
                        out[63] = tag_marker;
                        out[96..128].copy_from_slice(&dlog);
                    }
                }
            }
        }
        (PairingCurveIdentifier::Bls12_381, SourceGroupEncodingFormat::EvmPrecompile) => {
            if !is_zero {
                out[63] = tag_marker;
                out[width - 32..width].copy_from_slice(&dlog);
            }
        }
        (PairingCurveIdentifier::Bn254, SourceGroupEncodingFormat::Compressed) => {
            if is_zero {
                out[0] = 0x80;
            } else {
                match group {
                    PairingGroupIdentifier::G1 => {
                        out.copy_from_slice(&dlog);
                    }
                    PairingGroupIdentifier::G2 => {
                        out[31] = tag_marker;
                        out[32..64].copy_from_slice(&dlog);
                    }
                }
            }
        }
        (PairingCurveIdentifier::Bls12_381, SourceGroupEncodingFormat::Compressed) => {
            if is_zero {
                out[0] = 0xC0;
            } else {
                out[0] = 0x80;
                out[15] = tag_marker;
                out[width - 32..width].copy_from_slice(&dlog);
            }
        }
    }
    out
}

enum ParsedPoint {
    PrimeSubgroup([u8; SCALAR_CANONICAL_BYTES]),
    OutsideSubgroup,
}

fn extract_nonzero_prime_dlog(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    modulus: [u8; SCALAR_CANONICAL_BYTES],
    tail_bytes: &[u8],
) -> Result<ParsedPoint, PairingCapabilityError> {
    let mut dlog = [0_u8; SCALAR_CANONICAL_BYTES];
    dlog.copy_from_slice(tail_bytes);
    if dlog == [0_u8; SCALAR_CANONICAL_BYTES] || dlog >= modulus {
        return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
    }
    Ok(ParsedPoint::PrimeSubgroup(dlog))
}

fn decode_test_point(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    format: SourceGroupEncodingFormat,
    bytes: &[u8],
) -> Result<ParsedPoint, PairingCapabilityError> {
    let expected_bytes = match group {
        PairingGroupIdentifier::G1 => curve.g1_encoded_byte_length(format),
        PairingGroupIdentifier::G2 => curve.g2_encoded_byte_length(format),
    };
    if bytes.len() != expected_bytes {
        return Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format,
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }
    let modulus = modulus_for_curve(curve);
    let expected_tag = match group {
        PairingGroupIdentifier::G1 => G1_TAG_MARKER,
        PairingGroupIdentifier::G2 => G2_TAG_MARKER,
    };
    let tail_dlog = &bytes[expected_bytes - 32..expected_bytes];
    match (curve, format) {
        (PairingCurveIdentifier::Bn254, SourceGroupEncodingFormat::EvmPrecompile) => {
            if bytes.iter().all(|&b| b == 0) {
                return Ok(ParsedPoint::PrimeSubgroup([0_u8; SCALAR_CANONICAL_BYTES]));
            }
            let tag_pos = match group {
                PairingGroupIdentifier::G1 => 31,
                PairingGroupIdentifier::G2 => 63,
            };
            let observed_tag = bytes[tag_pos];
            if observed_tag == OUTSIDE_SUBGROUP_TAG_MARKER {
                return Ok(ParsedPoint::OutsideSubgroup);
            }
            if observed_tag != expected_tag {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            extract_nonzero_prime_dlog(curve, group, modulus, tail_dlog)
        }
        (PairingCurveIdentifier::Bls12_381, SourceGroupEncodingFormat::EvmPrecompile) => {
            for chunk in bytes.as_chunks::<64>().0 {
                if chunk[..16].iter().any(|&b| b != 0) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
            }
            if bytes.iter().all(|&b| b == 0) {
                return Ok(ParsedPoint::PrimeSubgroup([0_u8; SCALAR_CANONICAL_BYTES]));
            }
            let observed_tag = bytes[63];
            if observed_tag == OUTSIDE_SUBGROUP_TAG_MARKER {
                return Ok(ParsedPoint::OutsideSubgroup);
            }
            if observed_tag != expected_tag {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            extract_nonzero_prime_dlog(curve, group, modulus, tail_dlog)
        }
        (PairingCurveIdentifier::Bn254, SourceGroupEncodingFormat::Compressed) => {
            if bytes[0] == 0x80 && bytes[1..].iter().all(|&b| b == 0) {
                return Ok(ParsedPoint::PrimeSubgroup([0_u8; SCALAR_CANONICAL_BYTES]));
            }
            if (bytes[0] & 0xC0) != 0 {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if group == PairingGroupIdentifier::G2 && bytes[31] != expected_tag {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            extract_nonzero_prime_dlog(curve, group, modulus, tail_dlog)
        }
        (PairingCurveIdentifier::Bls12_381, SourceGroupEncodingFormat::Compressed) => {
            if bytes[0] == 0xC0 && bytes[1..].iter().all(|&b| b == 0) {
                return Ok(ParsedPoint::PrimeSubgroup([0_u8; SCALAR_CANONICAL_BYTES]));
            }
            if bytes[0] != 0x80 {
                return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                    curve,
                    group,
                    format,
                });
            }
            if bytes[15] == OUTSIDE_SUBGROUP_TAG_MARKER {
                return Ok(ParsedPoint::OutsideSubgroup);
            }
            if bytes[15] != expected_tag {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            extract_nonzero_prime_dlog(curve, group, modulus, tail_dlog)
        }
    }
}

pub(super) fn check_subgroup_for_group(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    params: CheckSubgroupParams,
    payload: EncodedPointPayload<'_>,
) -> CheckSubgroupReturn {
    let in_prime_subgroup = matches!(
        decode_test_point(curve, group, params.format, payload.bytes)?,
        ParsedPoint::PrimeSubgroup(_)
    );
    Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })
}

pub(super) fn decode_subgroup_dlog(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    params: DecodePointParams,
    payload: EncodedPointPayload<'_>,
) -> Result<[u8; SCALAR_CANONICAL_BYTES], PairingCapabilityError> {
    match decode_test_point(curve, group, params.format, payload.bytes)? {
        ParsedPoint::OutsideSubgroup => {
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group })
        }
        ParsedPoint::PrimeSubgroup(dlog) => {
            if params.identity_policy == IdentityPointPolicy::Reject
                && dlog == [0_u8; SCALAR_CANONICAL_BYTES]
            {
                Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
            } else {
                Ok(dlog)
            }
        }
    }
}
