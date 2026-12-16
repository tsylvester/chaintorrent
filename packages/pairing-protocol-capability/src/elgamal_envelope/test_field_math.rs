//! Pure-Rust `#[cfg(test)]` 256-bit prime-field `Fr` arithmetic (`BN254` and `BLS12-381`), zeroize-observed scalar/group elements, and wire codecs for `elgamal_envelope` unit tests.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use std::fmt::{Debug, Formatter};
use std::sync::atomic::{AtomicUsize, Ordering};

use pairing_capability::pairing_trait::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES,
    BLS12_381_G2_EVM_BYTES, BLS12_381_SCALAR_MODULUS_BE, BN254_G1_COMPRESSED_BYTES,
    BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, BN254_SCALAR_MODULUS_BE,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::{InternalDecodedPointDlogReturn, RawBigEndianAddStep};

static ZEROIZED_NONZERO_SCALAR_COUNT: AtomicUsize = AtomicUsize::new(0);

pub(super) fn observed_zeroized_nonzero_scalars() -> usize {
    ZEROIZED_NONZERO_SCALAR_COUNT.load(Ordering::SeqCst)
}

/// Limb-redacting, constant-time-comparable, zeroize-observed `Fr` scalar element (omitting `Default`).
#[derive(Clone)]
pub(super) struct SyntheticScalar {
    pub(super) be_bytes: [u8; SCALAR_CANONICAL_BYTES],
}

impl Debug for SyntheticScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyntheticScalar([REDACTED])")
    }
}

impl ConstantTimeEq for SyntheticScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.be_bytes.ct_eq(&other.be_bytes)
    }
}

impl PartialEq for SyntheticScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SyntheticScalar {}

impl Zeroize for SyntheticScalar {
    fn zeroize(&mut self) {
        let was_nonzero = self.be_bytes != [0_u8; SCALAR_CANONICAL_BYTES];
        self.be_bytes.zeroize();
        if was_nonzero && self.be_bytes == [0_u8; SCALAR_CANONICAL_BYTES] {
            ZEROIZED_NONZERO_SCALAR_COUNT.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for SyntheticScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Cyclic prime-order `G1` element `[d] G1` (omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticG1 {
    pub(super) dlog_be: [u8; SCALAR_CANONICAL_BYTES],
}

/// Cyclic prime-order `G2` element `[d] G2` (omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticG2 {
    pub(super) dlog_be: [u8; SCALAR_CANONICAL_BYTES],
}

pub(super) const fn modulus_for_curve(
    curve: PairingCurveIdentifier,
) -> [u8; SCALAR_CANONICAL_BYTES] {
    match curve {
        PairingCurveIdentifier::Bn254 => BN254_SCALAR_MODULUS_BE,
        PairingCurveIdentifier::Bls12_381 => BLS12_381_SCALAR_MODULUS_BE,
    }
}

pub(super) fn be_less_than(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> bool {
    lhs < rhs
}

pub(super) fn be_add_raw(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> RawBigEndianAddStep {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut carry = 0_u16;
    for rev in 0..SCALAR_CANONICAL_BYTES {
        let idx = SCALAR_CANONICAL_BYTES - 1 - rev;
        let sum = u16::from(lhs[idx]) + u16::from(rhs[idx]) + carry;
        out[idx] = u8::try_from(sum & 0x00FF_u16).expect("low byte fits in u8");
        carry = sum >> 8_u16;
    }
    RawBigEndianAddStep {
        sum: out,
        carry: carry != 0,
    }
}

pub(super) fn be_sub_raw(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut borrow = 0_i16;
    for rev in 0..SCALAR_CANONICAL_BYTES {
        let idx = SCALAR_CANONICAL_BYTES - 1 - rev;
        let diff = i16::from(lhs[idx]) - i16::from(rhs[idx]) - borrow;
        if diff < 0 {
            out[idx] = u8::try_from(diff + 256).expect("adjusted byte fits in u8");
            borrow = 1;
        } else {
            out[idx] = u8::try_from(diff).expect("non-negative byte fits in u8");
            borrow = 0;
        }
    }
    out
}

pub(super) fn mod_add(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let step = be_add_raw(lhs, rhs);
    if step.carry || !be_less_than(&step.sum, modulus) {
        be_sub_raw(&step.sum, modulus)
    } else {
        step.sum
    }
}

pub(super) fn mod_sub(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    if lhs >= rhs {
        be_sub_raw(lhs, rhs)
    } else {
        let diff = be_sub_raw(rhs, lhs);
        be_sub_raw(modulus, &diff)
    }
}

pub(super) fn mod_neg(
    val: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    if *val == [0_u8; SCALAR_CANONICAL_BYTES] {
        [0_u8; SCALAR_CANONICAL_BYTES]
    } else {
        be_sub_raw(modulus, val)
    }
}

pub(super) fn mod_mul(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for &byte in rhs {
        for bit_rev in 0..8_u8 {
            acc = mod_add(&acc, &acc, modulus);
            let bit = (byte >> (7_u8 - bit_rev)) & 1_u8;
            if bit == 1_u8 {
                acc = mod_add(&acc, lhs, modulus);
            }
        }
    }
    acc
}

pub(super) fn mod_reduce_arbitrary_be(
    input: &[u8],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for &byte in input {
        for bit_rev in 0..8_u8 {
            acc = mod_add(&acc, &acc, modulus);
            let bit = (byte >> (7_u8 - bit_rev)) & 1_u8;
            if bit == 1_u8 {
                let mut one = [0_u8; SCALAR_CANONICAL_BYTES];
                one[SCALAR_CANONICAL_BYTES - 1] = 1_u8;
                acc = mod_add(&acc, &one, modulus);
            }
        }
    }
    acc
}

pub(super) fn mod_pow(
    base: &[u8; SCALAR_CANONICAL_BYTES],
    exp: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut result = [0_u8; SCALAR_CANONICAL_BYTES];
    result[SCALAR_CANONICAL_BYTES - 1] = 1_u8;
    for &byte in exp {
        for bit_rev in 0..8_u8 {
            result = mod_mul(&result, &result, modulus);
            let bit = (byte >> (7_u8 - bit_rev)) & 1_u8;
            if bit == 1_u8 {
                result = mod_mul(&result, base, modulus);
            }
        }
    }
    result
}

pub(super) fn mod_inv(
    val: &[u8; SCALAR_CANONICAL_BYTES],
    modulus: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut two = [0_u8; SCALAR_CANONICAL_BYTES];
    two[SCALAR_CANONICAL_BYTES - 1] = 2_u8;
    let exp = be_sub_raw(modulus, &two);
    mod_pow(val, &exp, modulus)
}

/// Marker byte pattern producing a cofactor-coset rejection in `decode_cyclic_point`.
pub(super) fn cofactor_coset_evm_point_bytes(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
) -> Vec<u8> {
    let len = match group {
        PairingGroupIdentifier::G1 => {
            curve.g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile)
        }
        PairingGroupIdentifier::G2 => {
            curve.g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile)
        }
    };
    let mut out = vec![0_u8; len];
    out[31] = 0x01;
    out[len - 1] = 0xFE;
    out
}

pub(super) fn encode_cyclic_point(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    format: SourceGroupEncodingFormat,
    dlog_be: &[u8; SCALAR_CANONICAL_BYTES],
) -> Vec<u8> {
    let modulus = modulus_for_curve(curve);
    let is_zero = *dlog_be == [0_u8; SCALAR_CANONICAL_BYTES];
    let neg_d = mod_neg(dlog_be, &modulus);
    let min_x = if dlog_be <= &neg_d { *dlog_be } else { neg_d };
    let sign = dlog_be > &neg_d;
    match (curve, group, format) {
        (
            PairingCurveIdentifier::Bn254,
            PairingGroupIdentifier::G1,
            SourceGroupEncodingFormat::EvmPrecompile,
        ) => {
            let mut out = vec![0_u8; BN254_G1_EVM_BYTES];
            if !is_zero {
                out[0..32].copy_from_slice(&min_x);
                out[32..64].copy_from_slice(dlog_be);
            }
            out
        }
        (
            PairingCurveIdentifier::Bn254,
            PairingGroupIdentifier::G2,
            SourceGroupEncodingFormat::EvmPrecompile,
        ) => {
            let mut out = vec![0_u8; BN254_G2_EVM_BYTES];
            if !is_zero {
                out[32..64].copy_from_slice(&min_x);
                out[96..128].copy_from_slice(dlog_be);
            }
            out
        }
        (
            PairingCurveIdentifier::Bls12_381,
            PairingGroupIdentifier::G1,
            SourceGroupEncodingFormat::EvmPrecompile,
        ) => {
            let mut out = vec![0_u8; BLS12_381_G1_EVM_BYTES];
            if !is_zero {
                out[32..64].copy_from_slice(&min_x);
                out[96..128].copy_from_slice(dlog_be);
            }
            out
        }
        (
            PairingCurveIdentifier::Bls12_381,
            PairingGroupIdentifier::G2,
            SourceGroupEncodingFormat::EvmPrecompile,
        ) => {
            let mut out = vec![0_u8; BLS12_381_G2_EVM_BYTES];
            if !is_zero {
                out[32..64].copy_from_slice(&min_x);
                out[96..128].copy_from_slice(dlog_be);
                out[160..192].copy_from_slice(&min_x);
                out[224..256].copy_from_slice(dlog_be);
            }
            out
        }
        (
            PairingCurveIdentifier::Bn254,
            PairingGroupIdentifier::G1,
            SourceGroupEncodingFormat::Compressed,
        ) => {
            let mut out = vec![0_u8; BN254_G1_COMPRESSED_BYTES];
            if is_zero {
                out[0] = 0x80;
            } else {
                out.copy_from_slice(&min_x);
                if sign {
                    out[0] |= 0x40;
                }
            }
            out
        }
        (
            PairingCurveIdentifier::Bn254,
            PairingGroupIdentifier::G2,
            SourceGroupEncodingFormat::Compressed,
        ) => {
            let mut out = vec![0_u8; BN254_G2_COMPRESSED_BYTES];
            if is_zero {
                out[0] = 0x80;
            } else {
                out[0..32].copy_from_slice(&min_x);
                if sign {
                    out[0] |= 0x40;
                }
            }
            out
        }
        (
            PairingCurveIdentifier::Bls12_381,
            PairingGroupIdentifier::G1,
            SourceGroupEncodingFormat::Compressed,
        ) => {
            let mut out = vec![0_u8; BLS12_381_G1_COMPRESSED_BYTES];
            if is_zero {
                out[0] = 0xC0;
            } else {
                out[16..48].copy_from_slice(&min_x);
                out[0] = if sign { 0xA0 } else { 0x80 };
            }
            out
        }
        (
            PairingCurveIdentifier::Bls12_381,
            PairingGroupIdentifier::G2,
            SourceGroupEncodingFormat::Compressed,
        ) => {
            let mut out = vec![0_u8; BLS12_381_G2_COMPRESSED_BYTES];
            if is_zero {
                out[0] = 0xC0;
            } else {
                out[16..48].copy_from_slice(&min_x);
                out[0] = if sign { 0xA0 } else { 0x80 };
            }
            out
        }
    }
}

pub(super) fn decode_cyclic_point(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    format: SourceGroupEncodingFormat,
    identity_policy: IdentityPointPolicy,
    bytes: &[u8],
) -> InternalDecodedPointDlogReturn {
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
    match format {
        SourceGroupEncodingFormat::EvmPrecompile => {
            if curve == PairingCurveIdentifier::Bls12_381 {
                for word in bytes.as_chunks::<64>().0 {
                    if word[..16].iter().any(|&b| b != 0) {
                        return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                            curve,
                            group,
                            format,
                        });
                    }
                }
            }
            if bytes.iter().all(|&b| b == 0) {
                return match identity_policy {
                    IdentityPointPolicy::Allow => Ok([0_u8; SCALAR_CANONICAL_BYTES]),
                    IdentityPointPolicy::Reject => {
                        Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
                    }
                };
            }
            if bytes == cofactor_coset_evm_point_bytes(curve, group).as_slice() {
                return Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve, group });
            }
            let (x_slice, d_slice) = match (curve, group) {
                (PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G1) => {
                    (&bytes[0..32], &bytes[32..64])
                }
                (PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G2)
                | (PairingCurveIdentifier::Bls12_381, PairingGroupIdentifier::G1) => {
                    if bytes[0..32].iter().any(|&b| b != 0) || bytes[64..96].iter().any(|&b| b != 0)
                    {
                        return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
                    }
                    (&bytes[32..64], &bytes[96..128])
                }
                (PairingCurveIdentifier::Bls12_381, PairingGroupIdentifier::G2) => {
                    if bytes[0..32].iter().any(|&b| b != 0)
                        || bytes[64..96].iter().any(|&b| b != 0)
                        || bytes[128..160].iter().any(|&b| b != 0)
                        || bytes[192..224].iter().any(|&b| b != 0)
                        || bytes[32..64] != bytes[160..192]
                        || bytes[96..128] != bytes[224..256]
                    {
                        return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
                    }
                    (&bytes[32..64], &bytes[96..128])
                }
            };
            let x_arr = <[u8; 32]>::try_from(x_slice).expect("32-byte x slice");
            let d_arr = <[u8; 32]>::try_from(d_slice).expect("32-byte d slice");
            if !be_less_than(&x_arr, &modulus) || !be_less_than(&d_arr, &modulus) {
                return Err(PairingCapabilityError::CoordinateOutOfField { curve, group });
            }
            if d_arr == [0_u8; 32] {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            let neg_d = mod_neg(&d_arr, &modulus);
            let expected_x = if d_arr <= neg_d { d_arr } else { neg_d };
            if x_arr != expected_x {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            Ok(d_arr)
        }
        SourceGroupEncodingFormat::Compressed => {
            let (is_inf, sign, x_arr) = match curve {
                PairingCurveIdentifier::Bn254 => {
                    let flags = bytes[0] & 0xC0;
                    if flags == 0x80 {
                        if bytes[1..].iter().any(|&b| b != 0) || (bytes[0] & 0x3F) != 0 {
                            return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                                curve,
                                group,
                                format,
                            });
                        }
                        (true, false, [0_u8; 32])
                    } else {
                        let mut x = [0_u8; 32];
                        x.copy_from_slice(&bytes[0..32]);
                        let s = (x[0] & 0x40) != 0;
                        x[0] &= 0x3F;
                        (false, s, x)
                    }
                }
                PairingCurveIdentifier::Bls12_381 => {
                    if bytes[0] == 0xC0 {
                        (true, false, [0_u8; 32])
                    } else if bytes[0] == 0x80 || bytes[0] == 0xA0 {
                        let x = <[u8; 32]>::try_from(&bytes[16..48]).expect("32-byte x");
                        (false, bytes[0] == 0xA0, x)
                    } else {
                        return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                            curve,
                            group,
                            format,
                        });
                    }
                }
            };
            if is_inf {
                return match identity_policy {
                    IdentityPointPolicy::Allow => Ok([0_u8; 32]),
                    IdentityPointPolicy::Reject => {
                        Err(PairingCapabilityError::IdentityPointDisallowed { curve, group })
                    }
                };
            }
            if x_arr == [0_u8; 32] || !be_less_than(&x_arr, &modulus) {
                return Err(PairingCapabilityError::CoordinateOutOfField { curve, group });
            }
            let neg_x = mod_neg(&x_arr, &modulus);
            let d = if sign { neg_x } else { x_arr };
            Ok(d)
        }
    }
}
