//! `#[cfg(test)]` cyclic `BN254` `r`-torsion element types and wire codecs for [`super::test_synthetic_model`].

#![allow(clippy::arithmetic_side_effects)]

use std::fmt::{Debug, Formatter};

use num_bigint::BigUint;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::{
    BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES,
    BN254_SCALAR_MODULUS_BE, BN254_TARGET_GROUP_BYTES, IdentityPointPolicy,
    MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat,
};
use super::interface_capability::PairingTerm;

const BN254_BASE_FIELD_MODULUS_BE: [u8; SCALAR_CANONICAL_BYTES] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

/// On-twist `BN254` `G2` cofactor-coset fixture (`128` bytes `EvmPrecompile`).
pub(super) const SYNTHETIC_G2_COSET_EVM_BYTES: [u8; BN254_G2_EVM_BYTES] = {
    let mut out = [0_u8; BN254_G2_EVM_BYTES];
    out[31] = 1;
    out[63] = 1;
    out[127] = 2;
    out
};

/// Closed fault injection selector for exercising conformance and parity failure branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SyntheticFault {
    /// Conformant `BN254` prime-order bilinear behavior.
    Healthy,
    /// Reports `BLS12-381` declaration instead of `BN254`.
    WrongDeclaration,
    /// Corrupts `scalar_add` by adding `1 mod r`.
    CorruptScalarAddition,
    /// Corrupts `encode_scalar` by flipping the low bit.
    CorruptScalarEncoding,
    /// Corrupts `g1_msm` by returning `G1` identity `O`.
    CorruptG1Msm,
    /// Corrupts `encode_g1` by flipping a coordinate byte.
    CorruptG1Encoding,
    /// Accepts cofactor-coset `G2` points as inside the prime subgroup.
    AcceptOutsideSubgroupG2,
    /// Inverts boolean `pairing_product_is_one` verdicts.
    InvertPairingVerdict,
    /// Corrupts `encode_pairing_product` `GT` output bytes.
    CorruptTargetGroupBytes,
}

/// Redacted, constant-time-comparable, zeroize-on-drop `Fr` element (deliberately omitting `Default`).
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
        self.be_bytes.zeroize();
    }
}

impl Drop for SyntheticScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Prime-order `G1` cyclic model element `[d] G1` for `d in [0, r)` (deliberately omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticG1 {
    pub(super) dlog_be: [u8; SCALAR_CANONICAL_BYTES],
}

/// Prime-order `G2` cyclic model element `[d] G2` for `d in [0, r)` (deliberately omitting `Default`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticG2 {
    pub(super) dlog_be: [u8; SCALAR_CANONICAL_BYTES],
}

pub(super) fn scalar_modulus() -> BigUint {
    BigUint::from_bytes_be(&BN254_SCALAR_MODULUS_BE)
}

fn base_modulus() -> BigUint {
    BigUint::from_bytes_be(&BN254_BASE_FIELD_MODULUS_BE)
}

pub(super) fn biguint_to_be_32(value: &BigUint) -> [u8; SCALAR_CANONICAL_BYTES] {
    let raw = value.to_bytes_be();
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    let offset = SCALAR_CANONICAL_BYTES
        .checked_sub(raw.len())
        .expect("reduced residue fits in 32 bytes");
    out[offset..].copy_from_slice(&raw);
    out
}

/// Expected `384`-byte generator pairing `e(G1, G2)` `GT` vector for [`super::test_synthetic_model::SyntheticBn254Capability`].
pub(super) fn synthetic_generator_gt_bytes() -> [u8; BN254_TARGET_GROUP_BYTES] {
    let mut out = [0_u8; BN254_TARGET_GROUP_BYTES];
    out[SCALAR_CANONICAL_BYTES - 1] = 1;
    out[BN254_TARGET_GROUP_BYTES - 1] = 0xA5;
    out
}

pub(super) fn encode_cyclic_point(
    dlog_be: &[u8; SCALAR_CANONICAL_BYTES],
    format: SourceGroupEncodingFormat,
    group: PairingGroupIdentifier,
) -> Vec<u8> {
    let r = scalar_modulus();
    let d = BigUint::from_bytes_be(dlog_be);
    let is_zero = d == BigUint::ZERO;
    match group {
        PairingGroupIdentifier::G1 => match format {
            SourceGroupEncodingFormat::EvmPrecompile => {
                if is_zero {
                    return vec![0_u8; BN254_G1_EVM_BYTES];
                }
                let neg_d = &r - &d;
                let x = if d <= neg_d { d.clone() } else { neg_d };
                let mut out = vec![0_u8; BN254_G1_EVM_BYTES];
                out[..32].copy_from_slice(&biguint_to_be_32(&x));
                out[32..64].copy_from_slice(&biguint_to_be_32(&d));
                out
            }
            SourceGroupEncodingFormat::Compressed => {
                if is_zero {
                    let mut out = vec![0_u8; BN254_G1_COMPRESSED_BYTES];
                    out[0] = 0x80;
                    return out;
                }
                let neg_d = &r - &d;
                let sign = d > neg_d;
                let x = if sign { neg_d } else { d };
                let mut out = biguint_to_be_32(&x).to_vec();
                if sign {
                    out[0] |= 0x40;
                }
                out
            }
        },
        PairingGroupIdentifier::G2 => match format {
            SourceGroupEncodingFormat::EvmPrecompile => {
                if is_zero {
                    return vec![0_u8; BN254_G2_EVM_BYTES];
                }
                let neg_d = &r - &d;
                let x = if d <= neg_d { d.clone() } else { neg_d };
                let mut out = vec![0_u8; BN254_G2_EVM_BYTES];
                out[32..64].copy_from_slice(&biguint_to_be_32(&x));
                out[96..128].copy_from_slice(&biguint_to_be_32(&d));
                out
            }
            SourceGroupEncodingFormat::Compressed => {
                if is_zero {
                    let mut out = vec![0_u8; BN254_G2_COMPRESSED_BYTES];
                    out[0] = 0x80;
                    return out;
                }
                let neg_d = &r - &d;
                let sign = d > neg_d;
                let x = if sign { neg_d } else { d };
                let mut out = vec![0_u8; BN254_G2_COMPRESSED_BYTES];
                out[..32].copy_from_slice(&biguint_to_be_32(&x));
                if sign {
                    out[0] |= 0x40;
                }
                out
            }
        },
    }
}

pub(super) enum DecodedCyclicPoint {
    PrimeTorsion([u8; SCALAR_CANONICAL_BYTES]),
    CofactorCoset,
}

pub(super) fn parse_cyclic_point(
    bytes: &[u8],
    format: SourceGroupEncodingFormat,
    group: PairingGroupIdentifier,
) -> Result<DecodedCyclicPoint, PairingCapabilityError> {
    let curve = PairingCurveIdentifier::Bn254;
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
    let p = base_modulus();
    let r = scalar_modulus();
    let half_r = (&r - BigUint::from(1_u8)) / BigUint::from(2_u8);

    match format {
        SourceGroupEncodingFormat::Compressed => {
            if (bytes[0] & 0x80) != 0 {
                if bytes[0] != 0x80 || bytes[1..].iter().any(|&b| b != 0) {
                    return Err(PairingCapabilityError::MalformedPointEncodingFlags {
                        curve,
                        group,
                        format,
                    });
                }
                return Ok(DecodedCyclicPoint::PrimeTorsion(
                    [0_u8; SCALAR_CANONICAL_BYTES],
                ));
            }
            let sign = (bytes[0] & 0x40) != 0;
            let mut x_raw = [0_u8; SCALAR_CANONICAL_BYTES];
            x_raw.copy_from_slice(&bytes[..32]);
            x_raw[0] &= 0x3f;
            let x = BigUint::from_bytes_be(&x_raw);
            if x >= p {
                return Err(PairingCapabilityError::CoordinateOutOfField { curve, group });
            }
            if group == PairingGroupIdentifier::G2 {
                let x_c0 = BigUint::from_bytes_be(&bytes[32..64]);
                if x_c0 >= p {
                    return Err(PairingCapabilityError::CoordinateOutOfField { curve, group });
                }
                if x_c0 != BigUint::ZERO {
                    return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
                }
            }
            if x == BigUint::ZERO || x > half_r {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            let d = if sign { &r - &x } else { x };
            Ok(DecodedCyclicPoint::PrimeTorsion(biguint_to_be_32(&d)))
        }
        SourceGroupEncodingFormat::EvmPrecompile => {
            if bytes.iter().all(|&b| b == 0) {
                return Ok(DecodedCyclicPoint::PrimeTorsion(
                    [0_u8; SCALAR_CANONICAL_BYTES],
                ));
            }
            if group == PairingGroupIdentifier::G2 && bytes == SYNTHETIC_G2_COSET_EVM_BYTES {
                return Ok(DecodedCyclicPoint::CofactorCoset);
            }
            let (limbs, _) = bytes.as_chunks::<SCALAR_CANONICAL_BYTES>();
            for limb in limbs {
                if BigUint::from_bytes_be(limb) >= p {
                    return Err(PairingCapabilityError::CoordinateOutOfField { curve, group });
                }
            }
            let x = match group {
                PairingGroupIdentifier::G1 => BigUint::from_bytes_be(&bytes[..32]),
                PairingGroupIdentifier::G2 => {
                    if bytes[..32].iter().any(|&b| b != 0) || bytes[64..96].iter().any(|&b| b != 0)
                    {
                        return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
                    }
                    BigUint::from_bytes_be(&bytes[32..64])
                }
            };
            let y = match group {
                PairingGroupIdentifier::G1 => BigUint::from_bytes_be(&bytes[32..64]),
                PairingGroupIdentifier::G2 => BigUint::from_bytes_be(&bytes[96..128]),
            };
            if x == BigUint::ZERO || x > half_r || (y != x && y != (&r - &x)) {
                return Err(PairingCapabilityError::PointNotOnCurve { curve, group });
            }
            Ok(DecodedCyclicPoint::PrimeTorsion(biguint_to_be_32(&y)))
        }
    }
}

pub(super) fn dlog_add(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let sum = (BigUint::from_bytes_be(lhs) + BigUint::from_bytes_be(rhs)) % scalar_modulus();
    biguint_to_be_32(&sum)
}

pub(super) fn dlog_mul(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> [u8; SCALAR_CANONICAL_BYTES] {
    let prod = (BigUint::from_bytes_be(lhs) * BigUint::from_bytes_be(rhs)) % scalar_modulus();
    biguint_to_be_32(&prod)
}

pub(super) fn eval_pairing_dlog(
    terms: &[PairingTerm<SyntheticG1, SyntheticG2>],
) -> Result<BigUint, PairingCapabilityError> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    let r = scalar_modulus();
    let mut total = BigUint::ZERO;
    for term in terms {
        total = (total
            + BigUint::from_bytes_be(&term.g1.dlog_be) * BigUint::from_bytes_be(&term.g2.dlog_be))
            % &r;
    }
    Ok(total)
}

pub(super) fn decode_cyclic_dlog(
    bytes: &[u8],
    format: SourceGroupEncodingFormat,
    identity_policy: IdentityPointPolicy,
    group: PairingGroupIdentifier,
    accept_outside_g2: bool,
) -> Result<[u8; SCALAR_CANONICAL_BYTES], PairingCapabilityError> {
    match parse_cyclic_point(bytes, format, group)? {
        DecodedCyclicPoint::CofactorCoset => {
            if group == PairingGroupIdentifier::G2 && accept_outside_g2 {
                let mut dlog_be = [0_u8; SCALAR_CANONICAL_BYTES];
                dlog_be[SCALAR_CANONICAL_BYTES - 1] = 1;
                return Ok(dlog_be);
            }
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group,
            })
        }
        DecodedCyclicPoint::PrimeTorsion(dlog_be) => {
            if identity_policy == IdentityPointPolicy::Reject
                && dlog_be == [0_u8; SCALAR_CANONICAL_BYTES]
            {
                return Err(PairingCapabilityError::IdentityPointDisallowed {
                    curve: PairingCurveIdentifier::Bn254,
                    group,
                });
            }
            Ok(dlog_be)
        }
    }
}
