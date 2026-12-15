//! `Bn254ArkworksScalar` trait implementations and constant-time `Fr` codec, wide-reduction, and custody helpers.

use core::ops::{Add, Mul};
use std::fmt::{Debug, Formatter};

use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, BigInt, Field, PrimeField};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, PairingCapabilityError, PairingCurveIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarValueReturn, ScalarZeroPolicy, SecretMaterialReturn,
    WIDE_SCALAR_REDUCTION_BYTES,
};

use super::interface::Bn254ArkworksScalar;

/// Serializes an `ark_bn254::Fr` residue into its canonical `32`-byte big-endian representation and scrubs transient limbs.
pub(super) fn fr_to_be_bytes(scalar: &Fr) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bigint = scalar.into_bigint();
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    out[0..8].copy_from_slice(&bigint.0[3].to_be_bytes());
    out[8..16].copy_from_slice(&bigint.0[2].to_be_bytes());
    out[16..24].copy_from_slice(&bigint.0[1].to_be_bytes());
    out[24..32].copy_from_slice(&bigint.0[0].to_be_bytes());
    bigint.0.zeroize();
    out
}

/// Converts a `32`-byte big-endian array into `4` little-endian `u64` limbs.
pub(super) fn be_32_to_u64_limbs(bytes: &[u8; SCALAR_CANONICAL_BYTES]) -> [u64; 4] {
    let limb3 = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let limb2 = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let limb1 = u64::from_be_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let limb0 = u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    [limb0, limb1, limb2, limb3]
}

/// Evaluates constant-time unsigned big-endian strict inequality `lhs < rhs` across `32` bytes.
pub(super) fn ct_be_32_lt(
    lhs: &[u8; SCALAR_CANONICAL_BYTES],
    rhs: &[u8; SCALAR_CANONICAL_BYTES],
) -> Choice {
    let mut borrow: u8 = 0;
    for (lhs_byte, rhs_byte) in lhs.iter().rev().zip(rhs.iter().rev()) {
        let diff = u16::from(*lhs_byte)
            .wrapping_sub(u16::from(*rhs_byte))
            .wrapping_sub(u16::from(borrow));
        borrow = diff.to_be_bytes()[0] & 1_u8;
    }
    let choice = Choice::from(borrow);
    borrow.zeroize();
    choice
}

impl Debug for Bn254ArkworksScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bn254ArkworksScalar([REDACTED])")
    }
}

impl ConstantTimeEq for Bn254ArkworksScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut lhs_bytes = fr_to_be_bytes(&self.inner);
        let mut rhs_bytes = fr_to_be_bytes(&other.inner);
        let eq_choice = lhs_bytes.as_slice().ct_eq(rhs_bytes.as_slice());
        lhs_bytes.zeroize();
        rhs_bytes.zeroize();
        eq_choice
    }
}

impl PartialEq for Bn254ArkworksScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for Bn254ArkworksScalar {}

impl Zeroize for Bn254ArkworksScalar {
    fn zeroize(&mut self) {
        self.inner.0.0.zeroize();
    }
}

impl Drop for Bn254ArkworksScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Bn254ArkworksScalar {}

/// Evaluates `scalar == 0 mod r` in constant time across all `32` canonical bytes.
pub(super) fn ct_is_zero_scalar(scalar: &Bn254ArkworksScalar) -> bool {
    let zero = Bn254ArkworksScalar { inner: Fr::ZERO };
    bool::from(scalar.ct_eq(&zero))
}

/// Computes `scalar^{-1} mod r`, refusing `0 mod r` in constant time.
pub(super) fn invert_scalar(
    scalar: &Bn254ArkworksScalar,
) -> ScalarValueReturn<Bn254ArkworksScalar> {
    if ct_is_zero_scalar(scalar) {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    }
    let Some(inverted) = scalar.inner.inverse() else {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    };
    Ok(Bn254ArkworksScalar { inner: inverted })
}

/// Decodes a canonical `32`-byte big-endian scalar `< r` subject to `zero_policy`.
pub(super) fn decode_scalar_slice(
    zero_policy: ScalarZeroPolicy,
    bytes: &[u8],
) -> ScalarValueReturn<Bn254ArkworksScalar> {
    let Ok(fixed) = <&[u8; SCALAR_CANONICAL_BYTES]>::try_from(bytes) else {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: bytes.len(),
        });
    };
    if !bool::from(ct_be_32_lt(fixed, &BN254_SCALAR_MODULUS_BE)) {
        return Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bn254,
        });
    }
    let zero_ref = [0_u8; SCALAR_CANONICAL_BYTES];
    let is_zero = bool::from(fixed.as_slice().ct_eq(zero_ref.as_slice()));
    if zero_policy == ScalarZeroPolicy::Reject && is_zero {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    }
    let mut limbs = be_32_to_u64_limbs(fixed);
    let maybe_fr = Fr::from_bigint(BigInt(limbs));
    limbs.zeroize();
    let Some(inner) = maybe_fr else {
        return Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bn254,
        });
    };
    Ok(Bn254ArkworksScalar { inner })
}

fn fr_from_low_16_be_bytes(chunk_16: &[u8]) -> Fr {
    let mut padded = [0_u8; SCALAR_CANONICAL_BYTES];
    padded[16..SCALAR_CANONICAL_BYTES].copy_from_slice(chunk_16);
    let mut limbs = be_32_to_u64_limbs(&padded);
    padded.zeroize();
    let value = Fr::from_bigint(BigInt(limbs)).unwrap_or(Fr::ZERO);
    limbs.zeroize();
    value
}

fn fr_two_pow_128() -> Fr {
    let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    bytes[15] = 1_u8;
    let limbs = be_32_to_u64_limbs(&bytes);
    Fr::from_bigint(BigInt(limbs)).unwrap_or(Fr::ZERO)
}

/// Reduces a `64`-byte big-endian integer modulo `r` in constant time subject to `zero_policy`.
pub(super) fn reduce_wide_scalar_slice(
    zero_policy: ScalarZeroPolicy,
    wide_bytes: &[u8],
) -> ScalarValueReturn<Bn254ArkworksScalar> {
    let Ok(fixed) = <&[u8; WIDE_SCALAR_REDUCTION_BYTES]>::try_from(wide_bytes) else {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: wide_bytes.len(),
        });
    };
    let radix = fr_two_pow_128();
    let mut w3 = fr_from_low_16_be_bytes(&fixed[0..16]);
    let mut w2 = fr_from_low_16_be_bytes(&fixed[16..32]);
    let mut w1 = fr_from_low_16_be_bytes(&fixed[32..48]);
    let mut w0 = fr_from_low_16_be_bytes(&fixed[48..64]);

    let mut acc = Add::add(Mul::mul(w3, radix), w2);
    acc = Add::add(Mul::mul(acc, radix), w1);
    let inner = Add::add(Mul::mul(acc, radix), w0);

    w3.0.0.zeroize();
    w2.0.0.zeroize();
    w1.0.0.zeroize();
    w0.0.0.zeroize();
    acc.0.0.zeroize();

    let mut reduced = Bn254ArkworksScalar { inner };
    if zero_policy == ScalarZeroPolicy::Reject && ct_is_zero_scalar(&reduced) {
        reduced.zeroize();
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    }
    Ok(reduced)
}

/// Serializes `scalar` into zeroize-on-drop `SecretWrapper` custody and scrubs transient stack bytes.
pub(super) fn encode_secret_scalar_value(
    form_descriptor: SecretFormDescriptor,
    scalar: &Bn254ArkworksScalar,
) -> SecretMaterialReturn {
    let mut stack_bytes = fr_to_be_bytes(&scalar.inner);
    let secret_bytes = stack_bytes.to_vec();
    stack_bytes.zeroize();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
