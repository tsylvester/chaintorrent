//! Constructor [`Bls12_381ArkworksCapability::try_new`] and redacted/vendor-free `Debug`, `ConstantTimeEq`, `PartialEq`, `Eq`, `Zeroize`, and `Drop` trait implementations for [`super`].

use std::fmt::{Debug, Formatter};

use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParams, PairingCapabilityError, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES, TargetGroupEncodingIdentifier,
};

use super::interface::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksCapabilityReturn,
    Bls12_381ArkworksConstructorParams, Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element,
    Bls12_381ArkworksScalar,
};
use super::point_codec::{encode_g1_compressed_array, encode_g2_compressed_array};

pub(super) fn zeroize_fr(scalar: &mut ark_bls12_381::Fr) {
    (scalar.0).0.zeroize();
}

pub(super) fn serialize_fr_be(scalar: &ark_bls12_381::Fr) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut bigint = scalar.into_bigint();
    let mut raw = bigint.to_bytes_be();
    bigint.0.zeroize();
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    if let Some(start) = SCALAR_CANONICAL_BYTES.checked_sub(raw.len())
        && let Some(dest) = out.get_mut(start..)
    {
        dest.copy_from_slice(&raw);
    }
    raw.zeroize();
    out
}

impl Bls12_381ArkworksCapability {
    /// Constructs a validated `BLS12-381` `arkworks` pairing capability and precomputes `3^{-1} mod r`.
    pub fn try_new(
        _params: Bls12_381ArkworksConstructorParams,
    ) -> Bls12_381ArkworksCapabilityReturn {
        let declaration =
            PairingCapabilityDeclaration::try_new(PairingCapabilityDeclarationConstructorParams {
                curve: PairingCurveIdentifier::Bls12_381,
                verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
                target_group_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
                scalar_modulus_be: BLS12_381_SCALAR_MODULUS_BE,
            })?;
        let three = ark_bls12_381::Fr::from(3_u64);
        let exact_exponent_inverse =
            three
                .inverse()
                .ok_or(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bls12_381,
                })?;
        Ok(Self {
            declaration,
            exact_exponent_inverse,
        })
    }
}

impl Debug for Bls12_381ArkworksCapability {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bls12_381ArkworksCapability")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for Bls12_381ArkworksScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bls12_381ArkworksScalar([REDACTED])")
    }
}

impl ConstantTimeEq for Bls12_381ArkworksScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut lhs_bytes = serialize_fr_be(&self.inner);
        let mut rhs_bytes = serialize_fr_be(&other.inner);
        let choice = lhs_bytes.as_slice().ct_eq(rhs_bytes.as_slice());
        lhs_bytes.zeroize();
        rhs_bytes.zeroize();
        choice
    }
}

impl PartialEq for Bls12_381ArkworksScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for Bls12_381ArkworksScalar {}

impl Zeroize for Bls12_381ArkworksScalar {
    fn zeroize(&mut self) {
        zeroize_fr(&mut self.inner);
    }
}

impl Drop for Bls12_381ArkworksScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Debug for Bls12_381ArkworksG1Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let compressed = encode_g1_compressed_array(&self.inner);
        f.debug_struct("Bls12_381ArkworksG1Element")
            .field(
                "is_identity",
                &(self.inner == ark_bls12_381::G1Projective::ZERO),
            )
            .field("compressed_bytes", &compressed.as_slice())
            .finish()
    }
}

impl Debug for Bls12_381ArkworksG2Element {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let compressed = encode_g2_compressed_array(&self.inner);
        f.debug_struct("Bls12_381ArkworksG2Element")
            .field(
                "is_identity",
                &(self.inner == ark_bls12_381::G2Projective::ZERO),
            )
            .field("compressed_bytes", &compressed.as_slice())
            .finish()
    }
}
