//! Private `halo2curves::bls12381::Fr` trait contracts, arithmetic, inversion, canonical `32`-byte codecs, and `64`-byte wide modular reduction for [`super`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use halo2curves::bls12381::Fr;
use halo2curves::ff::{Field as _, FromUniformBytes as _};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload, EncodeSecretScalarParams,
    EncodedScalar, PairingCapabilityError, PairingCurveIdentifier, ReduceSecretWideScalarPayload,
    ReduceWideScalarParams, ReduceWideScalarPayload, SCALAR_CANONICAL_BYTES, ScalarBinaryPayload,
    ScalarInspectPayload, ScalarUnaryPayload, ScalarValueReturn, ScalarZeroPolicy,
    SecretMaterialReturn, WIDE_SCALAR_REDUCTION_BYTES,
};

use super::interface::Bls12_381Halo2CurvesScalar;

impl Debug for Bls12_381Halo2CurvesScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bls12_381Halo2CurvesScalar([REDACTED])")
    }
}

impl ConstantTimeEq for Bls12_381Halo2CurvesScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut lhs_bytes = canonical_be_bytes_from_fr(&self.inner);
        let mut rhs_bytes = canonical_be_bytes_from_fr(&other.inner);
        let choice = lhs_bytes.ct_eq(&rhs_bytes);
        lhs_bytes.zeroize();
        rhs_bytes.zeroize();
        choice
    }
}

impl PartialEq for Bls12_381Halo2CurvesScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for Bls12_381Halo2CurvesScalar {}

impl Zeroize for Bls12_381Halo2CurvesScalar {
    fn zeroize(&mut self) {
        self.inner.0.zeroize();
    }
}

impl Drop for Bls12_381Halo2CurvesScalar {
    fn drop(&mut self) {
        self.zeroize();
        #[cfg(test)]
        super::test::observe_dropped_scalar_limbs(self.inner.0);
    }
}

fn canonical_be_bytes_from_fr(value: &Fr) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut le_bytes = value.to_bytes();
    let mut be_bytes = le_bytes;
    be_bytes.reverse();
    le_bytes.zeroize();
    be_bytes
}

/// Precomputes `3^{-1} mod r` (`(2r + 1) / 3`) in `halo2curves::bls12381::Fr` for exact `(p^12 - 1) / r` `GT` adaptation.
pub(super) fn invert_scalar_three() -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    let three = Bls12_381Halo2CurvesScalar {
        inner: Fr::from(3_u64),
    };
    scalar_invert(ScalarUnaryPayload { scalar: &three })
}

pub(super) const fn scalar_zero() -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar { inner: Fr::zero() }
}

pub(super) const fn scalar_one() -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar { inner: Fr::one() }
}

pub(super) fn scalar_is_zero(
    payload: ScalarInspectPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> bool {
    let zero = scalar_zero();
    bool::from(payload.scalar.ct_eq(&zero))
}

pub(super) fn scalar_neg(
    payload: ScalarUnaryPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar {
        inner: payload.scalar.inner.neg(),
    }
}

pub(super) fn scalar_add(
    payload: ScalarBinaryPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar {
        inner: payload.lhs.inner.add(&payload.rhs.inner),
    }
}

pub(super) fn scalar_sub(
    payload: ScalarBinaryPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar {
        inner: payload.lhs.inner.sub(&payload.rhs.inner),
    }
}

pub(super) fn scalar_mul(
    payload: ScalarBinaryPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> Bls12_381Halo2CurvesScalar {
    Bls12_381Halo2CurvesScalar {
        inner: payload.lhs.inner.mul(&payload.rhs.inner),
    }
}

pub(super) fn scalar_invert(
    payload: ScalarUnaryPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    if scalar_is_zero(ScalarInspectPayload {
        scalar: payload.scalar,
    }) {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        });
    }
    let inverted = Option::<Fr>::from(payload.scalar.inner.invert()).ok_or(
        PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        },
    )?;
    Ok(Bls12_381Halo2CurvesScalar { inner: inverted })
}

pub(super) fn decode_scalar(
    params: DecodeScalarParams,
    payload: DecodeScalarPayload<'_>,
) -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    if payload.bytes.len() != SCALAR_CANONICAL_BYTES {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: payload.bytes.len(),
        });
    }
    let mut le_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    le_bytes.copy_from_slice(payload.bytes);
    le_bytes.reverse();
    let converted = Option::<Fr>::from(Fr::from_bytes(&le_bytes));
    le_bytes.zeroize();

    let inner = converted.ok_or(PairingCapabilityError::NonCanonicalScalar {
        curve: PairingCurveIdentifier::Bls12_381,
    })?;
    let mut decoded = Bls12_381Halo2CurvesScalar { inner };
    match params.zero_policy {
        ScalarZeroPolicy::Allow => Ok(decoded),
        ScalarZeroPolicy::Reject => {
            if scalar_is_zero(ScalarInspectPayload { scalar: &decoded }) {
                decoded.zeroize();
                Err(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bls12_381,
                })
            } else {
                Ok(decoded)
            }
        }
    }
}

pub(super) fn decode_secret_scalar(
    params: DecodeScalarParams,
    payload: DecodeSecretScalarPayload<'_>,
) -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    decode_scalar(
        params,
        DecodeScalarPayload {
            bytes: payload.secret.expose_secret_bytes(),
        },
    )
}

pub(super) fn reduce_wide_scalar(
    params: ReduceWideScalarParams,
    payload: ReduceWideScalarPayload<'_>,
) -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    if payload.wide_bytes.len() != WIDE_SCALAR_REDUCTION_BYTES {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: payload.wide_bytes.len(),
        });
    }
    let mut le_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    le_wide.copy_from_slice(payload.wide_bytes);
    le_wide.reverse();
    let inner = Fr::from_uniform_bytes(&le_wide);
    le_wide.zeroize();

    let mut reduced = Bls12_381Halo2CurvesScalar { inner };
    match params.zero_policy {
        ScalarZeroPolicy::Allow => Ok(reduced),
        ScalarZeroPolicy::Reject => {
            if scalar_is_zero(ScalarInspectPayload { scalar: &reduced }) {
                reduced.zeroize();
                Err(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bls12_381,
                })
            } else {
                Ok(reduced)
            }
        }
    }
}

pub(super) fn reduce_secret_wide_scalar(
    params: ReduceWideScalarParams,
    payload: ReduceSecretWideScalarPayload<'_>,
) -> ScalarValueReturn<Bls12_381Halo2CurvesScalar> {
    reduce_wide_scalar(
        params,
        ReduceWideScalarPayload {
            wide_bytes: payload.secret.expose_secret_bytes(),
        },
    )
}

pub(super) fn encode_scalar(
    payload: ScalarInspectPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> EncodedScalar {
    EncodedScalar {
        bytes: canonical_be_bytes_from_fr(&payload.scalar.inner),
    }
}

pub(super) fn encode_secret_scalar(
    params: EncodeSecretScalarParams,
    payload: ScalarInspectPayload<'_, Bls12_381Halo2CurvesScalar>,
) -> SecretMaterialReturn {
    let mut stack_bytes = canonical_be_bytes_from_fr(&payload.scalar.inner);
    let secret_bytes = stack_bytes.to_vec();
    stack_bytes.zeroize();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
