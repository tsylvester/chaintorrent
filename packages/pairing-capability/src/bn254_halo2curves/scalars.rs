//! `Bn254Halo2CurvesScalar` trait implementations and `Fr` canonical big-endian / wide-reduction / `SecretWrapper` helpers for [`super`].

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use halo2curves::bn256::Fr;
use halo2curves::ff::{Field, FromUniformBytes};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    DecodeScalarParams, EncodeSecretScalarParams, EncodedScalar, IPairingCapability,
    PairingCapabilityError, PairingCurveIdentifier, ReduceWideScalarParams, SCALAR_CANONICAL_BYTES,
    ScalarInspectParams, ScalarInspectPayload, ScalarUnaryPayload, ScalarValueReturn,
    ScalarZeroPolicy, SecretMaterialReturn, WIDE_SCALAR_REDUCTION_BYTES,
};

use super::interface::{Bn254Halo2CurvesPairing, Bn254Halo2CurvesScalar};

pub(super) fn fr_to_canonical_be_bytes(value: &Fr) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut le_bytes = value.to_bytes();
    let mut be_bytes = le_bytes;
    be_bytes.reverse();
    le_bytes.zeroize();
    be_bytes
}

impl std::fmt::Debug for Bn254Halo2CurvesScalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bn254Halo2CurvesScalar([REDACTED])")
    }
}

impl subtle::ConstantTimeEq for Bn254Halo2CurvesScalar {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let mut lhs_be = fr_to_canonical_be_bytes(&self.value);
        let mut rhs_be = fr_to_canonical_be_bytes(&other.value);
        let choice = lhs_be.as_slice().ct_eq(rhs_be.as_slice());
        lhs_be.zeroize();
        rhs_be.zeroize();
        choice
    }
}

impl PartialEq for Bn254Halo2CurvesScalar {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

impl Eq for Bn254Halo2CurvesScalar {}

impl zeroize::Zeroize for Bn254Halo2CurvesScalar {
    fn zeroize(&mut self) {
        self.value = Fr::ZERO;
        std::hint::black_box(&self.value);
    }
}

impl Drop for Bn254Halo2CurvesScalar {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
        #[cfg(test)]
        {
            let scrubbed_le = self.value.to_bytes();
            super::test::observe_dropped_scalar_bytes(&scrubbed_le);
        }
    }
}

impl zeroize::ZeroizeOnDrop for Bn254Halo2CurvesScalar {}

pub(super) fn scalar_is_zero_ct(scalar: &Bn254Halo2CurvesScalar) -> bool {
    let zero = Bn254Halo2CurvesScalar { value: Fr::ZERO };
    bool::from(subtle::ConstantTimeEq::ct_eq(scalar, &zero))
}

pub(super) fn invert_scalar(
    capability: &Bn254Halo2CurvesPairing,
    payload: ScalarUnaryPayload<'_, Bn254Halo2CurvesScalar>,
) -> ScalarValueReturn<Bn254Halo2CurvesScalar> {
    if capability.scalar_is_zero(
        ScalarInspectParams,
        ScalarInspectPayload {
            scalar: payload.scalar,
        },
    ) {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    }
    Option::<Fr>::from(payload.scalar.value.invert())
        .map(|value| Bn254Halo2CurvesScalar { value })
        .ok_or(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
}

pub(super) fn decode_scalar_slice(
    params: DecodeScalarParams,
    bytes: &[u8],
) -> ScalarValueReturn<Bn254Halo2CurvesScalar> {
    if bytes.len() != SCALAR_CANONICAL_BYTES {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    let mut le_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    le_bytes.copy_from_slice(bytes);
    le_bytes.reverse();
    let decoded = Option::<Fr>::from(Fr::from_bytes(&le_bytes));
    le_bytes.zeroize();
    let Some(value) = decoded else {
        return Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bn254,
        });
    };
    match params.zero_policy {
        ScalarZeroPolicy::Allow => Ok(Bn254Halo2CurvesScalar { value }),
        ScalarZeroPolicy::Reject => {
            let mut zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
            let is_zero = bool::from(bytes.ct_eq(zero_bytes.as_slice()));
            zero_bytes.zeroize();
            if is_zero {
                let mut candidate = Bn254Halo2CurvesScalar { value };
                candidate.zeroize();
                Err(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bn254,
                })
            } else {
                Ok(Bn254Halo2CurvesScalar { value })
            }
        }
    }
}

pub(super) fn reduce_wide_scalar_slice(
    capability: &Bn254Halo2CurvesPairing,
    params: ReduceWideScalarParams,
    wide_bytes: &[u8],
) -> ScalarValueReturn<Bn254Halo2CurvesScalar> {
    if wide_bytes.len() != WIDE_SCALAR_REDUCTION_BYTES {
        return Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: wide_bytes.len(),
        });
    }
    let mut le_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    le_wide.copy_from_slice(wide_bytes);
    le_wide.reverse();
    let reduced = Fr::from_uniform_bytes(&le_wide);
    le_wide.zeroize();
    let mut scalar = Bn254Halo2CurvesScalar { value: reduced };
    match params.zero_policy {
        ScalarZeroPolicy::Allow => Ok(scalar),
        ScalarZeroPolicy::Reject => {
            if capability.scalar_is_zero(
                ScalarInspectParams,
                ScalarInspectPayload { scalar: &scalar },
            ) {
                scalar.zeroize();
                Err(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bn254,
                })
            } else {
                Ok(scalar)
            }
        }
    }
}

pub(super) fn encode_public_scalar(scalar: &Bn254Halo2CurvesScalar) -> EncodedScalar {
    EncodedScalar {
        bytes: fr_to_canonical_be_bytes(&scalar.value),
    }
}

pub(super) fn encode_secret_scalar_custody(
    params: EncodeSecretScalarParams,
    scalar: &Bn254Halo2CurvesScalar,
) -> SecretMaterialReturn {
    let mut be_bytes = fr_to_canonical_be_bytes(&scalar.value);
    let secret_bytes = be_bytes.to_vec();
    be_bytes.zeroize();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
