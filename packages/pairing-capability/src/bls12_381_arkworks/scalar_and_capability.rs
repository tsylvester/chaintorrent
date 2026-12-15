//! [`IPairingCapability`] implementation over `BLS12-381` scalar field `Fr`, source groups `G1`/`G2`, wire codecs, and target-group `GT` pairing products for [`super`].

use core::ops::{Add, Mul, Neg, Sub};

use ark_ec::{CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams,
    DeclarationPayload, DecodePointParams, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodePairingProductParams, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, GroupValueReturn,
    IPairingCapability, MAX_MSM_TERMS, PairingCapabilityDeclaration, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, PairingProductCheckReturn,
    PairingProductParams, PairingProductPayload, ReduceSecretWideScalarPayload,
    ReduceWideScalarParams, ReduceWideScalarPayload, SCALAR_CANONICAL_BYTES, ScalarBinaryParams,
    ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload, ScalarInspectParams,
    ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
    ScalarValueReturn, ScalarZeroPolicy, SecretMaterialReturn, WIDE_SCALAR_REDUCTION_BYTES,
};

use super::element_traits::{serialize_fr_be, zeroize_fr};
use super::interface::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element,
    Bls12_381ArkworksScalar,
};
use super::pairing_gt::{encode_pairing_product_impl, pairing_product_is_one_impl};
use super::point_codec::{
    check_g1_subgroup_impl, check_g2_subgroup_impl, ct_be_bytes_lt, decode_g1_impl, decode_g2_impl,
    encode_g1_impl, encode_g2_impl,
};

impl IPairingCapability for Bls12_381ArkworksCapability {
    type Scalar = Bls12_381ArkworksScalar;
    type G1Element = Bls12_381ArkworksG1Element;
    type G2Element = Bls12_381ArkworksG2Element;

    fn declaration(
        &self,
        _params: DeclarationParams,
        _payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.declaration
    }

    fn scalar_zero(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: ark_bls12_381::Fr::ZERO,
        }
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: ark_bls12_381::Fr::ONE,
        }
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        let zero = self.scalar_zero(ScalarConstantParams, ScalarConstantPayload);
        bool::from(payload.scalar.ct_eq(&zero))
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: Neg::neg(payload.scalar.inner),
        }
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: Sub::sub(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bls12_381ArkworksScalar {
            inner: Mul::mul(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_invert(
        &self,
        _params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        if self.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: payload.scalar,
            },
        ) {
            return Err(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            });
        }
        let inverted =
            payload
                .scalar
                .inner
                .inverse()
                .ok_or(PairingCapabilityError::ZeroScalarDisallowed {
                    curve: PairingCurveIdentifier::Bls12_381,
                })?;
        Ok(Bls12_381ArkworksScalar { inner: inverted })
    }

    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        let Ok(mut canonical_buf) = <[u8; SCALAR_CANONICAL_BYTES]>::try_from(payload.bytes) else {
            return Err(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: payload.bytes.len(),
            });
        };
        let is_canonical = bool::from(ct_be_bytes_lt(&canonical_buf, &BLS12_381_SCALAR_MODULUS_BE));
        if !is_canonical {
            canonical_buf.zeroize();
            return Err(PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            });
        }
        let mut scalar = Bls12_381ArkworksScalar {
            inner: ark_bls12_381::Fr::from_be_bytes_mod_order(&canonical_buf),
        };
        canonical_buf.zeroize();
        match params.zero_policy {
            ScalarZeroPolicy::Allow => Ok(scalar),
            ScalarZeroPolicy::Reject => {
                if self.scalar_is_zero(
                    ScalarInspectParams,
                    ScalarInspectPayload { scalar: &scalar },
                ) {
                    scalar.zeroize();
                    Err(PairingCapabilityError::ZeroScalarDisallowed {
                        curve: PairingCurveIdentifier::Bls12_381,
                    })
                } else {
                    Ok(scalar)
                }
            }
        }
    }

    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.decode_scalar(
            params,
            DecodeScalarPayload {
                bytes: payload.secret.expose_secret_bytes(),
            },
        )
    }

    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        if payload.wide_bytes.len() != WIDE_SCALAR_REDUCTION_BYTES {
            return Err(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
                actual_bytes: payload.wide_bytes.len(),
            });
        }
        let mut scalar = Bls12_381ArkworksScalar {
            inner: ark_bls12_381::Fr::from_be_bytes_mod_order(payload.wide_bytes),
        };
        match params.zero_policy {
            ScalarZeroPolicy::Allow => Ok(scalar),
            ScalarZeroPolicy::Reject => {
                if self.scalar_is_zero(
                    ScalarInspectParams,
                    ScalarInspectPayload { scalar: &scalar },
                ) {
                    scalar.zeroize();
                    Err(PairingCapabilityError::ZeroScalarDisallowed {
                        curve: PairingCurveIdentifier::Bls12_381,
                    })
                } else {
                    Ok(scalar)
                }
            }
        }
    }

    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.reduce_wide_scalar(
            params,
            ReduceWideScalarPayload {
                wide_bytes: payload.secret.expose_secret_bytes(),
            },
        )
    }

    fn encode_scalar(
        &self,
        _params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        EncodedScalar {
            bytes: serialize_fr_be(&payload.scalar.inner),
        }
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        let mut stack_bytes = serialize_fr_be(&payload.scalar.inner);
        let secret_bytes = stack_bytes.to_vec();
        stack_bytes.zeroize();
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: params.form_descriptor,
            secret_bytes,
        })
        .map_err(|source| PairingCapabilityError::SecretWrapper { source })
    }

    fn g1_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bls12_381ArkworksG1Element {
            inner: ark_bls12_381::G1Projective::ZERO,
        }
    }

    fn g2_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bls12_381ArkworksG2Element {
            inner: ark_bls12_381::G2Projective::ZERO,
        }
    }

    fn g1_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bls12_381ArkworksG1Element {
            inner: ark_bls12_381::G1Projective::generator(),
        }
    }

    fn g2_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bls12_381ArkworksG2Element {
            inner: ark_bls12_381::G2Projective::generator(),
        }
    }

    fn g1_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        payload.element.inner == ark_bls12_381::G1Projective::ZERO
    }

    fn g2_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        payload.element.inner == ark_bls12_381::G2Projective::ZERO
    }

    fn g1_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bls12_381ArkworksG1Element {
            inner: Neg::neg(payload.element.inner),
        }
    }

    fn g2_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bls12_381ArkworksG2Element {
            inner: Neg::neg(payload.element.inner),
        }
    }

    fn g1_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bls12_381ArkworksG1Element {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn g2_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bls12_381ArkworksG2Element {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn g1_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        let mut limbs = payload.scalar.inner.into_bigint();
        let inner = payload.element.inner.mul_bigint(limbs.0);
        limbs.0.zeroize();
        Bls12_381ArkworksG1Element { inner }
    }

    fn g2_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        let mut limbs = payload.scalar.inner.into_bigint();
        let inner = payload.element.inner.mul_bigint(limbs.0);
        limbs.0.zeroize();
        Bls12_381ArkworksG2Element { inner }
    }

    fn g1_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        let group = PairingGroupIdentifier::G1;
        if payload.terms.is_empty() {
            return Err(PairingCapabilityError::EmptyMsmTerms { group });
        }
        if payload.terms.len() > MAX_MSM_TERMS {
            return Err(PairingCapabilityError::MsmTermsExceedMaximum {
                group,
                actual_terms: payload.terms.len(),
                max_terms: MAX_MSM_TERMS,
            });
        }
        let projectives: Vec<ark_bls12_381::G1Projective> =
            payload.terms.iter().map(|term| term.base.inner).collect();
        let bases = ark_bls12_381::G1Projective::normalize_batch(&projectives);
        let mut scalars: Vec<ark_bls12_381::Fr> =
            payload.terms.iter().map(|term| term.scalar.inner).collect();
        let inner =
            <ark_bls12_381::G1Projective as VariableBaseMSM>::msm_unchecked(&bases, &scalars);
        for scalar in &mut scalars {
            zeroize_fr(scalar);
        }
        Ok(Bls12_381ArkworksG1Element { inner })
    }

    fn g2_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        let group = PairingGroupIdentifier::G2;
        if payload.terms.is_empty() {
            return Err(PairingCapabilityError::EmptyMsmTerms { group });
        }
        if payload.terms.len() > MAX_MSM_TERMS {
            return Err(PairingCapabilityError::MsmTermsExceedMaximum {
                group,
                actual_terms: payload.terms.len(),
                max_terms: MAX_MSM_TERMS,
            });
        }
        let projectives: Vec<ark_bls12_381::G2Projective> =
            payload.terms.iter().map(|term| term.base.inner).collect();
        let bases = ark_bls12_381::G2Projective::normalize_batch(&projectives);
        let mut scalars: Vec<ark_bls12_381::Fr> =
            payload.terms.iter().map(|term| term.scalar.inner).collect();
        let inner =
            <ark_bls12_381::G2Projective as VariableBaseMSM>::msm_unchecked(&bases, &scalars);
        for scalar in &mut scalars {
            zeroize_fr(scalar);
        }
        Ok(Bls12_381ArkworksG2Element { inner })
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_g1_subgroup_impl(params, payload)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_g2_subgroup_impl(params, payload)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        decode_g1_impl(params, payload)
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        decode_g2_impl(params, payload)
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        encode_g1_impl(params, payload)
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        encode_g2_impl(params, payload)
    }

    fn pairing_product_is_one(
        &self,
        _params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        pairing_product_is_one_impl(payload)
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        encode_pairing_product_impl(&self.exact_exponent_inverse, params, payload)
    }
}
