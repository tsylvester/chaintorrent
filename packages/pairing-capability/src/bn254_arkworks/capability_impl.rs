//! `Bn254ArkworksPairingCapability::try_new` constructor and [`IPairingCapability`] implementation.

use core::ops::{Add, Mul, Neg, Sub};

use ark_bn254::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AdditiveGroup, AffineRepr};
use ark_ff::Field;

use crate::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams,
    DeclarationPayload, DecodePointParams, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodePairingProductParams, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, GroupValueReturn,
    IPairingCapability, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParams, PairingCurveIdentifier,
    PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    PairingVerifierFormIdentifier, ReduceSecretWideScalarPayload, ReduceWideScalarParams,
    ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams,
    ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
    TargetGroupEncodingIdentifier,
};

use super::group_ops::{ct_mul_g1, ct_mul_g2, msm_g1, msm_g2};
use super::interface::{
    Bn254ArkworksG1Element, Bn254ArkworksG2Element, Bn254ArkworksPairingCapability,
    Bn254ArkworksPairingCapabilityConstructorParams, Bn254ArkworksPairingCapabilityReturn,
    Bn254ArkworksScalar,
};
use super::pairing_ops::{
    encode_pairing_product_terms, pairing_product_is_one_terms,
    precompute_exact_exponent_adjustment,
};
use super::point_codecs::{
    check_g1_subgroup_bytes, check_g2_subgroup_bytes, decode_g1_bytes, decode_g2_bytes,
    encode_g1_point, encode_g2_point,
};
use super::scalar_ops::{
    ct_is_zero_scalar, decode_scalar_slice, encode_secret_scalar_value, fr_to_be_bytes,
    invert_scalar, reduce_wide_scalar_slice,
};

impl Bn254ArkworksPairingCapability {
    /// Constructs a validated `BN254` `arkworks` pairing capability holding its precomputed exact-exponent `Fr` adjustment scalar.
    pub fn try_new(
        _params: Bn254ArkworksPairingCapabilityConstructorParams,
    ) -> Bn254ArkworksPairingCapabilityReturn {
        let declaration =
            PairingCapabilityDeclaration::try_new(PairingCapabilityDeclarationConstructorParams {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
                target_group_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
                scalar_modulus_be: BN254_SCALAR_MODULUS_BE,
            })?;
        let exact_exponent_adjustment = precompute_exact_exponent_adjustment()?;
        Ok(Self {
            declaration,
            exact_exponent_adjustment,
        })
    }
}

impl IPairingCapability for Bn254ArkworksPairingCapability {
    type Scalar = Bn254ArkworksScalar;
    type G1Element = Bn254ArkworksG1Element;
    type G2Element = Bn254ArkworksG2Element;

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
        Bn254ArkworksScalar { inner: Fr::ZERO }
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        Bn254ArkworksScalar { inner: Fr::ONE }
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        ct_is_zero_scalar(payload.scalar)
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254ArkworksScalar {
            inner: Neg::neg(payload.scalar.inner),
        }
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254ArkworksScalar {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254ArkworksScalar {
            inner: Sub::sub(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254ArkworksScalar {
            inner: Mul::mul(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn scalar_invert(
        &self,
        _params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        invert_scalar(payload.scalar)
    }

    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        decode_scalar_slice(params.zero_policy, payload.bytes)
    }

    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        decode_scalar_slice(params.zero_policy, payload.secret.expose_secret_bytes())
    }

    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        reduce_wide_scalar_slice(params.zero_policy, payload.wide_bytes)
    }

    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        reduce_wide_scalar_slice(params.zero_policy, payload.secret.expose_secret_bytes())
    }

    fn encode_scalar(
        &self,
        _params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        EncodedScalar {
            bytes: fr_to_be_bytes(&payload.scalar.inner),
        }
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        encode_secret_scalar_value(params.form_descriptor, payload.scalar)
    }

    fn g1_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bn254ArkworksG1Element {
            inner: G1Projective::ZERO,
        }
    }

    fn g2_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bn254ArkworksG2Element {
            inner: G2Projective::ZERO,
        }
    }

    fn g1_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bn254ArkworksG1Element {
            inner: G1Projective::from(G1Affine::generator()),
        }
    }

    fn g2_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bn254ArkworksG2Element {
            inner: G2Projective::from(G2Affine::generator()),
        }
    }

    fn g1_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        payload.element.inner == G1Projective::ZERO
    }

    fn g2_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        payload.element.inner == G2Projective::ZERO
    }

    fn g1_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bn254ArkworksG1Element {
            inner: Neg::neg(payload.element.inner),
        }
    }

    fn g2_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bn254ArkworksG2Element {
            inner: Neg::neg(payload.element.inner),
        }
    }

    fn g1_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bn254ArkworksG1Element {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn g2_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bn254ArkworksG2Element {
            inner: Add::add(payload.lhs.inner, payload.rhs.inner),
        }
    }

    fn g1_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        ct_mul_g1(payload.element, payload.scalar)
    }

    fn g2_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        ct_mul_g2(payload.element, payload.scalar)
    }

    fn g1_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        msm_g1(payload.terms)
    }

    fn g2_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        msm_g2(payload.terms)
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_g1_subgroup_bytes(params.format, payload.bytes)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_g2_subgroup_bytes(params.format, payload.bytes)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        decode_g1_bytes(params.format, params.identity_policy, payload.bytes)
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        decode_g2_bytes(params.format, params.identity_policy, payload.bytes)
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        encode_g1_point(params.format, payload.element)
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        encode_g2_point(params.format, payload.element)
    }

    fn pairing_product_is_one(
        &self,
        _params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        pairing_product_is_one_terms(payload.terms)
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        encode_pairing_product_terms(
            &self.exact_exponent_adjustment,
            params.form_descriptor,
            payload.terms,
        )
    }
}
