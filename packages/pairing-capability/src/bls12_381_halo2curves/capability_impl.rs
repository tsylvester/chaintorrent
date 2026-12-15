//! [`IPairingCapability`] implementation for [`Bls12_381Halo2CurvesPairing`].

use crate::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, PairingCapabilityDeclaration,
    PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload,
    ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams,
    ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
};

use super::interface::{
    Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesPairing,
    Bls12_381Halo2CurvesScalar,
};
use super::{pairing_ops, point_ops, scalar_ops};

impl IPairingCapability for Bls12_381Halo2CurvesPairing {
    type Scalar = Bls12_381Halo2CurvesScalar;
    type G1Element = Bls12_381Halo2CurvesG1Element;
    type G2Element = Bls12_381Halo2CurvesG2Element;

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
        scalar_ops::scalar_zero()
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        scalar_ops::scalar_one()
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        scalar_ops::scalar_is_zero(payload)
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        scalar_ops::scalar_neg(payload)
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        scalar_ops::scalar_add(payload)
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        scalar_ops::scalar_sub(payload)
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        scalar_ops::scalar_mul(payload)
    }

    fn scalar_invert(
        &self,
        _params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        scalar_ops::scalar_invert(payload)
    }

    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        scalar_ops::decode_scalar(params, payload)
    }

    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        scalar_ops::decode_secret_scalar(params, payload)
    }

    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        scalar_ops::reduce_wide_scalar(params, payload)
    }

    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        scalar_ops::reduce_secret_wide_scalar(params, payload)
    }

    fn encode_scalar(
        &self,
        _params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        scalar_ops::encode_scalar(payload)
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        scalar_ops::encode_secret_scalar(params, payload)
    }

    fn g1_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        point_ops::g1_identity()
    }

    fn g2_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        point_ops::g2_identity()
    }

    fn g1_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        point_ops::g1_generator()
    }

    fn g2_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        point_ops::g2_generator()
    }

    fn g1_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        point_ops::g1_is_identity(payload)
    }

    fn g2_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        point_ops::g2_is_identity(payload)
    }

    fn g1_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        point_ops::g1_neg(payload)
    }

    fn g2_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        point_ops::g2_neg(payload)
    }

    fn g1_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        point_ops::g1_add(payload)
    }

    fn g2_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        point_ops::g2_add(payload)
    }

    fn g1_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        point_ops::g1_mul(payload)
    }

    fn g2_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        point_ops::g2_mul(payload)
    }

    fn g1_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        point_ops::g1_msm(payload)
    }

    fn g2_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        point_ops::g2_msm(payload)
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        point_ops::check_g1_subgroup(params, payload)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        point_ops::check_g2_subgroup(params, payload)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        point_ops::decode_g1(params, payload)
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        point_ops::decode_g2(params, payload)
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        point_ops::encode_g1(params, payload)
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        point_ops::encode_g2(params, payload)
    }

    fn pairing_product_is_one(
        &self,
        _params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        pairing_ops::pairing_product_is_one(payload)
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        pairing_ops::encode_pairing_product(&self.exact_gt_exponent_scalar, params, payload)
    }
}
