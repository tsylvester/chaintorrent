//! `Bn254Halo2CurvesPairing::try_new` constructor and 3-arity `IPairingCapability` trait implementation for [super].

use std::ops::{Add, Mul, Neg, Sub};

use halo2curves::bn256::{Fr, G1, G2};
use halo2curves::ff::Field;
use halo2curves::group::Group;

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

use super::interface::{
    Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element, Bn254Halo2CurvesPairing,
    Bn254Halo2CurvesPairingConstructorParams, Bn254Halo2CurvesPairingReturn,
    Bn254Halo2CurvesScalar,
};

impl Bn254Halo2CurvesPairing {
    /// Constructs a validated `BN254` `halo2curves::bn256` [`IPairingCapability`] adapter with exact `(p^12 - 1) / r` `EIP-197` target-group alignment.
    pub fn try_new(
        _params: Bn254Halo2CurvesPairingConstructorParams,
    ) -> Bn254Halo2CurvesPairingReturn {
        let declaration =
            PairingCapabilityDeclaration::try_new(PairingCapabilityDeclarationConstructorParams {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
                target_group_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
                scalar_modulus_be: BN254_SCALAR_MODULUS_BE,
            })?;
        Ok(Self { declaration })
    }
}

impl IPairingCapability for Bn254Halo2CurvesPairing {
    type Scalar = Bn254Halo2CurvesScalar;
    type G1Element = Bn254Halo2CurvesG1Element;
    type G2Element = Bn254Halo2CurvesG2Element;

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
        Bn254Halo2CurvesScalar { value: Fr::ZERO }
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        Bn254Halo2CurvesScalar { value: Fr::ONE }
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        super::scalars::scalar_is_zero_ct(payload.scalar)
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254Halo2CurvesScalar {
            value: Neg::neg(payload.scalar.value),
        }
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254Halo2CurvesScalar {
            value: Add::add(payload.lhs.value, payload.rhs.value),
        }
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254Halo2CurvesScalar {
            value: Sub::sub(payload.lhs.value, payload.rhs.value),
        }
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        Bn254Halo2CurvesScalar {
            value: Mul::mul(payload.lhs.value, payload.rhs.value),
        }
    }

    fn scalar_invert(
        &self,
        _params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        super::scalars::invert_scalar(self, payload)
    }

    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        super::scalars::decode_scalar_slice(params, payload.bytes)
    }

    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        super::scalars::decode_scalar_slice(params, payload.secret.expose_secret_bytes())
    }

    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        super::scalars::reduce_wide_scalar_slice(self, params, payload.wide_bytes)
    }

    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        super::scalars::reduce_wide_scalar_slice(self, params, payload.secret.expose_secret_bytes())
    }

    fn encode_scalar(
        &self,
        _params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        super::scalars::encode_public_scalar(payload.scalar)
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        super::scalars::encode_secret_scalar_custody(params, payload.scalar)
    }

    fn g1_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bn254Halo2CurvesG1Element {
            point: G1::identity(),
        }
    }

    fn g2_identity(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bn254Halo2CurvesG2Element {
            point: G2::identity(),
        }
    }

    fn g1_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G1Element {
        Bn254Halo2CurvesG1Element {
            point: G1::generator(),
        }
    }

    fn g2_generator(
        &self,
        _params: GroupConstantParams,
        _payload: GroupConstantPayload,
    ) -> Self::G2Element {
        Bn254Halo2CurvesG2Element {
            point: G2::generator(),
        }
    }

    fn g1_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        bool::from(payload.element.point.is_identity())
    }

    fn g2_is_identity(
        &self,
        _params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        bool::from(payload.element.point.is_identity())
    }

    fn g1_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bn254Halo2CurvesG1Element {
            point: Neg::neg(payload.element.point),
        }
    }

    fn g2_neg(
        &self,
        _params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bn254Halo2CurvesG2Element {
            point: Neg::neg(payload.element.point),
        }
    }

    fn g1_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        Bn254Halo2CurvesG1Element {
            point: Add::add(payload.lhs.point, payload.rhs.point),
        }
    }

    fn g2_add(
        &self,
        _params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        Bn254Halo2CurvesG2Element {
            point: Add::add(payload.lhs.point, payload.rhs.point),
        }
    }

    fn g1_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        Bn254Halo2CurvesG1Element {
            point: super::points_and_pairing::constant_time_scalar_mul_group(
                &payload.element.point,
                payload.scalar,
            ),
        }
    }

    fn g2_mul(
        &self,
        _params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        Bn254Halo2CurvesG2Element {
            point: super::points_and_pairing::constant_time_scalar_mul_group(
                &payload.element.point,
                payload.scalar,
            ),
        }
    }

    fn g1_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        super::points_and_pairing::evaluate_g1_msm(self, payload)
    }

    fn g2_msm(
        &self,
        _params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        super::points_and_pairing::evaluate_g2_msm(self, payload)
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        super::point_codecs::check_g1_subgroup_wire(params, payload)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        super::point_codecs::check_g2_subgroup_wire(params, payload)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        super::point_codecs::decode_g1_wire(params, payload)
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        super::point_codecs::decode_g2_wire(params, payload)
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        super::point_codecs::encode_g1_wire(params, payload.element)
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        super::point_codecs::encode_g2_wire(params, payload.element)
    }

    fn pairing_product_is_one(
        &self,
        _params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        super::points_and_pairing::evaluate_pairing_product_is_one(payload)
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        super::points_and_pairing::encode_pairing_product_exact(params, payload)
    }
}
