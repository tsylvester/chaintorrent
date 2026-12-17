//! `#[cfg(test)]` `IPairingCapability` proxy injecting targeted `decode_scalar` and `decode_g2` proof-decoding faults for `test_capability_and_decode`.

use pairing_capability::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, IdentityPointPolicy,
    PairingCapabilityDeclaration, PairingCapabilityError, PairingGroupIdentifier,
    PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload,
    ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams,
    ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
};

use super::test_support_models::SyntheticPairingBackend;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProofDecodeFaultPairing {
    pub(super) inner: SyntheticPairingBackend,
    pub(super) reject_sixth_scalar: bool,
    pub(super) force_identity_g2: bool,
}

impl IPairingCapability for ProofDecodeFaultPairing {
    type Scalar = <SyntheticPairingBackend as IPairingCapability>::Scalar;
    type G1Element = <SyntheticPairingBackend as IPairingCapability>::G1Element;
    type G2Element = <SyntheticPairingBackend as IPairingCapability>::G2Element;

    fn declaration(
        &self,
        p: DeclarationParams,
        pl: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.inner.declaration(p, pl)
    }
    fn scalar_zero(&self, p: ScalarConstantParams, pl: ScalarConstantPayload) -> Self::Scalar {
        self.inner.scalar_zero(p, pl)
    }
    fn scalar_one(&self, p: ScalarConstantParams, pl: ScalarConstantPayload) -> Self::Scalar {
        self.inner.scalar_one(p, pl)
    }
    fn scalar_is_zero(
        &self,
        p: ScalarInspectParams,
        pl: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        self.inner.scalar_is_zero(p, pl)
    }
    fn scalar_neg(
        &self,
        p: ScalarUnaryParams,
        pl: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        self.inner.scalar_neg(p, pl)
    }
    fn scalar_add(
        &self,
        p: ScalarBinaryParams,
        pl: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        self.inner.scalar_add(p, pl)
    }
    fn scalar_sub(
        &self,
        p: ScalarBinaryParams,
        pl: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        self.inner.scalar_sub(p, pl)
    }
    fn scalar_mul(
        &self,
        p: ScalarBinaryParams,
        pl: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        self.inner.scalar_mul(p, pl)
    }
    fn scalar_invert(
        &self,
        p: ScalarInvertParams,
        pl: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner.scalar_invert(p, pl)
    }
    fn decode_scalar(
        &self,
        p: DecodeScalarParams,
        pl: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        if self.reject_sixth_scalar && pl.bytes[31] == 0xAA {
            return Err(PairingCapabilityError::ZeroScalarDisallowed {
                curve: self.inner.curve,
            });
        }
        self.inner.decode_scalar(p, pl)
    }
    fn decode_secret_scalar(
        &self,
        p: DecodeScalarParams,
        pl: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner.decode_secret_scalar(p, pl)
    }
    fn reduce_wide_scalar(
        &self,
        p: ReduceWideScalarParams,
        pl: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner.reduce_wide_scalar(p, pl)
    }
    fn reduce_secret_wide_scalar(
        &self,
        p: ReduceWideScalarParams,
        pl: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner.reduce_secret_wide_scalar(p, pl)
    }
    fn encode_scalar(
        &self,
        p: EncodeScalarParams,
        pl: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        self.inner.encode_scalar(p, pl)
    }
    fn encode_secret_scalar(
        &self,
        p: EncodeSecretScalarParams,
        pl: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        self.inner.encode_secret_scalar(p, pl)
    }
    fn g1_identity(&self, p: GroupConstantParams, pl: GroupConstantPayload) -> Self::G1Element {
        self.inner.g1_identity(p, pl)
    }
    fn g2_identity(&self, p: GroupConstantParams, pl: GroupConstantPayload) -> Self::G2Element {
        self.inner.g2_identity(p, pl)
    }
    fn g1_generator(&self, p: GroupConstantParams, pl: GroupConstantPayload) -> Self::G1Element {
        self.inner.g1_generator(p, pl)
    }
    fn g2_generator(&self, p: GroupConstantParams, pl: GroupConstantPayload) -> Self::G2Element {
        self.inner.g2_generator(p, pl)
    }
    fn g1_is_identity(
        &self,
        p: GroupInspectParams,
        pl: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        self.inner.g1_is_identity(p, pl)
    }
    fn g2_is_identity(
        &self,
        p: GroupInspectParams,
        pl: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        self.inner.g2_is_identity(p, pl)
    }
    fn g1_neg(
        &self,
        p: GroupUnaryParams,
        pl: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        self.inner.g1_neg(p, pl)
    }
    fn g2_neg(
        &self,
        p: GroupUnaryParams,
        pl: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        self.inner.g2_neg(p, pl)
    }
    fn g1_add(
        &self,
        p: GroupBinaryParams,
        pl: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        self.inner.g1_add(p, pl)
    }
    fn g2_add(
        &self,
        p: GroupBinaryParams,
        pl: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        self.inner.g2_add(p, pl)
    }
    fn g1_mul(
        &self,
        p: GroupScalarMulParams,
        pl: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        self.inner.g1_mul(p, pl)
    }
    fn g2_mul(
        &self,
        p: GroupScalarMulParams,
        pl: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        self.inner.g2_mul(p, pl)
    }
    fn g1_msm(
        &self,
        p: GroupMsmParams,
        pl: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        self.inner.g1_msm(p, pl)
    }
    fn g2_msm(
        &self,
        p: GroupMsmParams,
        pl: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        self.inner.g2_msm(p, pl)
    }
    fn check_g1_subgroup(
        &self,
        p: CheckSubgroupParams,
        pl: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.inner.check_g1_subgroup(p, pl)
    }
    fn check_g2_subgroup(
        &self,
        p: CheckSubgroupParams,
        pl: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.inner.check_g2_subgroup(p, pl)
    }
    fn decode_g1(
        &self,
        p: DecodePointParams,
        pl: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        self.inner.decode_g1(p, pl)
    }
    fn decode_g2(
        &self,
        p: DecodePointParams,
        pl: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        if self.force_identity_g2 && p.identity_policy == IdentityPointPolicy::Reject {
            return Err(PairingCapabilityError::IdentityPointDisallowed {
                curve: self.inner.curve,
                group: PairingGroupIdentifier::G2,
            });
        }
        self.inner.decode_g2(p, pl)
    }
    fn encode_g1(
        &self,
        p: EncodePointParams,
        pl: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        self.inner.encode_g1(p, pl)
    }
    fn encode_g2(
        &self,
        p: EncodePointParams,
        pl: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        self.inner.encode_g2(p, pl)
    }
    fn pairing_product_is_one(
        &self,
        p: PairingProductParams,
        pl: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        self.inner.pairing_product_is_one(p, pl)
    }
    fn encode_pairing_product(
        &self,
        p: EncodePairingProductParams,
        pl: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        self.inner.encode_pairing_product(p, pl)
    }
}
