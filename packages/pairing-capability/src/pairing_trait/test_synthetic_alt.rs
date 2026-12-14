//! `#[cfg(test)]` distinct second `IPairingCapability` backend `AltSyntheticBn254Capability` for cross-library parity tests.

use std::fmt::{Debug, Formatter};

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::PairingCapabilityDeclaration;
use super::interface_capability::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, MsmTerm, PairingProductCheckReturn,
    PairingProductParams, PairingProductPayload, PairingTerm, ReduceSecretWideScalarPayload,
    ReduceWideScalarParams, ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload,
    ScalarConstantParams, ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload,
    ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn,
    SecretMaterialReturn,
};
use super::test_synthetic_codec::{SyntheticFault, SyntheticG1, SyntheticG2, SyntheticScalar};
use super::test_synthetic_model::SyntheticBn254Capability;

/// Independent `Fr` associated type for [`AltSyntheticBn254Capability`].
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AltScalar(SyntheticScalar);

impl Debug for AltScalar {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("AltScalar([REDACTED])")
    }
}

impl ConstantTimeEq for AltScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Zeroize for AltScalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Independent `G1` associated type for [`AltSyntheticBn254Capability`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AltG1(SyntheticG1);

/// Independent `G2` associated type for [`AltSyntheticBn254Capability`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AltG2(SyntheticG2);

/// Second `IPairingCapability` backend with distinct associated types for cross-library parity tests.
#[derive(Clone, Copy, Debug)]
pub(super) struct AltSyntheticBn254Capability {
    inner: SyntheticBn254Capability,
}

impl AltSyntheticBn254Capability {
    pub(super) const fn healthy() -> Self {
        Self {
            inner: SyntheticBn254Capability::healthy(),
        }
    }

    pub(super) const fn with_fault(fault: SyntheticFault) -> Self {
        Self {
            inner: SyntheticBn254Capability::with_fault(fault),
        }
    }
}

impl IPairingCapability for AltSyntheticBn254Capability {
    type Scalar = AltScalar;
    type G1Element = AltG1;
    type G2Element = AltG2;

    fn declaration(
        &self,
        params: DeclarationParams,
        payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.inner.declaration(params, payload)
    }
    fn scalar_zero(
        &self,
        params: ScalarConstantParams,
        payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_zero(params, payload))
    }
    fn scalar_one(
        &self,
        params: ScalarConstantParams,
        payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_one(params, payload))
    }
    fn scalar_is_zero(
        &self,
        params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        self.inner.scalar_is_zero(
            params,
            ScalarInspectPayload {
                scalar: &payload.scalar.0,
            },
        )
    }
    fn scalar_neg(
        &self,
        params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_neg(
            params,
            ScalarUnaryPayload {
                scalar: &payload.scalar.0,
            },
        ))
    }
    fn scalar_add(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_add(
            params,
            ScalarBinaryPayload {
                lhs: &payload.lhs.0,
                rhs: &payload.rhs.0,
            },
        ))
    }
    fn scalar_sub(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_sub(
            params,
            ScalarBinaryPayload {
                lhs: &payload.lhs.0,
                rhs: &payload.rhs.0,
            },
        ))
    }
    fn scalar_mul(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        AltScalar(self.inner.scalar_mul(
            params,
            ScalarBinaryPayload {
                lhs: &payload.lhs.0,
                rhs: &payload.rhs.0,
            },
        ))
    }
    fn scalar_invert(
        &self,
        params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner
            .scalar_invert(
                params,
                ScalarUnaryPayload {
                    scalar: &payload.scalar.0,
                },
            )
            .map(AltScalar)
    }
    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner.decode_scalar(params, payload).map(AltScalar)
    }
    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner
            .decode_secret_scalar(params, payload)
            .map(AltScalar)
    }
    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner
            .reduce_wide_scalar(params, payload)
            .map(AltScalar)
    }
    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        self.inner
            .reduce_secret_wide_scalar(params, payload)
            .map(AltScalar)
    }
    fn encode_scalar(
        &self,
        params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        self.inner.encode_scalar(
            params,
            ScalarInspectPayload {
                scalar: &payload.scalar.0,
            },
        )
    }
    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        self.inner.encode_secret_scalar(
            params,
            ScalarInspectPayload {
                scalar: &payload.scalar.0,
            },
        )
    }
    fn g1_identity(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G1Element {
        AltG1(self.inner.g1_identity(params, payload))
    }
    fn g2_identity(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G2Element {
        AltG2(self.inner.g2_identity(params, payload))
    }
    fn g1_generator(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G1Element {
        AltG1(self.inner.g1_generator(params, payload))
    }
    fn g2_generator(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G2Element {
        AltG2(self.inner.g2_generator(params, payload))
    }
    fn g1_is_identity(
        &self,
        params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        self.inner.g1_is_identity(
            params,
            GroupInspectPayload {
                element: &payload.element.0,
            },
        )
    }
    fn g2_is_identity(
        &self,
        params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        self.inner.g2_is_identity(
            params,
            GroupInspectPayload {
                element: &payload.element.0,
            },
        )
    }
    fn g1_neg(
        &self,
        params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        AltG1(self.inner.g1_neg(
            params,
            GroupUnaryPayload {
                element: &payload.element.0,
            },
        ))
    }
    fn g2_neg(
        &self,
        params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        AltG2(self.inner.g2_neg(
            params,
            GroupUnaryPayload {
                element: &payload.element.0,
            },
        ))
    }
    fn g1_add(
        &self,
        params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        AltG1(self.inner.g1_add(
            params,
            GroupBinaryPayload {
                lhs: &payload.lhs.0,
                rhs: &payload.rhs.0,
            },
        ))
    }
    fn g2_add(
        &self,
        params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        AltG2(self.inner.g2_add(
            params,
            GroupBinaryPayload {
                lhs: &payload.lhs.0,
                rhs: &payload.rhs.0,
            },
        ))
    }
    fn g1_mul(
        &self,
        params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        AltG1(self.inner.g1_mul(
            params,
            GroupScalarMulPayload {
                element: &payload.element.0,
                scalar: &payload.scalar.0,
            },
        ))
    }
    fn g2_mul(
        &self,
        params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        AltG2(self.inner.g2_mul(
            params,
            GroupScalarMulPayload {
                element: &payload.element.0,
                scalar: &payload.scalar.0,
            },
        ))
    }
    fn g1_msm(
        &self,
        params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        let mapped: Vec<MsmTerm<SyntheticG1, SyntheticScalar>> = payload
            .terms
            .iter()
            .map(|t| MsmTerm {
                base: t.base.0.clone(),
                scalar: t.scalar.0.clone(),
            })
            .collect();
        self.inner
            .g1_msm(params, GroupMsmPayload { terms: &mapped })
            .map(AltG1)
    }
    fn g2_msm(
        &self,
        params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        let mapped: Vec<MsmTerm<SyntheticG2, SyntheticScalar>> = payload
            .terms
            .iter()
            .map(|t| MsmTerm {
                base: t.base.0.clone(),
                scalar: t.scalar.0.clone(),
            })
            .collect();
        self.inner
            .g2_msm(params, GroupMsmPayload { terms: &mapped })
            .map(AltG2)
    }
    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.inner.check_g1_subgroup(params, payload)
    }
    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.inner.check_g2_subgroup(params, payload)
    }
    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        self.inner.decode_g1(params, payload).map(AltG1)
    }
    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        self.inner.decode_g2(params, payload).map(AltG2)
    }
    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        self.inner.encode_g1(
            params,
            GroupInspectPayload {
                element: &payload.element.0,
            },
        )
    }
    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        self.inner.encode_g2(
            params,
            GroupInspectPayload {
                element: &payload.element.0,
            },
        )
    }
    fn pairing_product_is_one(
        &self,
        params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        let mapped: Vec<PairingTerm<SyntheticG1, SyntheticG2>> = payload
            .terms
            .iter()
            .map(|t| PairingTerm {
                g1: t.g1.0.clone(),
                g2: t.g2.0.clone(),
            })
            .collect();
        self.inner
            .pairing_product_is_one(params, PairingProductPayload { terms: &mapped })
    }
    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        let mapped: Vec<PairingTerm<SyntheticG1, SyntheticG2>> = payload
            .terms
            .iter()
            .map(|t| PairingTerm {
                g1: t.g1.0.clone(),
                g2: t.g2.0.clone(),
            })
            .collect();
        self.inner
            .encode_pairing_product(params, PairingProductPayload { terms: &mapped })
    }
}
