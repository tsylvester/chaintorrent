//! `#[cfg(test)]` fault-injectable `IPairingCapability` model for `schnorr_verifier` unit tests.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use pairing_capability::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DeclarationParams,
    DeclarationPayload, DecodePointParams, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodePairingProductParams, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, GroupValueReturn,
    IPairingCapability, IdentityPointPolicy, MAX_MSM_TERMS, MAX_PAIRING_PRODUCT_PAIRS,
    PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParamsOverrides,
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams,
    ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn, ScalarZeroPolicy,
    SecretMaterialReturn, WIDE_SCALAR_REDUCTION_BYTES, build_pairing_capability_declaration,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalRecipientSecretKeyViewOverrides, build_elgamal_recipient_secret_key_view,
};
use subtle::ConstantTimeEq;

use super::test_support_field_math::{
    SyntheticG1, SyntheticG2, SyntheticScalar, be_less_than, decode_cyclic_point,
    encode_cyclic_point, mod_add, mod_inv, mod_mul, mod_neg, mod_reduce_arbitrary_be, mod_sub,
    modulus_for_curve,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum SyntheticPairingFault {
    Healthy,
    FalsePairingProduct,
    TruePairingProduct,
    FailPairingProduct,
    FailG1Msm,
    IdentityG1Msm,
    IdentityG2Msm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyntheticPairingBackend {
    pub(super) curve: PairingCurveIdentifier,
    pub(super) fault: SyntheticPairingFault,
}

impl SyntheticPairingBackend {
    pub(super) const fn healthy(curve: PairingCurveIdentifier) -> Self {
        Self {
            curve,
            fault: SyntheticPairingFault::Healthy,
        }
    }

    pub(super) const fn with_fault(
        curve: PairingCurveIdentifier,
        fault: SyntheticPairingFault,
    ) -> Self {
        Self { curve, fault }
    }

    fn check_cyclic_subgroup(
        &self,
        group: PairingGroupIdentifier,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        match decode_cyclic_point(
            self.curve,
            group,
            params.format,
            IdentityPointPolicy::Allow,
            payload.bytes,
        ) {
            Ok(_) => Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: true,
            }),
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup { .. }) => {
                Ok(CheckSubgroupSuccessReturn {
                    in_prime_subgroup: false,
                })
            }
            Err(err) => Err(err),
        }
    }
}

impl IPairingCapability for SyntheticPairingBackend {
    type Scalar = SyntheticScalar;
    type G1Element = SyntheticG1;
    type G2Element = SyntheticG2;

    fn declaration(
        &self,
        _params: DeclarationParams,
        _payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        build_pairing_capability_declaration(
            PairingCapabilityDeclarationConstructorParamsOverrides {
                curve: Some(self.curve),
                ..PairingCapabilityDeclarationConstructorParamsOverrides::default()
            },
        )
    }

    fn scalar_zero(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> Self::Scalar {
        SyntheticScalar::from_be_bytes([0_u8; SCALAR_CANONICAL_BYTES])
    }

    fn scalar_one(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> Self::Scalar {
        let mut be_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
        be_bytes[SCALAR_CANONICAL_BYTES - 1] = 1_u8;
        SyntheticScalar::from_be_bytes(be_bytes)
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        bool::from(
            payload
                .scalar
                .be_bytes
                .ct_eq(&[0_u8; SCALAR_CANONICAL_BYTES]),
        )
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let m = modulus_for_curve(self.curve);
        SyntheticScalar::from_be_bytes(mod_neg(&payload.scalar.be_bytes, &m))
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let m = modulus_for_curve(self.curve);
        SyntheticScalar::from_be_bytes(mod_add(&payload.lhs.be_bytes, &payload.rhs.be_bytes, &m))
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let m = modulus_for_curve(self.curve);
        SyntheticScalar::from_be_bytes(mod_sub(&payload.lhs.be_bytes, &payload.rhs.be_bytes, &m))
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let m = modulus_for_curve(self.curve);
        SyntheticScalar::from_be_bytes(mod_mul(&payload.lhs.be_bytes, &payload.rhs.be_bytes, &m))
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
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        let m = modulus_for_curve(self.curve);
        Ok(SyntheticScalar::from_be_bytes(mod_inv(
            &payload.scalar.be_bytes,
            &m,
        )))
    }

    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        if payload.bytes.len() != SCALAR_CANONICAL_BYTES {
            return Err(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: payload.bytes.len(),
            });
        }
        let candidate = <[u8; SCALAR_CANONICAL_BYTES]>::try_from(payload.bytes).expect("32B");
        let m = modulus_for_curve(self.curve);
        if !be_less_than(&candidate, &m) {
            return Err(PairingCapabilityError::NonCanonicalScalar { curve: self.curve });
        }
        if params.zero_policy == ScalarZeroPolicy::Reject
            && candidate == [0_u8; SCALAR_CANONICAL_BYTES]
        {
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        Ok(SyntheticScalar::from_be_bytes(candidate))
    }

    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        let mut decoded = self.decode_scalar(
            params,
            DecodeScalarPayload {
                bytes: payload.secret.expose_secret_bytes(),
            },
        )?;
        if payload.secret.expose_secret_bytes().len() == SCALAR_CANONICAL_BYTES {
            decoded.origin_carrier = Some(build_elgamal_recipient_secret_key_view(
                ElGamalRecipientSecretKeyViewOverrides {
                    suite_id: None,
                    scalar_x: Some(payload.secret.clone()),
                    scalar_y: None,
                },
            ));
        }
        Ok(decoded)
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
        let m = modulus_for_curve(self.curve);
        let reduced = mod_reduce_arbitrary_be(payload.wide_bytes, &m);
        if params.zero_policy == ScalarZeroPolicy::Reject
            && reduced == [0_u8; SCALAR_CANONICAL_BYTES]
        {
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        Ok(SyntheticScalar::from_be_bytes(reduced))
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
            bytes: payload.scalar.be_bytes,
        }
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        if let Some(carrier) = &payload.scalar.origin_carrier
            && carrier.scalar_x.form_descriptor() == params.form_descriptor
            && carrier.scalar_x.expose_secret_bytes() == payload.scalar.be_bytes.as_slice()
        {
            return Ok(carrier.scalar_x.clone());
        }
        Ok(build_elgamal_recipient_secret_key_view(
            ElGamalRecipientSecretKeyViewOverrides::default(),
        )
        .scalar_x)
    }

    fn g1_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G1Element {
        SyntheticG1 {
            dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g2_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G2Element {
        SyntheticG2 {
            dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g1_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G1Element {
        let mut dlog_be = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog_be[SCALAR_CANONICAL_BYTES - 1] = 1_u8;
        SyntheticG1 { dlog_be }
    }

    fn g2_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G2Element {
        let mut dlog_be = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog_be[SCALAR_CANONICAL_BYTES - 1] = 1_u8;
        SyntheticG2 { dlog_be }
    }

    fn g1_is_identity(
        &self,
        _: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        payload.element.dlog_be == [0_u8; SCALAR_CANONICAL_BYTES]
    }

    fn g2_is_identity(
        &self,
        _: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        payload.element.dlog_be == [0_u8; SCALAR_CANONICAL_BYTES]
    }

    fn g1_neg(
        &self,
        _: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG1 {
            dlog_be: mod_neg(&payload.element.dlog_be, &m),
        }
    }

    fn g2_neg(
        &self,
        _: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG2 {
            dlog_be: mod_neg(&payload.element.dlog_be, &m),
        }
    }

    fn g1_add(
        &self,
        _: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG1 {
            dlog_be: mod_add(&payload.lhs.dlog_be, &payload.rhs.dlog_be, &m),
        }
    }

    fn g2_add(
        &self,
        _: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG2 {
            dlog_be: mod_add(&payload.lhs.dlog_be, &payload.rhs.dlog_be, &m),
        }
    }

    fn g1_mul(
        &self,
        _: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG1 {
            dlog_be: mod_mul(&payload.element.dlog_be, &payload.scalar.be_bytes, &m),
        }
    }

    fn g2_mul(
        &self,
        _: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        let m = modulus_for_curve(self.curve);
        SyntheticG2 {
            dlog_be: mod_mul(&payload.element.dlog_be, &payload.scalar.be_bytes, &m),
        }
    }

    fn g1_msm(
        &self,
        _: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        if payload.terms.is_empty() || self.fault == SyntheticPairingFault::FailG1Msm {
            return Err(PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G1,
            });
        }
        if payload.terms.len() > MAX_MSM_TERMS {
            return Err(PairingCapabilityError::MsmTermsExceedMaximum {
                group: PairingGroupIdentifier::G1,
                actual_terms: payload.terms.len(),
                max_terms: MAX_MSM_TERMS,
            });
        }
        if self.fault == SyntheticPairingFault::IdentityG1Msm {
            return Ok(SyntheticG1 {
                dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
            });
        }
        let m = modulus_for_curve(self.curve);
        let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
        for term in payload.terms {
            let prod = mod_mul(&term.base.dlog_be, &term.scalar.be_bytes, &m);
            acc = mod_add(&acc, &prod, &m);
        }
        Ok(SyntheticG1 { dlog_be: acc })
    }

    fn g2_msm(
        &self,
        _: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        if payload.terms.is_empty() {
            return Err(PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G2,
            });
        }
        if payload.terms.len() > MAX_MSM_TERMS {
            return Err(PairingCapabilityError::MsmTermsExceedMaximum {
                group: PairingGroupIdentifier::G2,
                actual_terms: payload.terms.len(),
                max_terms: MAX_MSM_TERMS,
            });
        }
        if self.fault == SyntheticPairingFault::IdentityG2Msm {
            return Ok(SyntheticG2 {
                dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
            });
        }
        let m = modulus_for_curve(self.curve);
        let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
        for term in payload.terms {
            let prod = mod_mul(&term.base.dlog_be, &term.scalar.be_bytes, &m);
            acc = mod_add(&acc, &prod, &m);
        }
        Ok(SyntheticG2 { dlog_be: acc })
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.check_cyclic_subgroup(PairingGroupIdentifier::G1, params, payload)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        self.check_cyclic_subgroup(PairingGroupIdentifier::G2, params, payload)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        let dlog_be = decode_cyclic_point(
            self.curve,
            PairingGroupIdentifier::G1,
            params.format,
            params.identity_policy,
            payload.bytes,
        )?;
        Ok(SyntheticG1 { dlog_be })
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        let dlog_be = decode_cyclic_point(
            self.curve,
            PairingGroupIdentifier::G2,
            params.format,
            params.identity_policy,
            payload.bytes,
        )?;
        Ok(SyntheticG2 { dlog_be })
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        EncodedPoint {
            bytes: encode_cyclic_point(
                self.curve,
                PairingGroupIdentifier::G1,
                params.format,
                &payload.element.dlog_be,
            ),
        }
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        EncodedPoint {
            bytes: encode_cyclic_point(
                self.curve,
                PairingGroupIdentifier::G2,
                params.format,
                &payload.element.dlog_be,
            ),
        }
    }

    fn pairing_product_is_one(
        &self,
        _: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        let is_verifier_weighted_check =
            payload.terms.len() >= super::BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT;
        if payload.terms.is_empty()
            || (is_verifier_weighted_check
                && self.fault == SyntheticPairingFault::FailPairingProduct)
        {
            return Err(PairingCapabilityError::EmptyPairingTerms);
        }
        if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
            return Err(PairingCapabilityError::PairingTermsExceedMaximum {
                actual_pairs: payload.terms.len(),
                max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
            });
        }
        if is_verifier_weighted_check {
            match self.fault {
                SyntheticPairingFault::FalsePairingProduct => return Ok(false),
                SyntheticPairingFault::TruePairingProduct => return Ok(true),
                SyntheticPairingFault::Healthy
                | SyntheticPairingFault::FailPairingProduct
                | SyntheticPairingFault::FailG1Msm
                | SyntheticPairingFault::IdentityG1Msm
                | SyntheticPairingFault::IdentityG2Msm => {}
            }
        }
        let m = modulus_for_curve(self.curve);
        let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
        for pair in payload.terms {
            let prod = mod_mul(&pair.g1.dlog_be, &pair.g2.dlog_be, &m);
            acc = mod_add(&acc, &prod, &m);
        }
        Ok(acc == [0_u8; SCALAR_CANONICAL_BYTES])
    }

    fn encode_pairing_product(
        &self,
        _params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        if payload.terms.is_empty() {
            return Err(PairingCapabilityError::EmptyPairingTerms);
        }
        Ok(build_elgamal_recipient_secret_key_view(
            ElGamalRecipientSecretKeyViewOverrides::default(),
        )
        .scalar_x)
    }
}
