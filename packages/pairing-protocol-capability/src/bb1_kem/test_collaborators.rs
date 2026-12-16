//! `#[cfg(test)]` prime-order cyclic bilinear pairing collaborator [`TestCyclicPairingCapability`] for [`super`] unit and conformance tests.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use pairing_capability::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, MAX_MSM_TERMS,
    MAX_PAIRING_PRODUCT_PAIRS, MsmTerm, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParamsOverrides, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, PairingProductCheckReturn,
    PairingProductParams, PairingProductPayload, PairingTerm, ReduceSecretWideScalarPayload,
    ReduceWideScalarParams, ReduceWideScalarPayload, SCALAR_CANONICAL_BYTES, ScalarBinaryParams,
    ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload, ScalarInspectParams,
    ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
    ScalarValueReturn, ScalarZeroPolicy, SecretMaterialReturn, WIDE_SCALAR_REDUCTION_BYTES,
    build_pairing_capability_declaration,
};
use subtle::ConstantTimeEq;

pub(super) use super::test_collaborators_codec::{
    TestG1, TestG2, TestPairingFault, TestScalar, add_mod_32, mul_mod_32,
    off_curve_compressed_bytes, off_curve_evm_bytes,
};
use super::test_collaborators_codec::{
    check_subgroup_for_group, decode_subgroup_dlog, encode_test_point, inv_mod_32,
    modulus_for_curve, neg_mod_32, reduce_bytes_mod_32,
};

fn accumulate_msm_dlog<G>(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    terms: &[MsmTerm<G, TestScalar>],
    extract_dlog: fn(&G) -> [u8; SCALAR_CANONICAL_BYTES],
) -> Result<[u8; SCALAR_CANONICAL_BYTES], PairingCapabilityError> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyMsmTerms { group });
    }
    if terms.len() > MAX_MSM_TERMS {
        return Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group,
            actual_terms: terms.len(),
            max_terms: MAX_MSM_TERMS,
        });
    }
    let m = modulus_for_curve(curve);
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for term in terms {
        acc = add_mod_32(
            acc,
            mul_mod_32(extract_dlog(&term.base), term.scalar.bytes, m),
            m,
        );
    }
    Ok(acc)
}

fn accumulate_pairing_terms_dlog(
    curve: PairingCurveIdentifier,
    terms: &[PairingTerm<TestG1, TestG2>],
) -> Result<[u8; SCALAR_CANONICAL_BYTES], PairingCapabilityError> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    let m = modulus_for_curve(curve);
    let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
    for term in terms {
        acc = add_mod_32(acc, mul_mod_32(term.g1.dlog, term.g2.dlog, m), m);
    }
    Ok(acc)
}

/// Prime-order cyclic bilinear pairing capability model supporting `BN254` and `BLS12-381` (intentionally `!Clone`).
#[derive(Debug)]
pub(super) struct TestCyclicPairingCapability {
    curve: PairingCurveIdentifier,
    fault: TestPairingFault,
    g2_add_calls: AtomicUsize,
}

impl TestCyclicPairingCapability {
    pub(super) const fn new(curve: PairingCurveIdentifier, fault: TestPairingFault) -> Self {
        Self {
            curve,
            fault,
            g2_add_calls: AtomicUsize::new(0),
        }
    }

    pub(super) const fn healthy_bn254() -> Self {
        Self::new(PairingCurveIdentifier::Bn254, TestPairingFault::Healthy)
    }

    pub(super) const fn healthy_bls12_381() -> Self {
        Self::new(PairingCurveIdentifier::Bls12_381, TestPairingFault::Healthy)
    }
}

impl IPairingCapability for TestCyclicPairingCapability {
    type Scalar = TestScalar;
    type G1Element = TestG1;
    type G2Element = TestG2;

    fn declaration(
        &self,
        _params: DeclarationParams,
        _payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        let reported_curve = if self.fault == TestPairingFault::WrongDeclarationCurve {
            match self.curve {
                PairingCurveIdentifier::Bn254 => PairingCurveIdentifier::Bls12_381,
                PairingCurveIdentifier::Bls12_381 => PairingCurveIdentifier::Bn254,
            }
        } else {
            self.curve
        };
        build_pairing_capability_declaration(
            PairingCapabilityDeclarationConstructorParamsOverrides {
                curve: Some(reported_curve),
                ..Default::default()
            },
        )
    }

    fn scalar_zero(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        TestScalar {
            bytes: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
        bytes[SCALAR_CANONICAL_BYTES - 1] = 1;
        TestScalar { bytes }
    }

    fn scalar_is_zero(
        &self,
        _params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        bool::from(payload.scalar.bytes.ct_eq(&[0_u8; SCALAR_CANONICAL_BYTES]))
    }

    fn scalar_neg(
        &self,
        _params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        TestScalar {
            bytes: neg_mod_32(payload.scalar.bytes, modulus_for_curve(self.curve)),
        }
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        TestScalar {
            bytes: add_mod_32(
                payload.lhs.bytes,
                payload.rhs.bytes,
                modulus_for_curve(self.curve),
            ),
        }
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let m = modulus_for_curve(self.curve);
        TestScalar {
            bytes: add_mod_32(payload.lhs.bytes, neg_mod_32(payload.rhs.bytes, m), m),
        }
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        TestScalar {
            bytes: mul_mod_32(
                payload.lhs.bytes,
                payload.rhs.bytes,
                modulus_for_curve(self.curve),
            ),
        }
    }

    fn scalar_invert(
        &self,
        _params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        if payload.scalar.bytes == [0_u8; SCALAR_CANONICAL_BYTES] {
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        Ok(TestScalar {
            bytes: inv_mod_32(payload.scalar.bytes, modulus_for_curve(self.curve)),
        })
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
        let mut bytes = [0_u8; SCALAR_CANONICAL_BYTES];
        bytes.copy_from_slice(payload.bytes);
        if bytes >= modulus_for_curve(self.curve) {
            return Err(PairingCapabilityError::NonCanonicalScalar { curve: self.curve });
        }
        if params.zero_policy == ScalarZeroPolicy::Reject && bytes == [0_u8; SCALAR_CANONICAL_BYTES]
        {
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        Ok(TestScalar { bytes })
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
        let bytes = reduce_bytes_mod_32(payload.wide_bytes, modulus_for_curve(self.curve));
        if params.zero_policy == ScalarZeroPolicy::Reject && bytes == [0_u8; SCALAR_CANONICAL_BYTES]
        {
            return Err(PairingCapabilityError::ZeroScalarDisallowed { curve: self.curve });
        }
        Ok(TestScalar { bytes })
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
            bytes: payload.scalar.bytes,
        }
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: params.form_descriptor,
            secret_bytes: payload.scalar.bytes.to_vec(),
        })
        .map_err(|source| PairingCapabilityError::SecretWrapper { source })
    }

    fn g1_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G1Element {
        TestG1 {
            dlog: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g2_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G2Element {
        TestG2 {
            dlog: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g1_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G1Element {
        let mut dlog = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog[SCALAR_CANONICAL_BYTES - 1] = 1;
        TestG1 { dlog }
    }

    fn g2_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> Self::G2Element {
        let mut dlog = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog[SCALAR_CANONICAL_BYTES - 1] = 1;
        TestG2 { dlog }
    }

    fn g1_is_identity(
        &self,
        _: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        if self.fault == TestPairingFault::SuppressG1IdentityCheck {
            false
        } else {
            payload.element.dlog == [0_u8; SCALAR_CANONICAL_BYTES]
        }
    }

    fn g2_is_identity(
        &self,
        _: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        payload.element.dlog == [0_u8; SCALAR_CANONICAL_BYTES]
    }

    fn g1_neg(
        &self,
        _: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> TestG1 {
        TestG1 {
            dlog: neg_mod_32(payload.element.dlog, modulus_for_curve(self.curve)),
        }
    }

    fn g2_neg(
        &self,
        _: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> TestG2 {
        TestG2 {
            dlog: neg_mod_32(payload.element.dlog, modulus_for_curve(self.curve)),
        }
    }

    fn g1_add(
        &self,
        _: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> TestG1 {
        TestG1 {
            dlog: add_mod_32(
                payload.lhs.dlog,
                payload.rhs.dlog,
                modulus_for_curve(self.curve),
            ),
        }
    }

    fn g2_add(
        &self,
        _: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> TestG2 {
        let call_idx = self.g2_add_calls.fetch_add(1, Ordering::SeqCst);
        let m = modulus_for_curve(self.curve);
        let mut dlog = add_mod_32(payload.lhs.dlog, payload.rhs.dlog, m);
        if let TestPairingFault::CorruptG2AddFromCall(start_call) = self.fault
            && call_idx >= start_call
        {
            let mut one = [0_u8; SCALAR_CANONICAL_BYTES];
            one[SCALAR_CANONICAL_BYTES - 1] = 1;
            dlog = add_mod_32(dlog, one, m);
        }
        TestG2 { dlog }
    }

    fn g1_mul(
        &self,
        _: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> TestG1 {
        TestG1 {
            dlog: mul_mod_32(
                payload.element.dlog,
                payload.scalar.bytes,
                modulus_for_curve(self.curve),
            ),
        }
    }

    fn g2_mul(
        &self,
        _: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> TestG2 {
        let m = modulus_for_curve(self.curve);
        let mut dlog = mul_mod_32(payload.element.dlog, payload.scalar.bytes, m);
        if self.fault == TestPairingFault::CorruptG2Mul {
            let mut one = [0_u8; SCALAR_CANONICAL_BYTES];
            one[SCALAR_CANONICAL_BYTES - 1] = 1;
            dlog = add_mod_32(dlog, one, m);
        }
        TestG2 { dlog }
    }

    fn g1_msm(
        &self,
        _: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        accumulate_msm_dlog(self.curve, PairingGroupIdentifier::G1, payload.terms, |g| {
            g.dlog
        })
        .map(|dlog| TestG1 { dlog })
    }

    fn g2_msm(
        &self,
        _: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element> {
        accumulate_msm_dlog(self.curve, PairingGroupIdentifier::G2, payload.terms, |g| {
            g.dlog
        })
        .map(|dlog| TestG2 { dlog })
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_subgroup_for_group(self.curve, PairingGroupIdentifier::G1, params, payload)
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        check_subgroup_for_group(self.curve, PairingGroupIdentifier::G2, params, payload)
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        decode_subgroup_dlog(self.curve, PairingGroupIdentifier::G1, params, payload)
            .map(|dlog| TestG1 { dlog })
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        decode_subgroup_dlog(self.curve, PairingGroupIdentifier::G2, params, payload)
            .map(|dlog| TestG2 { dlog })
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        EncodedPoint {
            bytes: encode_test_point(
                self.curve,
                PairingGroupIdentifier::G1,
                params.format,
                payload.element.dlog,
            ),
        }
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        EncodedPoint {
            bytes: encode_test_point(
                self.curve,
                PairingGroupIdentifier::G2,
                params.format,
                payload.element.dlog,
            ),
        }
    }

    fn pairing_product_is_one(
        &self,
        _: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        let acc = accumulate_pairing_terms_dlog(self.curve, payload.terms)?;
        if self.fault == TestPairingFault::AlwaysAcceptPairingCheck {
            return Ok(true);
        }
        if self.fault == TestPairingFault::AlwaysRejectPairingCheck {
            return Ok(false);
        }
        Ok(acc == [0_u8; SCALAR_CANONICAL_BYTES])
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        let mut acc = accumulate_pairing_terms_dlog(self.curve, payload.terms)?;
        if self.fault == TestPairingFault::CorruptTwoPairTargetEncoding && payload.terms.len() == 2
        {
            acc[SCALAR_CANONICAL_BYTES - 1] ^= 0x01;
        }
        let gt_len = self.curve.target_group_byte_length();
        let mut gt_bytes = vec![0xA5_u8; gt_len];
        gt_bytes[..SCALAR_CANONICAL_BYTES].copy_from_slice(&acc);
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: params.form_descriptor,
            secret_bytes: gt_bytes,
        })
        .map_err(|source| PairingCapabilityError::SecretWrapper { source })
    }
}
