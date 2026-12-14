//! `#[cfg(test)]` prime-order `BN254` `r`-torsion bilinear capability model for conformance and cross-library parity runner tests.

#![allow(clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use num_bigint::BigUint;
use subtle::ConstantTimeEq;

use super::interface::{
    BN254_TARGET_GROUP_BYTES, MAX_MSM_TERMS, PairingCapabilityDeclaration, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES, ScalarZeroPolicy,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use super::interface_capability::{
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DeclarationParams,
    DeclarationPayload, DecodePointParams, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodePairingProductParams, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, GroupValueReturn,
    IPairingCapability, PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload,
    ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams,
    ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
};
use super::mock::{
    PairingCapabilityDeclarationConstructorParamsOverrides, build_pairing_capability_declaration,
};
use super::test_synthetic_codec::{
    DecodedCyclicPoint, SyntheticFault, SyntheticG1, SyntheticG2, SyntheticScalar,
    biguint_to_be_32, decode_cyclic_dlog, dlog_add, dlog_mul, encode_cyclic_point,
    eval_pairing_dlog, parse_cyclic_point, scalar_modulus,
};

/// Prime-order `BN254` `r`-torsion bilinear capability model with configurable fault injection.
#[derive(Clone, Copy, Debug)]
pub(super) struct SyntheticBn254Capability {
    pub(super) fault: SyntheticFault,
}

impl SyntheticBn254Capability {
    pub(super) const fn healthy() -> Self {
        Self {
            fault: SyntheticFault::Healthy,
        }
    }

    pub(super) const fn with_fault(fault: SyntheticFault) -> Self {
        Self { fault }
    }
}

impl IPairingCapability for SyntheticBn254Capability {
    type Scalar = SyntheticScalar;
    type G1Element = SyntheticG1;
    type G2Element = SyntheticG2;

    fn declaration(
        &self,
        _params: DeclarationParams,
        _payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        let curve = if self.fault == SyntheticFault::WrongDeclaration {
            PairingCurveIdentifier::Bls12_381
        } else {
            PairingCurveIdentifier::Bn254
        };
        build_pairing_capability_declaration(
            PairingCapabilityDeclarationConstructorParamsOverrides {
                curve: Some(curve),
                ..Default::default()
            },
        )
    }

    fn scalar_zero(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        SyntheticScalar {
            be_bytes: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn scalar_one(
        &self,
        _params: ScalarConstantParams,
        _payload: ScalarConstantPayload,
    ) -> Self::Scalar {
        let mut be_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
        be_bytes[SCALAR_CANONICAL_BYTES - 1] = 1;
        SyntheticScalar { be_bytes }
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
        let r = scalar_modulus();
        let a = BigUint::from_bytes_be(&payload.scalar.be_bytes);
        let out = if a == BigUint::ZERO {
            BigUint::ZERO
        } else {
            &r - &a
        };
        SyntheticScalar {
            be_bytes: biguint_to_be_32(&out),
        }
    }

    fn scalar_add(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let r = scalar_modulus();
        let mut sum = (BigUint::from_bytes_be(&payload.lhs.be_bytes)
            + BigUint::from_bytes_be(&payload.rhs.be_bytes))
            % &r;
        if self.fault == SyntheticFault::CorruptScalarAddition {
            sum = (sum + BigUint::from(1_u8)) % &r;
        }
        SyntheticScalar {
            be_bytes: biguint_to_be_32(&sum),
        }
    }

    fn scalar_sub(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let r = scalar_modulus();
        let lhs = BigUint::from_bytes_be(&payload.lhs.be_bytes);
        let rhs = BigUint::from_bytes_be(&payload.rhs.be_bytes);
        let diff = (lhs + &r - rhs) % &r;
        SyntheticScalar {
            be_bytes: biguint_to_be_32(&diff),
        }
    }

    fn scalar_mul(
        &self,
        _params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        let r = scalar_modulus();
        let prod = (BigUint::from_bytes_be(&payload.lhs.be_bytes)
            * BigUint::from_bytes_be(&payload.rhs.be_bytes))
            % &r;
        SyntheticScalar {
            be_bytes: biguint_to_be_32(&prod),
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
                curve: PairingCurveIdentifier::Bn254,
            });
        }
        let r = scalar_modulus();
        let exp = &r - BigUint::from(2_u8);
        let inv = BigUint::from_bytes_be(&payload.scalar.be_bytes).modpow(&exp, &r);
        Ok(SyntheticScalar {
            be_bytes: biguint_to_be_32(&inv),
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
        let value = BigUint::from_bytes_be(payload.bytes);
        if value >= scalar_modulus() {
            return Err(PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            });
        }
        if params.zero_policy == ScalarZeroPolicy::Reject && value == BigUint::ZERO {
            return Err(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            });
        }
        Ok(SyntheticScalar {
            be_bytes: biguint_to_be_32(&value),
        })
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
        let reduced = BigUint::from_bytes_be(payload.wide_bytes) % scalar_modulus();
        if params.zero_policy == ScalarZeroPolicy::Reject && reduced == BigUint::ZERO {
            return Err(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            });
        }
        Ok(SyntheticScalar {
            be_bytes: biguint_to_be_32(&reduced),
        })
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
        let mut bytes = payload.scalar.be_bytes;
        if self.fault == SyntheticFault::CorruptScalarEncoding {
            bytes[SCALAR_CANONICAL_BYTES - 1] ^= 0x01;
        }
        EncodedScalar { bytes }
    }

    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: params.form_descriptor,
            secret_bytes: payload.scalar.be_bytes.to_vec(),
        })
        .map_err(|source| PairingCapabilityError::SecretWrapper { source })
    }

    fn g1_identity(&self, _p: GroupConstantParams, _q: GroupConstantPayload) -> Self::G1Element {
        SyntheticG1 {
            dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g2_identity(&self, _p: GroupConstantParams, _q: GroupConstantPayload) -> Self::G2Element {
        SyntheticG2 {
            dlog_be: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }

    fn g1_generator(&self, _p: GroupConstantParams, _q: GroupConstantPayload) -> Self::G1Element {
        let mut dlog_be = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog_be[SCALAR_CANONICAL_BYTES - 1] = 1;
        SyntheticG1 { dlog_be }
    }

    fn g2_generator(&self, _p: GroupConstantParams, _q: GroupConstantPayload) -> Self::G2Element {
        let mut dlog_be = [0_u8; SCALAR_CANONICAL_BYTES];
        dlog_be[SCALAR_CANONICAL_BYTES - 1] = 1;
        SyntheticG2 { dlog_be }
    }

    fn g1_is_identity(
        &self,
        _p: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool {
        payload.element.dlog_be == [0_u8; SCALAR_CANONICAL_BYTES]
    }

    fn g2_is_identity(
        &self,
        _p: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool {
        payload.element.dlog_be == [0_u8; SCALAR_CANONICAL_BYTES]
    }

    fn g1_neg(
        &self,
        _p: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        let s = SyntheticScalar {
            be_bytes: payload.element.dlog_be,
        };
        SyntheticG1 {
            dlog_be: self
                .scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &s })
                .be_bytes,
        }
    }

    fn g2_neg(
        &self,
        _p: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        let s = SyntheticScalar {
            be_bytes: payload.element.dlog_be,
        };
        SyntheticG2 {
            dlog_be: self
                .scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &s })
                .be_bytes,
        }
    }

    fn g1_add(
        &self,
        _p: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element {
        SyntheticG1 {
            dlog_be: dlog_add(&payload.lhs.dlog_be, &payload.rhs.dlog_be),
        }
    }

    fn g2_add(
        &self,
        _p: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element {
        SyntheticG2 {
            dlog_be: dlog_add(&payload.lhs.dlog_be, &payload.rhs.dlog_be),
        }
    }

    fn g1_mul(
        &self,
        _p: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element {
        SyntheticG1 {
            dlog_be: dlog_mul(&payload.element.dlog_be, &payload.scalar.be_bytes),
        }
    }

    fn g2_mul(
        &self,
        _p: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element {
        SyntheticG2 {
            dlog_be: dlog_mul(&payload.element.dlog_be, &payload.scalar.be_bytes),
        }
    }

    fn g1_msm(
        &self,
        _p: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element> {
        if payload.terms.is_empty() {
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
        if self.fault == SyntheticFault::CorruptG1Msm {
            return Ok(self.g1_identity(GroupConstantParams, GroupConstantPayload));
        }
        let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
        for term in payload.terms {
            let scaled = dlog_mul(&term.base.dlog_be, &term.scalar.be_bytes);
            acc = dlog_add(&acc, &scaled);
        }
        Ok(SyntheticG1 { dlog_be: acc })
    }

    fn g2_msm(
        &self,
        _p: GroupMsmParams,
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
        let mut acc = [0_u8; SCALAR_CANONICAL_BYTES];
        for term in payload.terms {
            let scaled = dlog_mul(&term.base.dlog_be, &term.scalar.be_bytes);
            acc = dlog_add(&acc, &scaled);
        }
        Ok(SyntheticG2 { dlog_be: acc })
    }

    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        match parse_cyclic_point(payload.bytes, params.format, PairingGroupIdentifier::G1)? {
            DecodedCyclicPoint::PrimeTorsion(_) => Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: true,
            }),
            DecodedCyclicPoint::CofactorCoset => Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: false,
            }),
        }
    }

    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        match parse_cyclic_point(payload.bytes, params.format, PairingGroupIdentifier::G2)? {
            DecodedCyclicPoint::PrimeTorsion(_) => Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: true,
            }),
            DecodedCyclicPoint::CofactorCoset => Ok(CheckSubgroupSuccessReturn {
                in_prime_subgroup: self.fault == SyntheticFault::AcceptOutsideSubgroupG2,
            }),
        }
    }

    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element> {
        let dlog_be = decode_cyclic_dlog(
            payload.bytes,
            params.format,
            params.identity_policy,
            PairingGroupIdentifier::G1,
            false,
        )?;
        Ok(SyntheticG1 { dlog_be })
    }

    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element> {
        let dlog_be = decode_cyclic_dlog(
            payload.bytes,
            params.format,
            params.identity_policy,
            PairingGroupIdentifier::G2,
            self.fault == SyntheticFault::AcceptOutsideSubgroupG2,
        )?;
        Ok(SyntheticG2 { dlog_be })
    }

    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint {
        let mut bytes = encode_cyclic_point(
            &payload.element.dlog_be,
            params.format,
            PairingGroupIdentifier::G1,
        );
        if self.fault == SyntheticFault::CorruptG1Encoding {
            bytes[1] ^= 0x55;
        }
        EncodedPoint { bytes }
    }

    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint {
        EncodedPoint {
            bytes: encode_cyclic_point(
                &payload.element.dlog_be,
                params.format,
                PairingGroupIdentifier::G2,
            ),
        }
    }

    fn pairing_product_is_one(
        &self,
        _params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn {
        let total = eval_pairing_dlog(payload.terms)?;
        let is_one = total == BigUint::ZERO;
        Ok(if self.fault == SyntheticFault::InvertPairingVerdict {
            !is_one
        } else {
            is_one
        })
    }

    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn {
        let total = eval_pairing_dlog(payload.terms)?;
        let mut gt_bytes = vec![0_u8; BN254_TARGET_GROUP_BYTES];
        gt_bytes[..SCALAR_CANONICAL_BYTES].copy_from_slice(&biguint_to_be_32(&total));
        gt_bytes[BN254_TARGET_GROUP_BYTES - 1] = 0xA5;
        if self.fault == SyntheticFault::CorruptTargetGroupBytes {
            gt_bytes[BN254_TARGET_GROUP_BYTES - 1] ^= 0xFF;
        }
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: params.form_descriptor,
            secret_bytes: gt_bytes,
        })
        .map_err(|source| PairingCapabilityError::SecretWrapper { source })
    }
}
