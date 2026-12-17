//! Declaration-only proxy stubs and admission/anchor obligation check [`verify_admission_and_anchor_obligations`] for [`super::run_schnorr_prover_conformance`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashBytesToScalarParams, HashBytesToScalarPayload,
    HashBytesToScalarReturn, HashFrameToScalarParams, HashFrameToScalarPayload,
    HashFrameToScalarReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParamsOverrides, PairingCapabilityError,
    PairingCurveIdentifier, PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams,
    ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
    build_pairing_capability_declaration,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::SchnorrIdentityScope;
use super::interface_capability::{
    ISchnorrProverCapability, ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
    SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload,
};
use super::interface_error::{
    InternalConformanceUnitReturn, SchnorrProverConformanceCheck, SchnorrProverConformanceError,
    SchnorrProverConformanceParams, SchnorrProverRegressionCase,
};
use super::interface_material::{
    SchnorrProverCapability, SchnorrProverCapabilityConstructorParams,
};
use super::mock::default_verifier_form_for_curve;
use super::mock_fixtures::{decode_seed_scalar, encode_parameter_set_from_points};

#[derive(Clone, PartialEq, Eq)]
struct ProxyScalar([u8; SCALAR_CANONICAL_BYTES]);

impl std::fmt::Debug for ProxyScalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyScalar([REDACTED])")
    }
}

impl ConstantTimeEq for ProxyScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Zeroize for ProxyScalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Copy, Debug)]
struct DeclarationOnlyPairing {
    declaration: PairingCapabilityDeclaration,
}

impl IPairingCapability for DeclarationOnlyPairing {
    type Scalar = ProxyScalar;
    type G1Element = u8;
    type G2Element = u8;

    fn declaration(
        &self,
        _: DeclarationParams,
        _: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.declaration
    }
    fn scalar_zero(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> Self::Scalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_one(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> Self::Scalar {
        ProxyScalar([1_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_is_zero(
        &self,
        _: ScalarInspectParams,
        p: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool {
        p.scalar.0 == [0_u8; SCALAR_CANONICAL_BYTES]
    }
    fn scalar_neg(
        &self,
        _: ScalarUnaryParams,
        p: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        p.scalar.clone()
    }
    fn scalar_add(
        &self,
        _: ScalarBinaryParams,
        p: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        p.lhs.clone()
    }
    fn scalar_sub(
        &self,
        _: ScalarBinaryParams,
        p: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        p.lhs.clone()
    }
    fn scalar_mul(
        &self,
        _: ScalarBinaryParams,
        p: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar {
        p.lhs.clone()
    }
    fn scalar_invert(
        &self,
        _: ScalarInvertParams,
        _: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn decode_scalar(
        &self,
        _: DecodeScalarParams,
        _: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn decode_secret_scalar(
        &self,
        _: DecodeScalarParams,
        _: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn reduce_wide_scalar(
        &self,
        _: ReduceWideScalarParams,
        _: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn reduce_secret_wide_scalar(
        &self,
        _: ReduceWideScalarParams,
        _: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn encode_scalar(
        &self,
        _: EncodeScalarParams,
        p: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar {
        EncodedScalar { bytes: p.scalar.0 }
    }
    fn encode_secret_scalar(
        &self,
        _: EncodeSecretScalarParams,
        _: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn g1_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        0
    }
    fn g2_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        0
    }
    fn g1_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        1
    }
    fn g2_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        1
    }
    fn g1_is_identity(&self, _: GroupInspectParams, p: GroupInspectPayload<'_, u8>) -> bool {
        *p.element == 0
    }
    fn g2_is_identity(&self, _: GroupInspectParams, p: GroupInspectPayload<'_, u8>) -> bool {
        *p.element == 0
    }
    fn g1_neg(&self, _: GroupUnaryParams, p: GroupUnaryPayload<'_, u8>) -> u8 {
        *p.element
    }
    fn g2_neg(&self, _: GroupUnaryParams, p: GroupUnaryPayload<'_, u8>) -> u8 {
        *p.element
    }
    fn g1_add(&self, _: GroupBinaryParams, p: GroupBinaryPayload<'_, u8>) -> u8 {
        *p.lhs
    }
    fn g2_add(&self, _: GroupBinaryParams, p: GroupBinaryPayload<'_, u8>) -> u8 {
        *p.lhs
    }
    fn g1_mul(
        &self,
        _: GroupScalarMulParams,
        p: GroupScalarMulPayload<'_, u8, Self::Scalar>,
    ) -> u8 {
        *p.element
    }
    fn g2_mul(
        &self,
        _: GroupScalarMulParams,
        p: GroupScalarMulPayload<'_, u8, Self::Scalar>,
    ) -> u8 {
        *p.element
    }
    fn g1_msm(
        &self,
        _: GroupMsmParams,
        _: GroupMsmPayload<'_, u8, Self::Scalar>,
    ) -> GroupValueReturn<u8> {
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: pairing_capability::pairing_trait::PairingGroupIdentifier::G1,
        })
    }
    fn g2_msm(
        &self,
        _: GroupMsmParams,
        _: GroupMsmPayload<'_, u8, Self::Scalar>,
    ) -> GroupValueReturn<u8> {
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: pairing_capability::pairing_trait::PairingGroupIdentifier::G2,
        })
    }
    fn check_g1_subgroup(
        &self,
        _: CheckSubgroupParams,
        _: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn check_g2_subgroup(
        &self,
        _: CheckSubgroupParams,
        _: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn decode_g1(&self, _: DecodePointParams, _: EncodedPointPayload<'_>) -> GroupValueReturn<u8> {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn decode_g2(&self, _: DecodePointParams, _: EncodedPointPayload<'_>) -> GroupValueReturn<u8> {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn encode_g1(&self, _: EncodePointParams, p: GroupInspectPayload<'_, u8>) -> EncodedPoint {
        EncodedPoint {
            bytes: vec![*p.element],
        }
    }
    fn encode_g2(&self, _: EncodePointParams, p: GroupInspectPayload<'_, u8>) -> EncodedPoint {
        EncodedPoint {
            bytes: vec![*p.element],
        }
    }
    fn pairing_product_is_one(
        &self,
        _: PairingProductParams,
        _: PairingProductPayload<'_, u8, u8>,
    ) -> PairingProductCheckReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn encode_pairing_product(
        &self,
        _: EncodePairingProductParams,
        _: PairingProductPayload<'_, u8, u8>,
    ) -> SecretMaterialReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
}

#[derive(Clone, Copy, Debug)]
struct DeclarationOnlyHasher {
    algorithm: HashToScalarAlgorithmId,
}

impl IHashToScalarCapability for DeclarationOnlyHasher {
    fn algorithm_id(&self, _: AlgorithmIdParams, _: AlgorithmIdPayload) -> HashToScalarAlgorithmId {
        self.algorithm
    }
    fn hash_bytes_to_scalar(
        &self,
        _: HashBytesToScalarParams,
        _: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        })
    }
    fn hash_frame_to_scalar(
        &self,
        _: HashFrameToScalarParams,
        _: HashFrameToScalarPayload<'_>,
    ) -> HashFrameToScalarReturn {
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        })
    }
}

pub(super) fn fail_check(
    failed_check: SchnorrProverConformanceCheck,
    detail: impl Into<String>,
    case: Option<&SchnorrProverRegressionCase>,
) -> SchnorrProverConformanceError {
    SchnorrProverConformanceError {
        failed_check,
        detail: detail.into(),
        minimized_regression: case.cloned().map(Box::new),
    }
}

pub(super) fn verify_admission_and_anchor_obligations<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    capability: &SchnorrProverCapability<P, H>,
    params: SchnorrProverConformanceParams,
) -> InternalConformanceUnitReturn {
    let check_adm = SchnorrProverConformanceCheck::CollaboratorAndSuiteAdmission;
    let decl = capability.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );
    if decl.curve() != params.expected_curve
        || decl.scalar_hash_algorithm() != params.expected_scalar_hash_algorithm
    {
        return Err(fail_check(
            check_adm,
            "suite_declaration disagreed with expected_curve or expected_scalar_hash_algorithm",
            None,
        ));
    }

    let other_curve = match params.expected_curve {
        PairingCurveIdentifier::Bn254 => PairingCurveIdentifier::Bls12_381,
        PairingCurveIdentifier::Bls12_381 => PairingCurveIdentifier::Bn254,
    };
    let proxy_decl = build_pairing_capability_declaration(
        PairingCapabilityDeclarationConstructorParamsOverrides {
            curve: Some(other_curve),
            ..PairingCapabilityDeclarationConstructorParamsOverrides::default()
        },
    );
    if SchnorrProverCapability::try_new(SchnorrProverCapabilityConstructorParams {
        expected_curve: params.expected_curve,
        expected_scalar_hash_algorithm: params.expected_scalar_hash_algorithm,
        pairing: DeclarationOnlyPairing {
            declaration: proxy_decl,
        },
        scalar_hash: DeclarationOnlyHasher {
            algorithm: params.expected_scalar_hash_algorithm,
        },
    })
    .is_ok()
    {
        return Err(fail_check(
            check_adm,
            "SchnorrProverCapability::try_new admitted mismatched curve declaration",
            None,
        ));
    }

    if decl.admits_verifier_form(VerifierForm::Lnp22VeCat5RegimeB)
        || decl.admits_verifier_form(default_verifier_form_for_curve(other_curve))
    {
        return Err(fail_check(
            check_adm,
            "suite_declaration admitted non-pairing or cross-curve VerifierForm",
            None,
        ));
    }

    let check_anc = SchnorrProverConformanceCheck::VerificationAnchorIdentityBinding;
    let vf = default_verifier_form_for_curve(params.expected_curve);
    let asset_cf = SchnorrIdentityScope::Asset
        .resolve_credential_form(vf)
        .map_err(|e| fail_check(check_anc, e.to_string(), None))?;
    let ent_cf = SchnorrIdentityScope::Entitlement
        .resolve_credential_form(vf)
        .map_err(|e| fail_check(check_anc, e.to_string(), None))?;
    let pairing = capability.pairing();
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(pairing, [0x03_u8; SCALAR_CANONICAL_BYTES]),
        },
    );
    let u1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(pairing, [0x05_u8; SCALAR_CANONICAL_BYTES]),
        },
    );
    let hpub = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &decode_seed_scalar(pairing, [0x07_u8; SCALAR_CANONICAL_BYTES]),
        },
    );
    let ps_asset = encode_parameter_set_from_points(
        pairing,
        asset_cf,
        [0x41_u8; BYTES64_IDENTIFIER_BYTES],
        &u0,
        &u1,
        &hpub,
    );
    let ps_ent = encode_parameter_set_from_points(
        pairing,
        ent_cf,
        [0x41_u8; BYTES64_IDENTIFIER_BYTES],
        &u0,
        &u1,
        &hpub,
    );
    let anchor_asset = capability
        .resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form: vf,
                identity_scope: SchnorrIdentityScope::Asset,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: &ps_asset,
                asset_root_bytes: [0x31_u8; 64],
                target_entitlement_bytes: None,
            },
        )
        .map_err(|e| fail_check(check_anc, e.to_string(), None))?;
    let anchor_ent_1 = capability
        .resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form: vf,
                identity_scope: SchnorrIdentityScope::Entitlement,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: &ps_ent,
                asset_root_bytes: [0x31_u8; 64],
                target_entitlement_bytes: Some(&[0x51_u8; 32]),
            },
        )
        .map_err(|e| fail_check(check_anc, e.to_string(), None))?;
    let anchor_ent_2 = capability
        .resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form: vf,
                identity_scope: SchnorrIdentityScope::Entitlement,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: &ps_ent,
                asset_root_bytes: [0x31_u8; 64],
                target_entitlement_bytes: Some(&[0x52_u8; 32]),
            },
        )
        .map_err(|e| fail_check(check_anc, e.to_string(), None))?;
    if anchor_asset.target_point_f_i_g1_evm_bytes == anchor_ent_1.target_point_f_i_g1_evm_bytes
        || anchor_ent_1.target_point_f_i_g1_evm_bytes == anchor_ent_2.target_point_f_i_g1_evm_bytes
    {
        return Err(fail_check(
            check_anc,
            "resolve_verification_anchor failed to separate Asset vs distinct Entitlement target points F_I",
            None,
        ));
    }

    Ok(())
}
