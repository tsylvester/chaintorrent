//! Unit tests for [`SchnorrProverCapability::try_new`] collaborator admission and verification-anchor decoding/resolution.

#![allow(clippy::expect_used)]

use std::error::Error;

use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    EncodePointParams, GroupConstantParams, GroupConstantPayload, GroupElementBuilderOverrides,
    GroupInspectPayload, IPairingCapability, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, PairingVerifierFormIdentifier, SourceGroupEncodingFormat,
    TargetGroupEncodingIdentifier, build_g1_element,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::bb1_kem::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1BoundIdentityOverrides,
    Bb1DecodedParameterSetOverrides, Bb1IdentityTarget, Bb1KemCapabilityConstructorParamsOverrides,
    IBb1KemCapability, MAX_BB1_IDENTITY_COMPONENT_BYTES, MIN_BB1_IDENTITY_COMPONENT_BYTES,
    build_bb1_bound_identity, build_bb1_decoded_parameter_set, build_bb1_kem_capability,
};
use crate::elgamal_envelope::ElGamalEnvelopeError;

use super::mock_fixtures::encode_parameter_set_from_points;
use super::test_support_field_math::cofactor_coset_evm_point_bytes;
use super::test_support_models::{SyntheticPairingBackend, SyntheticScalarHashBackend};
use super::{
    AnchorFromBb1MaterialParams, AnchorFromBb1MaterialPayload, DecodeVerificationAnchorParams,
    DecodeVerificationAnchorPayload, ISchnorrProverCapability, ResolveVerificationAnchorParams,
    ResolveVerificationAnchorPayload, SchnorrContextField, SchnorrIdentityScope,
    SchnorrProverCapability, SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverError,
    SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload, build_schnorr_prover_capability,
    build_schnorr_prover_capability_constructor_params,
};

/// Covers: CR-09, BRANCH-CAPABILITY-TRY-NEW-COLLABORATOR-REFUSAL, BRANCH-CAPABILITY-TRY-NEW-VALID-AND-INSPECT
/// Contract: SchnorrProverCapability::try_new refuses mismatched curve or scalar-hash collaborators without Clone bounds, and admits matching collaborators exposing pairing(), scalar_hash(), elgamal(), and suite_declaration().
/// Arrange: BN254 and BLS12-381 SyntheticPairingBackend instances and CShake256Wide / Keccak256 SyntheticScalarHashBackend instances.
/// Act: attempt try_new with mismatched curve and mismatched hash algorithm, then construct valid BN254 and BLS12-381 capabilities and inspect accessors.
/// Assert: mismatched calls return ElGamalEnvelope errors with downcastable source(), and valid calls project exact suite declaration metadata.
#[test]
fn capability_try_new_enforces_collaborator_admission_and_exposes_accessors() {
    // Arrange
    let bn_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let keccak_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::Keccak256);

    // Act
    let curve_refusal =
        SchnorrProverCapability::try_new(build_schnorr_prover_capability_constructor_params(
            bn_pairing,
            cshake_hash,
            SchnorrProverCapabilityConstructorParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bls12_381),
                expected_scalar_hash_algorithm: None,
            },
        ));
    let hash_refusal =
        SchnorrProverCapability::try_new(build_schnorr_prover_capability_constructor_params(
            bn_pairing,
            keccak_hash,
            SchnorrProverCapabilityConstructorParamsOverrides {
                expected_curve: None,
                expected_scalar_hash_algorithm: Some(HashToScalarAlgorithmId::CShake256Wide),
            },
        ));
    let bls_prover = build_schnorr_prover_capability(
        bls_pairing,
        cshake_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let bn_prover = build_schnorr_prover_capability(
        bn_pairing,
        keccak_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let decl = bls_prover.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );
    let bn_decl = bn_prover.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );

    // Assert
    let expected_curve_inner = ElGamalEnvelopeError::PairingCapability(
        PairingCapabilityError::CollaboratorCurveMismatch {
            expected: PairingCurveIdentifier::Bls12_381,
            actual: PairingCurveIdentifier::Bn254,
        },
    );
    let expected_hash_inner = ElGamalEnvelopeError::ScalarHashAlgorithmMismatch {
        expected_algorithm: HashToScalarAlgorithmId::CShake256Wide,
        actual_algorithm: HashToScalarAlgorithmId::Keccak256,
    };
    let curve_err = curve_refusal.expect_err("curve mismatch must fail closed");
    let hash_err = hash_refusal.expect_err("hash mismatch must fail closed");
    assert_eq!(
        curve_err,
        SchnorrProverError::ElGamalEnvelope(expected_curve_inner.clone())
    );
    assert_eq!(
        curve_err
            .source()
            .and_then(|s| s.downcast_ref::<ElGamalEnvelopeError>()),
        Some(&expected_curve_inner)
    );
    assert_eq!(
        hash_err,
        SchnorrProverError::ElGamalEnvelope(expected_hash_inner.clone())
    );
    assert_eq!(
        hash_err
            .source()
            .and_then(|s| s.downcast_ref::<ElGamalEnvelopeError>()),
        Some(&expected_hash_inner)
    );
    assert_eq!(
        (
            bls_prover.pairing(),
            bls_prover.scalar_hash(),
            bls_prover.elgamal().pairing()
        ),
        (&bls_pairing, &cshake_hash, &bls_pairing)
    );
    assert_eq!(
        (
            bn_prover.pairing(),
            bn_prover.scalar_hash(),
            bn_decl.curve(),
            bn_decl.scalar_hash_algorithm()
        ),
        (
            &bn_pairing,
            &keccak_hash,
            PairingCurveIdentifier::Bn254,
            HashToScalarAlgorithmId::Keccak256
        )
    );
    assert_eq!(
        (
            decl.curve(),
            decl.pairing_verifier_form(),
            decl.target_group_encoding(),
            decl.scalar_modulus_id(),
            decl.scalar_hash_algorithm(),
        ),
        (
            PairingCurveIdentifier::Bls12_381,
            PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            TargetGroupEncodingIdentifier::Bls12_381Cfrg,
            ScalarFieldModulusId::Bls12381,
            HashToScalarAlgorithmId::CShake256Wide,
        )
    );
} // capability_try_new_enforces_collaborator_admission_and_exposes_accessors

/// Covers: CD-01, CD-02, CR-09, BRANCH-ANCHOR-VERIFIER-SCOPE-OR-DIGEST-REFUSAL, BRANCH-ANCHOR-POINT-OR-GENERATOR-REFUSAL, BRANCH-RESOLVE-ANCHOR-PARAM-SET-OR-IDENTITY-BIND-REFUSAL, BRANCH-ANCHOR-VALID
/// Contract: decode_verification_anchor, anchor_from_bb1_material, and resolve_verification_anchor enforce verifier/scope/digest admission, prime-subgroup non-identity points, canonical generators, and exact Bb1KemCapability::bind_identity F_I agreement across Asset and Entitlement scopes.
/// Arrange: BLS12-381 SchnorrProverCapability and Bb1KemCapability over shared SyntheticPairingBackend and SyntheticScalarHashBackend, valid Boneh-Boyen parameter sets, and corrupted anchor/entitlement inputs.
/// Act: resolve anchors via all three methods across Asset and Entitlement scopes and exercise each refusal condition.
/// Assert: all three methods produce bit-for-bit identical SchnorrVerificationAnchor outputs matching Bb1KemCapability::bind_identity, and every refusal returns its exact SchnorrProverError variant.
#[test]
fn verification_anchor_methods_agree_with_bb1_kem_and_refuse_malformed_inputs() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let scalar_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let prover = build_schnorr_prover_capability(
        pairing,
        scalar_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let bb1 = build_bb1_kem_capability(
        pairing,
        scalar_hash,
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );

    let digest_bytes = [0x41_u8; BYTES64_IDENTIFIER_BYTES];
    let asset_root = [0x31_u8; MERKLE_ROOT_BYTE_LENGTH];
    let ent_bytes = [0x51_u8; 32];
    let scope_fixtures: Vec<_> = [
        (
            "asset",
            CredentialForm::BonehBoyenBls12_381Asset,
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            SchnorrIdentityScope::Asset,
            Bb1IdentityTarget::Asset {
                asset_id_bytes: &asset_root,
            },
            None,
        ),
        (
            "entitlement",
            CredentialForm::BonehBoyenBls12_381Entitlement,
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            SchnorrIdentityScope::Entitlement,
            Bb1IdentityTarget::Entitlement {
                asset_id_bytes: &asset_root,
                entitlement_id_bytes: &ent_bytes,
            },
            Some(ent_bytes.as_slice()),
        ),
    ]
    .into_iter()
    .map(|(label, cf, ps_form, scope, target, target_ent)| {
        let dec_ps = build_bb1_decoded_parameter_set(
            &pairing,
            Bb1DecodedParameterSetOverrides {
                credential_form: Some(cf),
                ..Bb1DecodedParameterSetOverrides::default()
            },
        );
        let ps_prod = encode_parameter_set_from_points(
            &pairing,
            cf,
            digest_bytes,
            &dec_ps.u0,
            &dec_ps.u1,
            &dec_ps.hpub,
        );
        let b_id = bb1
            .bind_identity(
                Bb1BindIdentityParams {
                    parameter_set_form: ps_form,
                },
                Bb1BindIdentityPayload {
                    parameter_set: &ps_prod,
                    target,
                },
            )
            .expect("Bb1KemCapability::bind_identity succeeds");
        (label, scope, ps_prod, dec_ps, b_id, target_ent)
    })
    .collect();
    let (_, _, ref ps_product, ref decoded_ps, ref bound_id, _) = scope_fixtures[1];

    // Act
    let valid_scope_results: Vec<_> = scope_fixtures
        .iter()
        .map(|(label, scope, ps_prod, dec_ps, b_id, target_ent)| {
            let res = prover
                .resolve_verification_anchor(
                    ResolveVerificationAnchorParams {
                        verifier_form: VerifierForm::SchnorrG2Direct,
                        identity_scope: *scope,
                    },
                    ResolveVerificationAnchorPayload {
                        parameter_set_product: ps_prod,
                        asset_root_bytes: asset_root,
                        target_entitlement_bytes: *target_ent,
                    },
                )
                .expect("resolve_verification_anchor succeeds");
            let from_bb1 = prover
                .anchor_from_bb1_material(
                    AnchorFromBb1MaterialParams {
                        verifier_form: VerifierForm::SchnorrG2Direct,
                        identity_scope: *scope,
                    },
                    AnchorFromBb1MaterialPayload {
                        parameter_set_digest_bytes: digest_bytes,
                        decoded_parameter_set: dec_ps,
                        bound_identity: b_id,
                    },
                )
                .expect("anchor_from_bb1_material succeeds");
            let dec_anc = prover
                .decode_verification_anchor(
                    DecodeVerificationAnchorParams {
                        verifier_form: VerifierForm::SchnorrG2Direct,
                        identity_scope: *scope,
                    },
                    DecodeVerificationAnchorPayload {
                        parameter_set_digest_bytes: digest_bytes,
                        hpub_g2_evm_bytes: &res.hpub_g2_evm_bytes,
                        target_point_f_i_g1_evm_bytes: &res.target_point_f_i_g1_evm_bytes,
                    },
                )
                .expect("decode_verification_anchor succeeds");
            (
                *label,
                res,
                from_bb1,
                dec_anc,
                b_id.target_point_f_i_evm_bytes.as_slice(),
            )
        })
        .collect();
    let resolved = &valid_scope_results[1].1;

    // Refusals
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let id_g1 = pairing.g1_identity(GroupConstantParams, GroupConstantPayload);
    let id_g2 = pairing.g2_identity(GroupConstantParams, GroupConstantPayload);
    let id_g1_bytes = pairing
        .encode_g1(fmt, GroupInspectPayload { element: &id_g1 })
        .bytes;
    let id_g2_bytes = pairing
        .encode_g2(fmt, GroupInspectPayload { element: &id_g2 })
        .bytes;

    let coset_g2_bytes = cofactor_coset_evm_point_bytes(
        PairingCurveIdentifier::Bls12_381,
        PairingGroupIdentifier::G2,
    );
    let anchor_decode_cases = [
        (
            "cross_curve",
            VerifierForm::SchnorrBn254G2FirstMessage,
            SchnorrIdentityScope::Asset,
            digest_bytes,
            resolved.hpub_g2_evm_bytes.as_slice(),
            resolved.target_point_f_i_g1_evm_bytes.as_slice(),
            SchnorrProverError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bls12_381,
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            },
        ),
        (
            "zero_digest",
            VerifierForm::SchnorrG2Direct,
            SchnorrIdentityScope::Entitlement,
            [0_u8; BYTES64_IDENTIFIER_BYTES],
            resolved.hpub_g2_evm_bytes.as_slice(),
            resolved.target_point_f_i_g1_evm_bytes.as_slice(),
            SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            },
        ),
        (
            "identity_hpub",
            VerifierForm::SchnorrG2Direct,
            SchnorrIdentityScope::Entitlement,
            digest_bytes,
            id_g2_bytes.as_slice(),
            resolved.target_point_f_i_g1_evm_bytes.as_slice(),
            SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G2,
            },
        ),
        (
            "identity_f_i",
            VerifierForm::SchnorrG2Direct,
            SchnorrIdentityScope::Entitlement,
            digest_bytes,
            resolved.hpub_g2_evm_bytes.as_slice(),
            id_g1_bytes.as_slice(),
            SchnorrProverError::IdentityTargetPointIsIdentity,
        ),
        (
            "coset_hpub",
            VerifierForm::SchnorrG2Direct,
            SchnorrIdentityScope::Entitlement,
            digest_bytes,
            coset_g2_bytes.as_slice(),
            resolved.target_point_f_i_g1_evm_bytes.as_slice(),
            SchnorrProverError::PairingCapability(
                PairingCapabilityError::PointOutsidePrimeSubgroup {
                    curve: PairingCurveIdentifier::Bls12_381,
                    group: PairingGroupIdentifier::G2,
                },
            ),
        ),
    ];
    let anchor_decode_results: Vec<_> = anchor_decode_cases
        .iter()
        .map(|&(name, vf, scope, digest, hpub_b, fi_b, ref expected)| {
            let actual = prover.decode_verification_anchor(
                DecodeVerificationAnchorParams {
                    verifier_form: vf,
                    identity_scope: scope,
                },
                DecodeVerificationAnchorPayload {
                    parameter_set_digest_bytes: digest,
                    hpub_g2_evm_bytes: hpub_b,
                    target_point_f_i_g1_evm_bytes: fi_b,
                },
            );
            (name, actual, expected.clone())
        })
        .collect();

    let bad_gen_ps = build_bb1_decoded_parameter_set(
        &pairing,
        Bb1DecodedParameterSetOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
            g1: Some(build_g1_element(
                &pairing,
                GroupElementBuilderOverrides { seed: Some(9) },
            )),
            ..Bb1DecodedParameterSetOverrides::default()
        },
    );
    let tampered_bound = build_bb1_bound_identity(
        &pairing,
        Bb1BoundIdentityOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
            identity_scalar_i: Some(bound_id.identity_scalar_i.clone()),
            target_point_f_i: Some(bound_id.target_point_f_i.clone()),
            target_point_f_i_evm_bytes: Some(vec![0xFF_u8; 128]),
            ..Bb1BoundIdentityOverrides::default()
        },
    );
    let bb1_material_results: Vec<_> = [
        (
            "gen_mismatch",
            &bad_gen_ps,
            bound_id,
            SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            },
        ),
        (
            "tampered_bound",
            decoded_ps,
            &tampered_bound,
            SchnorrProverError::InconsistentMaterialEncoding,
        ),
    ]
    .into_iter()
    .map(|(name, ps_ref, b_ref, expected)| {
        let actual = prover.anchor_from_bb1_material(
            AnchorFromBb1MaterialParams {
                verifier_form: VerifierForm::SchnorrG2Direct,
                identity_scope: SchnorrIdentityScope::Entitlement,
            },
            AnchorFromBb1MaterialPayload {
                parameter_set_digest_bytes: digest_bytes,
                decoded_parameter_set: ps_ref,
                bound_identity: b_ref,
            },
        );
        (name, actual, expected)
    })
    .collect();

    let oversized_ent = vec![0x01_u8; MAX_BB1_IDENTITY_COMPONENT_BYTES + 1];
    let resolve_results: Vec<_> = [
        (
            "missing_entitlement",
            None,
            SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: SchnorrIdentityScope::Entitlement,
                actual_scope: SchnorrIdentityScope::Asset,
            },
        ),
        (
            "oversized_entitlement",
            Some(oversized_ent.as_slice()),
            SchnorrProverError::IdentityComponentLengthOutOfBounds {
                min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
                max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
                actual_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES + 1,
            },
        ),
    ]
    .into_iter()
    .map(|(name, ent_opt, expected)| {
        let actual = prover.resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form: VerifierForm::SchnorrG2Direct,
                identity_scope: SchnorrIdentityScope::Entitlement,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: ps_product,
                asset_root_bytes: asset_root,
                target_entitlement_bytes: ent_opt,
            },
        );
        (name, actual, expected)
    })
    .collect();

    // Assert
    for (label, res, from_bb1, dec_anc, expected_fi_bytes) in &valid_scope_results {
        assert_eq!(res, from_bb1, "anchor_from_bb1_material parity for {label}");
        assert_eq!(
            res, dec_anc,
            "decode_verification_anchor parity for {label}"
        );
        assert_eq!(
            res.target_point_f_i_g1_evm_bytes.as_slice(),
            *expected_fi_bytes,
            "Bb1KemCapability::bind_identity F_I parity for {label}"
        );
    }
    assert_ne!(
        valid_scope_results[0].1.target_point_f_i_g1_evm_bytes,
        valid_scope_results[1].1.target_point_f_i_g1_evm_bytes
    );
    for (name, actual, expected) in anchor_decode_results {
        assert_eq!(actual, Err(expected), "anchor decode case {name}");
    }
    for (name, actual, expected) in bb1_material_results {
        assert_eq!(actual, Err(expected), "bb1 material case {name}");
    }
    for (name, actual, expected) in resolve_results {
        assert_eq!(actual, Err(expected), "resolve anchor case {name}");
    }
} // verification_anchor_methods_agree_with_bb1_kem_and_refuse_malformed_inputs
