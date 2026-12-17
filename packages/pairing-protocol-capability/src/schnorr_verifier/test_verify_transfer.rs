//! Unit tests for [`ISchnorrVerifierCapability::verify_transfer_material`] across `CD-08` grant scope refusal, metadata/hygiene refusals, commitment/transcript refusals, `BN254` weight/pairing refusals, and dual-form acceptance.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrProverError, SchnorrStatementContextConstructorParamsOverrides,
    SchnorrValidTransferFixtureOverrides, build_schnorr_statement_context,
    build_valid_schnorr_transfer_fixture,
};

use super::test_support_hash_model::{SyntheticScalarHashBackend, SyntheticScalarHashFault};
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};
use super::{
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
    DecodeSchnorrProofProductParamsOverrides, DecodeSchnorrProofProductPayloadOverrides,
    G2_DIRECT_TRANSFER_MSM_COUNT, G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, ISchnorrVerifierCapability,
    SchnorrContractStateSlot, SchnorrDecodedProof, SchnorrDecodedTransferProofOverrides,
    SchnorrFirstMessageSlot, SchnorrVerificationModeReceipt,
    SchnorrVerifierCapabilityConstructorParamsOverrides, SchnorrVerifierError,
    VerifyTransferMaterialParamsOverrides, VerifyTransferMaterialPayloadOverrides,
    build_decode_schnorr_proof_product_params, build_decode_schnorr_proof_product_payload,
    build_schnorr_decoded_transfer_proof, build_schnorr_verifier_capability,
    build_verify_transfer_material_params, build_verify_transfer_material_payload,
};

/// Covers: CR-09, CD-03, BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL
/// Contract: verify_transfer_material refuses Entitlement-scoped Grant, cross-curve/wrong-relation contexts, unchanged E_o == E_n envelopes, proof metadata/encoding/identity-G2 violations, and anchor/statement hygiene errors.
/// Arrange: BN254 verifier, valid Resale, Entitlement-Resale, and Asset-Grant fixtures, and targeted mutations across context, envelopes, proof fields, and anchor.
/// Act: evaluate verify_transfer_material across each refusal condition.
/// Assert: every call returns its exact typed SchnorrVerifierError variant.
#[test]
fn verify_transfer_material_refuses_grant_scope_unchanged_envelopes_and_hygiene_violations() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_ver = build_schnorr_verifier_capability(
        bn_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let resale_fx = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let resale_proof = build_schnorr_decoded_transfer_proof(
        &bn_ver,
        SchnorrDecodedTransferProofOverrides::default(),
    );
    let ent_resale_fx = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let grant_fx = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let grant_proof = match bn_ver
        .decode_proof_product(
            build_decode_schnorr_proof_product_params(
                DecodeSchnorrProofProductParamsOverrides::default(),
            ),
            build_decode_schnorr_proof_product_payload(
                &grant_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides::default(),
            ),
        )
        .expect("grant proof decodes")
    {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => panic!("expected ChainedTransfer"),
    };

    let mint_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let diff_resale_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            purpose: Some(DeliveryPurpose::Resale),
            chain_id: Some(77_777),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    let mut unchanged_env_stmt = resale_fx.statement_material.clone();
    unchanged_env_stmt.new_envelope = unchanged_env_stmt.previous_envelope.clone();

    let mut bad_scalar_enc = resale_proof.clone();
    bad_scalar_enc.scalars_be_bytes[2][31] ^= 0x01;

    let mut id_g2_proof = resale_proof.clone();
    if let Some(ref mut pts) = id_g2_proof.bn254_g2_first_messages {
        pts[2] = bn_pair.g2_identity(GroupConstantParams, GroupConstantPayload);
    }
    let missing_g2_bytes_proof = build_schnorr_decoded_transfer_proof(
        &bn_ver,
        SchnorrDecodedTransferProofOverrides {
            bn254_g2_first_messages_evm_bytes: Some(None),
            ..SchnorrDecodedTransferProofOverrides::default()
        },
    );

    let no_ctx =
        build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides::default());
    let pl_ov = VerifyTransferMaterialPayloadOverrides;
    let a = &resale_fx.anchor;
    let s = &resale_fx.statement_material;
    let p = &resale_proof;
    let rows = [
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/entitlement_grant_refused",
            no_ctx,
            build_verify_transfer_material_payload(
                &ent_resale_fx.anchor,
                &ent_resale_fx.statement_material,
                &grant_proof,
                pl_ov,
            ),
            SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
                identity_scope: SchnorrIdentityScope::Entitlement,
            },
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/mint_expected_ctx_on_transfer",
            build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides {
                expected_context: Some(mint_ctx),
            }),
            build_verify_transfer_material_payload(a, s, p, pl_ov),
            SchnorrVerifierError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: true,
                purpose: DeliveryPurpose::Mint,
            },
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/mismatched_expected_ctx",
            build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides {
                expected_context: Some(diff_resale_ctx),
            }),
            build_verify_transfer_material_payload(a, s, p, pl_ov),
            SchnorrVerifierError::ContractStateMismatch {
                slot: SchnorrContractStateSlot::StatementContext,
            },
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/unchanged_chained_envelope",
            no_ctx,
            build_verify_transfer_material_payload(a, &unchanged_env_stmt, p, pl_ov),
            SchnorrVerifierError::SchnorrProver(SchnorrProverError::UnchangedChainedEnvelope),
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/purpose_disagreement",
            no_ctx,
            build_verify_transfer_material_payload(a, s, &grant_proof, pl_ov),
            SchnorrVerifierError::PurposeDisagreement {
                expected_purpose: DeliveryPurpose::Resale,
                actual_purpose: DeliveryPurpose::Grant,
            },
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/missing_bn254_g2_evm_bytes",
            no_ctx,
            build_verify_transfer_material_payload(a, s, &missing_g2_bytes_proof, pl_ov),
            SchnorrVerifierError::Bn254G2FirstMessagesPresenceMismatch {
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            },
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/inconsistent_scalar_bytes",
            no_ctx,
            build_verify_transfer_material_payload(a, s, &bad_scalar_enc, pl_ov),
            SchnorrVerifierError::InconsistentProofMaterialEncoding,
        ),
        (
            "BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL/identity_bn254_g2_message",
            no_ctx,
            build_verify_transfer_material_payload(a, s, &id_g2_proof, pl_ov),
            SchnorrVerifierError::IdentityProofFirstMessage {
                slot: SchnorrFirstMessageSlot::TransferChainedD2G2,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = rows
        .into_iter()
        .map(|(name, params, payload, exp)| {
            (name, bn_ver.verify_transfer_material(params, payload), exp)
        })
        .collect();

    // Assert
    for (name, outcome, expected_err) in outcomes {
        assert_eq!(
            outcome,
            Err(expected_err),
            "transfer hygiene case {name} failed"
        );
    }
} // verify_transfer_material_refuses_grant_scope_unchanged_envelopes_and_hygiene_violations

/// Covers: CR-09, CD-03, BRANCH-VERIFY-TRANSFER-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL, BRANCH-VERIFY-TRANSFER-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL, BRANCH-VERIFY-TRANSFER-MATERIAL-ACCEPTED
/// Contract: verify_transfer_material rejects identity reconstructed commitments, MSM/transcript failures, ChallengeScalarMismatch, BN254 weight/10-pair pairing failures, and accepts valid BLS12-381 G2DirectMsm (6/16) and BN254 Bn254HashWeightedPairing (3/10) Resale and Asset-Grant proofs.
/// Arrange: BN254 and BLS12-381 verifiers with healthy and fault-injected pairing/hash backends plus valid Resale and Asset-Grant fixtures.
/// Act: evaluate verify_transfer_material across fault-injected and healthy verifiers.
/// Assert: every fault returns its exact typed SchnorrVerifierError and healthy BLS12-381/BN254 proofs return Ok with exact mode-receipt counts.
#[test]
fn verify_transfer_material_enforces_commitment_transcript_bn254_pairing_and_dual_form_acceptance()
{
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_ver = build_schnorr_verifier_capability(
        bn_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let bls_ver = build_schnorr_verifier_capability(
        bls_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let bn_fx = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let no_form = build_decode_schnorr_proof_product_params(
        DecodeSchnorrProofProductParamsOverrides::default(),
    );
    let bn_proof = match bn_ver
        .decode_proof_product(
            no_form,
            build_decode_schnorr_proof_product_payload(
                &bn_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides::default(),
            ),
        )
        .expect("BN254 grant proof decodes")
    {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => panic!("expected ChainedTransfer"),
    };

    let bls_fx = build_valid_schnorr_transfer_fixture(
        bls_ver.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let bls_proof = match bls_ver
        .decode_proof_product(
            no_form,
            build_decode_schnorr_proof_product_payload(
                &bls_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides::default(),
            ),
        )
        .expect("BLS resale proof decodes")
    {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => panic!("expected ChainedTransfer"),
    };

    let mut bad_s_x_s = bn_proof.clone();
    bad_s_x_s.response_s_x_s = bn_proof.response_s_s.clone();
    bad_s_x_s.scalars_be_bytes[1] = bn_proof.scalars_be_bytes[3];

    let mut bad_s_y_s = bn_proof.clone();
    bad_s_y_s.response_s_y_s = bn_proof.response_s_s.clone();
    bad_s_y_s.scalars_be_bytes[2] = bn_proof.scalars_be_bytes[3];

    let id_g1_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::IdentityG1Msm,
        ),
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let id_g2_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bls12_381,
            SyntheticPairingFault::IdentityG2Msm,
        ),
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let fail_g1_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FailG1Msm,
        ),
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let fail_tr_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::FailChallengeDomainTag,
        ),
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let fail_wt_hash_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::FailWeightDomainTag,
        ),
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let zero_eta1_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ZeroWeightAtSlot(1_u8),
        ),
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let fail_pair_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FailPairingProduct,
        ),
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let no_ctx =
        build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides::default());
    let pl_ov = VerifyTransferMaterialPayloadOverrides;
    let bn_pl = build_verify_transfer_material_payload(
        &bn_fx.anchor,
        &bn_fx.statement_material,
        &bn_proof,
        pl_ov,
    );
    let bls_pl = build_verify_transfer_material_payload(
        &bls_fx.anchor,
        &bls_fx.statement_material,
        &bls_proof,
        pl_ov,
    );
    let bad_s_x_s_pl = build_verify_transfer_material_payload(
        &bn_fx.anchor,
        &bn_fx.statement_material,
        &bad_s_x_s,
        pl_ov,
    );
    let bad_s_y_s_pl = build_verify_transfer_material_payload(
        &bn_fx.anchor,
        &bn_fx.statement_material,
        &bad_s_y_s,
        pl_ov,
    );

    // Act
    let err_id_g1 = id_g1_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_id_g2 = id_g2_ver.verify_transfer_material(no_ctx, bls_pl);
    let err_fail_g1 = fail_g1_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_fail_tr = fail_tr_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_bad_s_x_s = bn_ver.verify_transfer_material(no_ctx, bad_s_x_s_pl);
    let err_fail_wt_hash = fail_wt_hash_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_zero_eta1 = zero_eta1_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_fail_pair = fail_pair_ver.verify_transfer_material(no_ctx, bn_pl);
    let err_bad_s_y_s = bn_ver.verify_transfer_material(no_ctx, bad_s_y_s_pl);

    let bn_ok = bn_ver
        .verify_transfer_material(
            build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides {
                expected_context: Some(bn_fx.statement_context),
            }),
            bn_pl,
        )
        .expect("valid BN254 asset-grant material verifies");
    let bls_ok = bls_ver
        .verify_transfer_material(
            build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides {
                expected_context: Some(bls_fx.statement_context),
            }),
            bls_pl,
        )
        .expect("valid BLS12-381 resale material verifies");

    // Assert
    let expected_hash_err = ScalarHashError::PayloadBytesExceedMax {
        max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_add(1),
    };
    assert_eq!(
        err_id_g1,
        Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
            slot: SchnorrFirstMessageSlot::TransferAuthorPk1G1,
        })
    );
    assert_eq!(
        err_id_g2,
        Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
            slot: SchnorrFirstMessageSlot::TransferAuthorPk2G2,
        })
    );
    assert_eq!(
        err_fail_g1,
        Err(SchnorrVerifierError::PairingCapability(
            PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G1,
            }
        ))
    );
    assert_eq!(
        err_fail_tr,
        Err(SchnorrVerifierError::SchnorrProver(
            SchnorrProverError::ScalarHash(expected_hash_err.clone())
        ))
    );
    assert_eq!(
        err_bad_s_x_s,
        Err(SchnorrVerifierError::ChallengeScalarMismatch)
    );
    assert_eq!(
        err_fail_wt_hash,
        Err(SchnorrVerifierError::ScalarHash(expected_hash_err))
    );
    assert_eq!(
        err_zero_eta1,
        Err(SchnorrVerifierError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(
        err_fail_pair,
        Err(SchnorrVerifierError::PairingCapability(
            PairingCapabilityError::EmptyPairingTerms
        ))
    );
    assert_eq!(
        err_bad_s_y_s,
        Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed)
    );

    match bn_ok.mode_receipt {
        SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(r) => {
            assert_eq!(r.g1_msm_count, BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT);
            assert_eq!(
                r.pairing_term_count,
                BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT
            );
        }
        SchnorrVerificationModeReceipt::G2DirectMsm { .. } => {
            panic!("expected Bn254HashWeightedPairing")
        }
    }
    assert_eq!(
        bls_ok.mode_receipt,
        SchnorrVerificationModeReceipt::G2DirectMsm {
            msm_count: G2_DIRECT_TRANSFER_MSM_COUNT,
            scalar_mul_count: G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT,
        }
    );
} // verify_transfer_material_enforces_commitment_transcript_bn254_pairing_and_dual_form_acceptance
