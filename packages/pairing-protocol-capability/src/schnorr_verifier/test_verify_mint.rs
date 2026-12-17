//! Unit tests for [`ISchnorrVerifierCapability::verify_mint_material`] across metadata/hygiene refusals, commitment/transcript refusals, `BN254` weight/pairing refusals, and dual-form acceptance.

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
    SchnorrValidMintFixtureOverrides, build_schnorr_statement_context,
    build_valid_schnorr_mint_fixture,
};

use super::test_support_hash_model::{SyntheticScalarHashBackend, SyntheticScalarHashFault};
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};
use super::verify_mint::compute_bn254_weight_payload_capacity;
use super::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    DecodeSchnorrProofProductParamsOverrides, DecodeSchnorrProofProductPayloadOverrides,
    G2_DIRECT_MINT_MSM_COUNT, G2_DIRECT_MINT_SCALAR_MUL_COUNT, ISchnorrVerifierCapability,
    SchnorrContractStateSlot, SchnorrDecodedMintProofOverrides, SchnorrDecodedProof,
    SchnorrFirstMessageSlot, SchnorrVerificationModeReceipt,
    SchnorrVerifierCapabilityConstructorParamsOverrides, SchnorrVerifierError,
    VerifyMintMaterialParamsOverrides, VerifyMintMaterialPayloadOverrides,
    build_decode_schnorr_proof_product_params, build_decode_schnorr_proof_product_payload,
    build_schnorr_decoded_mint_proof, build_schnorr_verifier_capability,
    build_verify_mint_material_params, build_verify_mint_material_payload,
};

/// Covers: CR-09, CD-03, BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL
/// Contract: verify_mint_material refuses cross-curve, wrong-relation, mismatched expected_context, proof metadata/G2-presence disagreements, inconsistent/identity proof material, and anchor/statement hygiene violations ahead of equation evaluation.
/// Arrange: BN254 and BLS12-381 verifiers, valid mint fixtures, and targeted mutations across context, proof fields, scalar/G2 encodings, and anchor points.
/// Act: call verify_mint_material on each mutated input combination.
/// Assert: each call fails closed with its exact typed SchnorrVerifierError variant.
#[test]
fn verify_mint_material_refuses_metadata_disagreements_and_material_hygiene_violations() {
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

    let bn_fx = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let bn_proof =
        build_schnorr_decoded_mint_proof(&bn_ver, SchnorrDecodedMintProofOverrides::default());
    let bls_fx = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );

    let bls_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let resale_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let diff_mint_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            purpose: Some(DeliveryPurpose::Mint),
            chain_id: Some(999_999),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    let mut wrong_purpose_stmt = bn_fx.statement_material.clone();
    wrong_purpose_stmt.context = resale_ctx;

    let mut bad_scalar_enc = bn_proof.clone();
    bad_scalar_enc.scalars_be_bytes[1][31] ^= 0x01;

    let mut zero_scalar_proof = bn_proof.clone();
    zero_scalar_proof.scalars_be_bytes[1] = [0_u8; 32];

    let mut id_g2_proof = bn_proof.clone();
    if let Some(ref mut pts) = id_g2_proof.bn254_g2_first_messages {
        pts[0] = bn_pair.g2_identity(GroupConstantParams, GroupConstantPayload);
    }

    let mut bad_g2_enc = bn_proof.clone();
    if let (Some(pts), Some(bytes)) = (
        &mut bad_g2_enc.bn254_g2_first_messages,
        &bad_g2_enc.bn254_g2_first_messages_evm_bytes,
    ) {
        pts[0] = pts[1].clone();
        assert_ne!(bytes[0], bytes[1]);
    }

    let mut id_anchor = bn_fx.anchor.clone();
    id_anchor.target_point_f_i_g1 = bn_pair.g1_identity(GroupConstantParams, GroupConstantPayload);

    let bad_curve_proof = build_schnorr_decoded_mint_proof(
        &bn_ver,
        SchnorrDecodedMintProofOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..SchnorrDecodedMintProofOverrides::default()
        },
    );
    let bad_form_proof = build_schnorr_decoded_mint_proof(
        &bn_ver,
        SchnorrDecodedMintProofOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            ..SchnorrDecodedMintProofOverrides::default()
        },
    );
    let bad_purpose_proof = build_schnorr_decoded_mint_proof(
        &bn_ver,
        SchnorrDecodedMintProofOverrides {
            purpose: Some(DeliveryPurpose::Replacement),
            ..SchnorrDecodedMintProofOverrides::default()
        },
    );
    let bad_t3_proof = build_schnorr_decoded_mint_proof(
        &bn_ver,
        SchnorrDecodedMintProofOverrides {
            shared_t3_context_digest: Some(Some([0x77_u8; 64])),
            ..SchnorrDecodedMintProofOverrides::default()
        },
    );
    let missing_g2_proof = build_schnorr_decoded_mint_proof(
        &bn_ver,
        SchnorrDecodedMintProofOverrides {
            bn254_g2_first_messages: Some(None),
            ..SchnorrDecodedMintProofOverrides::default()
        },
    );

    let no_ctx = build_verify_mint_material_params(VerifyMintMaterialParamsOverrides::default());
    let pl_ov = VerifyMintMaterialPayloadOverrides;
    let a = &bn_fx.anchor;
    let s = &bn_fx.statement_material;
    let p = &bn_proof;
    let rows = [
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/cross_curve_expected_ctx",
            build_verify_mint_material_params(VerifyMintMaterialParamsOverrides {
                expected_context: Some(bls_ctx),
            }),
            build_verify_mint_material_payload(a, s, p, pl_ov),
            SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/wrong_purpose_stmt",
            no_ctx,
            build_verify_mint_material_payload(a, &wrong_purpose_stmt, p, pl_ov),
            SchnorrVerifierError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: false,
                purpose: DeliveryPurpose::Resale,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/mismatched_expected_ctx",
            build_verify_mint_material_params(VerifyMintMaterialParamsOverrides {
                expected_context: Some(diff_mint_ctx),
            }),
            build_verify_mint_material_payload(a, s, p, pl_ov),
            SchnorrVerifierError::ContractStateMismatch {
                slot: SchnorrContractStateSlot::StatementContext,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/proof_curve_disagree",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_curve_proof, pl_ov),
            SchnorrVerifierError::CurveDisagreement {
                expected_curve: PairingCurveIdentifier::Bn254,
                actual_curve: PairingCurveIdentifier::Bls12_381,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/proof_form_disagree",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_form_proof, pl_ov),
            SchnorrVerifierError::VerifierFormDisagreement {
                expected_form: VerifierForm::SchnorrBn254G2FirstMessage,
                actual_form: VerifierForm::SchnorrG2Direct,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/proof_purpose_disagree",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_purpose_proof, pl_ov),
            SchnorrVerifierError::PurposeDisagreement {
                expected_purpose: DeliveryPurpose::Mint,
                actual_purpose: DeliveryPurpose::Replacement,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/proof_t3_digest_disagree",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_t3_proof, pl_ov),
            SchnorrVerifierError::SharedT3ContextDigestDisagreement,
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/missing_bn254_g2_messages",
            no_ctx,
            build_verify_mint_material_payload(a, s, &missing_g2_proof, pl_ov),
            SchnorrVerifierError::Bn254G2FirstMessagesPresenceMismatch {
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/inconsistent_scalar_bytes",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_scalar_enc, pl_ov),
            SchnorrVerifierError::InconsistentProofMaterialEncoding,
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/zero_scalar_bytes",
            no_ctx,
            build_verify_mint_material_payload(a, s, &zero_scalar_proof, pl_ov),
            SchnorrVerifierError::PairingCapability(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/identity_bn254_g2_message",
            no_ctx,
            build_verify_mint_material_payload(a, s, &id_g2_proof, pl_ov),
            SchnorrVerifierError::IdentityProofFirstMessage {
                slot: SchnorrFirstMessageSlot::MintMasterHpubG2,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/inconsistent_bn254_g2_bytes",
            no_ctx,
            build_verify_mint_material_payload(a, s, &bad_g2_enc, pl_ov),
            SchnorrVerifierError::InconsistentProofMaterialEncoding,
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/identity_anchor_f_i",
            no_ctx,
            build_verify_mint_material_payload(&id_anchor, s, p, pl_ov),
            SchnorrVerifierError::SchnorrProver(SchnorrProverError::IdentityTargetPointIsIdentity),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL/cross_curve_statement_material",
            no_ctx,
            build_verify_mint_material_payload(
                &bls_fx.anchor,
                &bls_fx.statement_material,
                p,
                pl_ov,
            ),
            SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = rows
        .into_iter()
        .map(|(name, params, payload, exp)| {
            (name, bn_ver.verify_mint_material(params, payload), exp)
        })
        .collect();

    // Assert
    for (name, outcome, expected_err) in outcomes {
        assert_eq!(
            outcome,
            Err(expected_err),
            "mint hygiene case {name} failed"
        );
    }
} // verify_mint_material_refuses_metadata_disagreements_and_material_hygiene_violations

/// Covers: CR-09, CD-03, BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL, BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL, BRANCH-VERIFY-MINT-MATERIAL-ACCEPTED
/// Contract: verify_mint_material rejects identity reconstructed commitments, MSM/transcript failures, ChallengeScalarMismatch, BN254 weight overflow/hash/zero-scalar/pairing failures, and accepts valid BLS12-381 G2DirectMsm (5/13) and BN254 Bn254HashWeightedPairing (2/8) proofs.
/// Arrange: BN254 and BLS12-381 verifiers with healthy and fault-injected pairing/hash backends plus valid Mint, Replacement, and Alternative D fixtures.
/// Act: evaluate verify_mint_material across fault-injected and healthy verifiers, plus compute_bn254_weight_payload_capacity on overflowing lengths.
/// Assert: every fault returns its exact typed SchnorrVerifierError and healthy BLS12-381/BN254/Alternative D proofs return Ok with exact mode-receipt counts.
#[test]
fn verify_mint_material_enforces_commitment_transcript_bn254_pairing_and_dual_form_acceptance() {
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

    let bn_fx = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let bn_proof =
        build_schnorr_decoded_mint_proof(&bn_ver, SchnorrDecodedMintProofOverrides::default());
    let bls_fx = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides {
            purpose: Some(DeliveryPurpose::Replacement),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let no_form = build_decode_schnorr_proof_product_params(
        DecodeSchnorrProofProductParamsOverrides::default(),
    );
    let bls_proof = match bls_ver
        .decode_proof_product(
            no_form,
            build_decode_schnorr_proof_product_payload(
                &bls_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides::default(),
            ),
        )
        .expect("BLS replacement proof decodes")
    {
        SchnorrDecodedProof::MintRelation(m) => m,
        SchnorrDecodedProof::ChainedTransfer(_) => panic!("expected MintRelation"),
    };
    let alt_d_fx = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let alt_d_proof = match bls_ver
        .decode_proof_product(
            no_form,
            build_decode_schnorr_proof_product_payload(
                &alt_d_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides::default(),
            ),
        )
        .expect("Alternative D mint proof decodes")
    {
        SchnorrDecodedProof::MintRelation(m) => m,
        SchnorrDecodedProof::ChainedTransfer(_) => panic!("expected MintRelation"),
    };

    let mut bad_s_rho = bn_proof.clone();
    bad_s_rho.response_s_rho = bn_proof.response_s_alpha.clone();
    bad_s_rho.scalars_be_bytes[3] = bn_proof.scalars_be_bytes[1];

    let mut bad_s_sigma = bn_proof.clone();
    bad_s_sigma.response_s_sigma = bn_proof.response_s_alpha.clone();
    bad_s_sigma.scalars_be_bytes[4] = bn_proof.scalars_be_bytes[1];

    let cap_ov = SchnorrVerifierCapabilityConstructorParamsOverrides::default();
    let id_g1_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::IdentityG1Msm,
        ),
        cshake,
        cap_ov,
    );
    let id_g2_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bls12_381,
            SyntheticPairingFault::IdentityG2Msm,
        ),
        cshake,
        cap_ov,
    );
    let fail_g1_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FailG1Msm,
        ),
        cshake,
        cap_ov,
    );
    let fail_tr_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::FailChallengeDomainTag,
        ),
        cap_ov,
    );
    let fail_wt_hash_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::FailWeightDomainTag,
        ),
        cap_ov,
    );
    let zero_eta2_ver = build_schnorr_verifier_capability(
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ZeroWeightAtSlot(2_u8),
        ),
        cap_ov,
    );
    let fail_pair_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FailPairingProduct,
        ),
        cshake,
        cap_ov,
    );
    let false_pair_ver = build_schnorr_verifier_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FalsePairingProduct,
        ),
        cshake,
        cap_ov,
    );

    let no_ctx = build_verify_mint_material_params(VerifyMintMaterialParamsOverrides::default());
    let pl_ov = VerifyMintMaterialPayloadOverrides;
    let (a_bn, s_bn) = (&bn_fx.anchor, &bn_fx.statement_material);
    let (a_bls, s_bls) = (&bls_fx.anchor, &bls_fx.statement_material);
    let (a_alt, s_alt) = (&alt_d_fx.anchor, &alt_d_fx.statement_material);
    let bn_pl = build_verify_mint_material_payload(a_bn, s_bn, &bn_proof, pl_ov);
    let bls_pl = build_verify_mint_material_payload(a_bls, s_bls, &bls_proof, pl_ov);
    let alt_pl = build_verify_mint_material_payload(a_alt, s_alt, &alt_d_proof, pl_ov);
    let bad_s_rho_pl = build_verify_mint_material_payload(a_bn, s_bn, &bad_s_rho, pl_ov);
    let bad_s_sigma_pl = build_verify_mint_material_payload(a_bn, s_bn, &bad_s_sigma, pl_ov);

    // Act
    let overflow_max = compute_bn254_weight_payload_capacity(usize::MAX, 5);
    let u32_over = usize::try_from(u32::MAX)
        .expect("u32::MAX fits usize")
        .saturating_add(1);
    let overflow_u32 = compute_bn254_weight_payload_capacity(u32_over, 5);

    let err_id_g1 = id_g1_ver.verify_mint_material(no_ctx, bn_pl);
    let err_id_g2 = id_g2_ver.verify_mint_material(no_ctx, bls_pl);
    let err_fail_g1 = fail_g1_ver.verify_mint_material(no_ctx, bn_pl);
    let err_fail_tr = fail_tr_ver.verify_mint_material(no_ctx, bn_pl);
    let err_bad_s_rho = bn_ver.verify_mint_material(no_ctx, bad_s_rho_pl);
    let err_fail_wt_hash = fail_wt_hash_ver.verify_mint_material(no_ctx, bn_pl);
    let err_zero_eta2 = zero_eta2_ver.verify_mint_material(no_ctx, bn_pl);
    let err_fail_pair = fail_pair_ver.verify_mint_material(no_ctx, bn_pl);
    let err_false_pair = false_pair_ver.verify_mint_material(no_ctx, bn_pl);
    let err_bad_s_sigma = bn_ver.verify_mint_material(no_ctx, bad_s_sigma_pl);

    let bn_ok = bn_ver
        .verify_mint_material(
            build_verify_mint_material_params(VerifyMintMaterialParamsOverrides {
                expected_context: Some(bn_fx.statement_context),
            }),
            bn_pl,
        )
        .expect("valid BN254 mint material verifies");
    let bls_ok = bls_ver
        .verify_mint_material(
            build_verify_mint_material_params(VerifyMintMaterialParamsOverrides {
                expected_context: Some(bls_fx.statement_context),
            }),
            bls_pl,
        )
        .expect("valid BLS12-381 replacement material verifies");
    let alt_d_ok = bls_ver
        .verify_mint_material(
            build_verify_mint_material_params(VerifyMintMaterialParamsOverrides {
                expected_context: Some(alt_d_fx.statement_context),
            }),
            alt_pl,
        )
        .expect("valid BLS12-381 Alternative D mint material verifies");

    // Assert
    let expected_hash_err = ScalarHashError::PayloadBytesExceedMax {
        max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_add(1),
    };
    assert_eq!(
        overflow_max,
        Err(SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: usize::MAX,
        })
    );
    assert_eq!(
        overflow_u32,
        Err(SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: u32_over,
        })
    );
    for (case_name, actual_err, expected_err) in [
        (
            "BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL/id_g1",
            err_id_g1.expect_err("identity G1 must fail"),
            SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                slot: SchnorrFirstMessageSlot::MintCiphertextC1G1,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL/id_g2",
            err_id_g2.expect_err("identity G2 must fail"),
            SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                slot: SchnorrFirstMessageSlot::MintMasterHpubG2,
            },
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL/fail_g1",
            err_fail_g1.expect_err("failing G1 MSM must fail"),
            SchnorrVerifierError::PairingCapability(PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G1,
            }),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL/fail_tr",
            err_fail_tr.expect_err("failing challenge transcript hash must fail"),
            SchnorrVerifierError::SchnorrProver(SchnorrProverError::ScalarHash(
                expected_hash_err.clone(),
            )),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL/bad_s_rho",
            err_bad_s_rho.expect_err("mutated s_rho must fail"),
            SchnorrVerifierError::ChallengeScalarMismatch,
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL/fail_wt_hash",
            err_fail_wt_hash.expect_err("failing weight hash must fail"),
            SchnorrVerifierError::ScalarHash(expected_hash_err),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL/zero_eta2",
            err_zero_eta2.expect_err("zero eta2 weight must fail"),
            SchnorrVerifierError::PairingCapability(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL/fail_pair",
            err_fail_pair.expect_err("failing pairing product must fail"),
            SchnorrVerifierError::PairingCapability(PairingCapabilityError::EmptyPairingTerms),
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL/false_pair",
            err_false_pair.expect_err("false pairing product must fail"),
            SchnorrVerifierError::Bn254WeightedPairingEquationFailed,
        ),
        (
            "BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL/bad_s_sigma",
            err_bad_s_sigma.expect_err("mutated s_sigma must fail"),
            SchnorrVerifierError::Bn254WeightedPairingEquationFailed,
        ),
    ] {
        assert_eq!(
            actual_err, expected_err,
            "mint verification case {case_name} failed"
        );
    }

    let g2_direct_mode = SchnorrVerificationModeReceipt::G2DirectMsm {
        msm_count: G2_DIRECT_MINT_MSM_COUNT,
        scalar_mul_count: G2_DIRECT_MINT_SCALAR_MUL_COUNT,
    };
    match bn_ok.mode_receipt {
        SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(r) => {
            assert_eq!(r.g1_msm_count, BN254_WEIGHTED_MINT_G1_MSM_COUNT);
            assert_eq!(r.pairing_term_count, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT);
            assert_ne!(r.weight_eta1_be_bytes, r.weight_eta2_be_bytes);
        }
        SchnorrVerificationModeReceipt::G2DirectMsm { .. } => {
            panic!("expected Bn254HashWeightedPairing")
        }
    }
    assert_eq!(bls_ok.mode_receipt, g2_direct_mode);
    assert_eq!(alt_d_ok.mode_receipt, g2_direct_mode);
} // verify_mint_material_enforces_commitment_transcript_bn254_pairing_and_dual_form_acceptance
