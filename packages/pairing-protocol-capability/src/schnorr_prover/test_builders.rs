//! Unit tests exercising all exported `test-support` `build_*` builders in [`super`] without `Default` bounds on `P`, `H`, or associated types.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{PairingCurveIdentifier, SCALAR_CANONICAL_BYTES};
use protocol_products::credential_forms::{
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessProductConstructorParamsOverrides,
    build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryPurpose, VerifierForm,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProductConstructorParamsOverrides, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_secret_key_product, build_wrap_coins_product,
};

use crate::bb1_kem::{
    Bb1BoundIdentityOverrides, Bb1DecodedParameterSetOverrides, build_bb1_bound_identity,
    build_bb1_decoded_parameter_set,
};
use crate::elgamal_envelope::SecretScalarMaterialInput;

use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, seed_bytes32,
    wrap_secret_for_slot,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};
use super::test_support_field_math::{SyntheticG1, SyntheticG2};
use super::test_support_models::{SyntheticPairingBackend, SyntheticScalarHashBackend};
use super::{
    AnchorFromBb1MaterialParamsOverrides, AnchorFromBb1MaterialPayloadOverrides,
    BuildMintChallengeTranscriptParamsOverrides, BuildMintChallengeTranscriptPayloadOverrides,
    BuildTransferChallengeTranscriptParamsOverrides,
    BuildTransferChallengeTranscriptPayloadOverrides,
    CrossLibrarySchnorrProverParitySuccessReturnOverrides,
    DecodeMintStatementProductParamsOverrides, DecodeMintStatementProductPayloadOverrides,
    DecodeMintWitnessProductsParamsOverrides, DecodeMintWitnessProductsPayloadOverrides,
    DecodeTransferStatementProductParamsOverrides, DecodeTransferStatementProductPayloadOverrides,
    DecodeTransferWitnessProductsParamsOverrides, DecodeTransferWitnessProductsPayload,
    DecodeTransferWitnessProductsPayloadOverrides, DecodeVerificationAnchorParamsOverrides,
    DecodeVerificationAnchorPayloadOverrides, ISchnorrProverCapability,
    ProveClassicalMintParamsOverrides, ProveClassicalMintPayloadOverrides,
    ProveClassicalTransferParamsOverrides, ProveClassicalTransferPayloadOverrides,
    ProveMintFromBorrowedProductsParamsOverrides, ProveMintFromBorrowedProductsPayloadOverrides,
    ProveMintMaterialParamsOverrides, ProveMintMaterialPayloadOverrides,
    ProveTransferFromBorrowedProductsParamsOverrides,
    ProveTransferFromBorrowedProductsPayloadOverrides, ProveTransferMaterialParamsOverrides,
    ProveTransferMaterialPayloadOverrides, ResolveVerificationAnchorParamsOverrides,
    ResolveVerificationAnchorPayloadOverrides, SchnorrChallengeTranscriptOutputOverrides,
    SchnorrClassicalMintOutputOverrides, SchnorrClassicalTransferOutputOverrides,
    SchnorrEnvelopePointsOverrides, SchnorrIdentityScope, SchnorrMintFirstMessagesOverrides,
    SchnorrMintNonceSeedsOverrides, SchnorrMintProofMaterialOverrides,
    SchnorrMintStatementMaterialOverrides, SchnorrMintWitnessMaterialOverrides,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverConformanceCheck,
    SchnorrProverConformanceErrorOverrides, SchnorrProverConformanceSuccessReturnOverrides,
    SchnorrPublicKeyPointsOverrides, SchnorrSecretSlot, SchnorrSuiteDeclarationParamsOverrides,
    SchnorrSuiteDeclarationPayloadOverrides, SchnorrTransferFirstMessagesOverrides,
    SchnorrTransferNonceSeedsOverrides, SchnorrTransferProofMaterialOverrides,
    SchnorrTransferStatementMaterialOverrides, SchnorrTransferWitnessMaterialOverrides,
    SchnorrVerificationAnchorOverrides, build_anchor_from_bb1_material_params,
    build_anchor_from_bb1_material_payload, build_build_mint_challenge_transcript_params,
    build_build_mint_challenge_transcript_payload,
    build_build_transfer_challenge_transcript_params,
    build_build_transfer_challenge_transcript_payload,
    build_cross_library_schnorr_prover_parity_success_return,
    build_decode_mint_statement_product_params, build_decode_mint_statement_product_payload,
    build_decode_mint_witness_products_params, build_decode_mint_witness_products_payload,
    build_decode_transfer_statement_product_params,
    build_decode_transfer_statement_product_payload, build_decode_transfer_witness_products_params,
    build_decode_transfer_witness_products_payload, build_decode_verification_anchor_params,
    build_decode_verification_anchor_payload, build_prove_classical_mint_params,
    build_prove_classical_mint_payload, build_prove_classical_transfer_params,
    build_prove_classical_transfer_payload, build_prove_mint_from_borrowed_products_params,
    build_prove_mint_from_borrowed_products_payload, build_prove_mint_material_params,
    build_prove_mint_material_payload, build_prove_transfer_from_borrowed_products_params,
    build_prove_transfer_from_borrowed_products_payload, build_prove_transfer_material_params,
    build_prove_transfer_material_payload, build_resolve_verification_anchor_params,
    build_resolve_verification_anchor_payload, build_schnorr_challenge_transcript_output,
    build_schnorr_classical_mint_output, build_schnorr_classical_transfer_output,
    build_schnorr_envelope_points, build_schnorr_mint_first_messages,
    build_schnorr_mint_nonce_seeds, build_schnorr_mint_proof_material,
    build_schnorr_mint_statement_material, build_schnorr_mint_witness_material,
    build_schnorr_prover_capability, build_schnorr_prover_conformance_error,
    build_schnorr_prover_conformance_success_return, build_schnorr_public_key_points,
    build_schnorr_suite_declaration_params, build_schnorr_suite_declaration_payload,
    build_schnorr_transfer_first_messages, build_schnorr_transfer_nonce_seeds,
    build_schnorr_transfer_proof_material, build_schnorr_transfer_statement_material,
    build_schnorr_transfer_witness_material, build_schnorr_verification_anchor,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-TEST-CT-EQ-AND-BUILDERS
/// Contract: Every exported test-support build_* builder across material, first-message, transcript, nonce-seed, witness, proof, classical-output, conformance, and trait-method Params/Payload types constructs valid production values without Default bounds on P, H, or associated types.
/// Arrange: !Default SyntheticPairingBackend (BN254) and SyntheticScalarHashBackend (CShake256Wide) collaborators, admitted SchnorrProverCapability, valid mint/transfer fixtures, and borrowed boundary products.
/// Act: invoke all exported material, first-message, transcript, nonce-seed, proof, classical-output, conformance-summary/error, and 16-method Params/Payload build_* builders with default overrides, and pass built anchor and transcript payloads through ISchnorrProverCapability.
/// Assert: built anchor round-trips through decode_verification_anchor, built mint/transfer transcript payloads build valid challenge transcripts, built classical outputs pass DeliveryProofProduct::decode_receipt, and every built Params/Payload/conformance struct carries coherent defaults.
#[test]
fn all_exported_test_support_builders_construct_valid_values_without_default_bounds() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let scalar_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let prover = build_schnorr_prover_capability(
        pairing,
        scalar_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let mint_fx =
        build_valid_schnorr_mint_fixture(&prover, SchnorrValidMintFixtureOverrides::default());
    let xfer_fx = build_valid_schnorr_transfer_fixture(
        &prover,
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let decoded_ps =
        build_bb1_decoded_parameter_set(&pairing, Bb1DecodedParameterSetOverrides::default());
    let bound_id = build_bb1_bound_identity(&pairing, Bb1BoundIdentityOverrides::default());
    let ps_prod =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides::default());
    let sk_prod = build_envelope_secret_key_product(
        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
    );
    let witness_prod =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides::default());
    let coins_prod =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());
    let n0 = wrap_secret_for_slot(SchnorrSecretSlot::NonceAlpha, seed_bytes32(41));
    let n1 = wrap_secret_for_slot(SchnorrSecretSlot::NonceIssuanceR, seed_bytes32(43));
    let n2 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapRho, seed_bytes32(47));
    let n3 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, seed_bytes32(53));
    let n4 = wrap_secret_for_slot(SchnorrSecretSlot::NonceRerandomizationS, seed_bytes32(59));

    // Act
    let anchor =
        build_schnorr_verification_anchor(&pairing, SchnorrVerificationAnchorOverrides::default());
    let pk_pts =
        build_schnorr_public_key_points(&pairing, SchnorrPublicKeyPointsOverrides::default());
    let env_pts =
        build_schnorr_envelope_points(&pairing, SchnorrEnvelopePointsOverrides::default());
    let mint_stmt = build_schnorr_mint_statement_material(
        &pairing,
        SchnorrMintStatementMaterialOverrides::default(),
    );
    let xfer_stmt = build_schnorr_transfer_statement_material(
        &pairing,
        SchnorrTransferStatementMaterialOverrides::default(),
    );
    let mint_first =
        build_schnorr_mint_first_messages(&pairing, SchnorrMintFirstMessagesOverrides::default());
    let xfer_first = build_schnorr_transfer_first_messages(
        &pairing,
        SchnorrTransferFirstMessagesOverrides::default(),
    );
    let tr_out = build_schnorr_challenge_transcript_output(
        &pairing,
        SchnorrChallengeTranscriptOutputOverrides::default(),
    );
    let mint_nonces = build_schnorr_mint_nonce_seeds(
        SecretScalarMaterialInput::CanonicalSecret(&n0),
        SecretScalarMaterialInput::CanonicalSecret(&n1),
        SecretScalarMaterialInput::CanonicalSecret(&n2),
        SecretScalarMaterialInput::CanonicalSecret(&n3),
        SchnorrMintNonceSeedsOverrides,
    );
    let xfer_nonces = build_schnorr_transfer_nonce_seeds(
        SecretScalarMaterialInput::CanonicalSecret(&n0),
        SecretScalarMaterialInput::CanonicalSecret(&n1),
        SecretScalarMaterialInput::CanonicalSecret(&n4),
        SecretScalarMaterialInput::CanonicalSecret(&n2),
        SecretScalarMaterialInput::CanonicalSecret(&n3),
        SchnorrTransferNonceSeedsOverrides,
    );
    let mint_witness = build_schnorr_mint_witness_material(
        &pairing,
        SchnorrMintWitnessMaterialOverrides::default(),
    );
    let xfer_witness = build_schnorr_transfer_witness_material(
        &pairing,
        SchnorrTransferWitnessMaterialOverrides::default(),
    );
    let mint_proof =
        build_schnorr_mint_proof_material(&prover, SchnorrMintProofMaterialOverrides::default());
    let xfer_proof = build_schnorr_transfer_proof_material(
        &prover,
        SchnorrTransferProofMaterialOverrides::default(),
    );
    let mint_out = build_schnorr_classical_mint_output(
        &prover,
        SchnorrClassicalMintOutputOverrides::default(),
    );
    let xfer_out = build_schnorr_classical_transfer_output(
        &prover,
        SchnorrClassicalTransferOutputOverrides::default(),
    );
    let conf_err =
        build_schnorr_prover_conformance_error(SchnorrProverConformanceErrorOverrides::default());
    let conf_ok = build_schnorr_prover_conformance_success_return(
        SchnorrProverConformanceSuccessReturnOverrides::default(),
    );
    let parity_ok = build_cross_library_schnorr_prover_parity_success_return(
        CrossLibrarySchnorrProverParitySuccessReturnOverrides::default(),
    );

    let suite_params =
        build_schnorr_suite_declaration_params(SchnorrSuiteDeclarationParamsOverrides);
    let suite_payload =
        build_schnorr_suite_declaration_payload(SchnorrSuiteDeclarationPayloadOverrides);
    let dec_anc_params =
        build_decode_verification_anchor_params(DecodeVerificationAnchorParamsOverrides::default());
    let dec_anc_payload = build_decode_verification_anchor_payload(
        &anchor.hpub_g2_evm_bytes,
        &anchor.target_point_f_i_g1_evm_bytes,
        DecodeVerificationAnchorPayloadOverrides::default(),
    );
    let bb1_anc_params =
        build_anchor_from_bb1_material_params(AnchorFromBb1MaterialParamsOverrides::default());
    let bb1_anc_payload = build_anchor_from_bb1_material_payload(
        &decoded_ps,
        &bound_id,
        AnchorFromBb1MaterialPayloadOverrides::default(),
    );
    let res_anc_params = build_resolve_verification_anchor_params(
        ResolveVerificationAnchorParamsOverrides::default(),
    );
    let res_anc_payload = build_resolve_verification_anchor_payload(
        &ps_prod,
        ResolveVerificationAnchorPayloadOverrides::default(),
    );
    let dec_mint_stmt_params = build_decode_mint_statement_product_params(
        DecodeMintStatementProductParamsOverrides::default(),
    );
    let dec_mint_stmt_payload = build_decode_mint_statement_product_payload(
        &anchor,
        &mint_fx.statement_product,
        DecodeMintStatementProductPayloadOverrides,
    );
    let dec_xfer_stmt_params = build_decode_transfer_statement_product_params(
        DecodeTransferStatementProductParamsOverrides::default(),
    );
    let dec_xfer_stmt_payload = build_decode_transfer_statement_product_payload(
        &anchor,
        &xfer_fx.statement_product,
        DecodeTransferStatementProductPayloadOverrides,
    );
    let mint_tr_params =
        build_build_mint_challenge_transcript_params(BuildMintChallengeTranscriptParamsOverrides);
    let mint_tr_payload = build_build_mint_challenge_transcript_payload(
        &anchor,
        &mint_stmt,
        &mint_first,
        BuildMintChallengeTranscriptPayloadOverrides,
    );
    let xfer_tr_params = build_build_transfer_challenge_transcript_params(
        BuildTransferChallengeTranscriptParamsOverrides,
    );
    let xfer_tr_payload = build_build_transfer_challenge_transcript_payload(
        &anchor,
        &xfer_stmt,
        &xfer_first,
        BuildTransferChallengeTranscriptPayloadOverrides,
    );
    let dec_mint_w_params = build_decode_mint_witness_products_params(
        DecodeMintWitnessProductsParamsOverrides::default(),
    );
    let dec_mint_w_payload = build_decode_mint_witness_products_payload(
        &ps_prod,
        &witness_prod,
        &coins_prod,
        DecodeMintWitnessProductsPayloadOverrides,
    );
    let dec_xfer_w_params = build_decode_transfer_witness_products_params(
        DecodeTransferWitnessProductsParamsOverrides::default(),
    );
    let dec_xfer_w_payload: DecodeTransferWitnessProductsPayload<'_, SyntheticG1, SyntheticG2> =
        build_decode_transfer_witness_products_payload(
            &ps_prod,
            &sk_prod,
            &witness_prod,
            &coins_prod,
            DecodeTransferWitnessProductsPayloadOverrides::default(),
        );
    let prove_mint_mat_params = build_prove_mint_material_params(ProveMintMaterialParamsOverrides);
    let prove_mint_mat_payload = build_prove_mint_material_payload(
        &anchor,
        &mint_stmt,
        &mint_witness,
        mint_nonces,
        ProveMintMaterialPayloadOverrides,
    );
    let prove_xfer_mat_params =
        build_prove_transfer_material_params(ProveTransferMaterialParamsOverrides);
    let prove_xfer_mat_payload = build_prove_transfer_material_payload(
        &anchor,
        &xfer_stmt,
        &xfer_witness,
        xfer_nonces,
        ProveTransferMaterialPayloadOverrides,
    );
    let prove_mint_bor_params = build_prove_mint_from_borrowed_products_params(
        ProveMintFromBorrowedProductsParamsOverrides,
    );
    let prove_mint_bor_payload = build_prove_mint_from_borrowed_products_payload(
        &ps_prod,
        &mint_fx.statement_product,
        &witness_prod,
        &coins_prod,
        mint_nonces,
        ProveMintFromBorrowedProductsPayloadOverrides::default(),
    );
    let prove_xfer_bor_params = build_prove_transfer_from_borrowed_products_params(
        ProveTransferFromBorrowedProductsParamsOverrides,
    );
    let prove_xfer_bor_payload = build_prove_transfer_from_borrowed_products_payload(
        &ps_prod,
        &xfer_fx.statement_product,
        &sk_prod,
        &witness_prod,
        &coins_prod,
        xfer_nonces,
        ProveTransferFromBorrowedProductsPayloadOverrides::default(),
    );
    let prove_cl_mint_params = build_prove_classical_mint_params(ProveClassicalMintParamsOverrides);
    let prove_cl_mint_payload = build_prove_classical_mint_payload(
        &ps_prod,
        &mint_fx.statement_product,
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides::default()),
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default()),
        mint_nonces,
        ProveClassicalMintPayloadOverrides::default(),
    );
    let prove_cl_xfer_params =
        build_prove_classical_transfer_params(ProveClassicalTransferParamsOverrides);
    let prove_cl_xfer_payload = build_prove_classical_transfer_payload(
        &ps_prod,
        &xfer_fx.statement_product,
        &sk_prod,
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides::default()),
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default()),
        xfer_nonces,
        ProveClassicalTransferPayloadOverrides::default(),
    );

    let decl = prover.suite_declaration(suite_params, suite_payload);
    let decoded_anchor = prover.decode_verification_anchor(dec_anc_params, dec_anc_payload);
    let mint_tr = prover.build_mint_challenge_transcript(mint_tr_params, mint_tr_payload);
    let xfer_tr = prover.build_transfer_challenge_transcript(xfer_tr_params, xfer_tr_payload);

    // Assert
    assert_eq!(decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(decoded_anchor, Ok(anchor.clone()));
    assert_eq!(pk_pts.pk1_g1_evm_bytes.len(), 64);
    assert_eq!(env_pts.d2_g2_evm_bytes.len(), 128);
    assert!(mint_tr.is_ok());
    assert!(xfer_tr.is_ok());
    assert_ne!(tr_out.challenge_c_be_bytes, [0_u8; SCALAR_CANONICAL_BYTES]);
    assert!(mint_proof.bn254_g2_first_messages.is_some());
    assert!(xfer_proof.bn254_g2_first_messages.is_some());
    assert!(
        mint_out
            .proof_product
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form: mint_fx.statement_context.expected_proof_form(),
                expected_statement: Some(&mint_fx.statement_product),
            })
            .is_ok()
    );
    assert!(
        xfer_out
            .proof_product
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form: xfer_fx.statement_context.expected_proof_form(),
                expected_statement: Some(&xfer_fx.statement_product),
            })
            .is_ok()
    );
    assert_eq!(
        bb1_anc_params.verifier_form,
        VerifierForm::SchnorrBn254G2FirstMessage
    );
    assert_eq!(
        bb1_anc_payload.parameter_set_digest_bytes,
        [0x41_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        res_anc_params.verifier_form,
        VerifierForm::SchnorrBn254G2FirstMessage
    );
    assert_eq!(res_anc_payload.target_entitlement_bytes, None);
    assert_eq!(dec_mint_stmt_params.expected_context, None);
    assert_eq!(dec_mint_stmt_payload.anchor, &anchor);
    assert_eq!(dec_xfer_stmt_params.expected_context, None);
    assert_eq!(dec_xfer_stmt_payload.anchor, &anchor);
    assert_eq!(
        dec_mint_w_params.identity_scope,
        SchnorrIdentityScope::Asset
    );
    assert_eq!(dec_mint_w_payload.parameter_set_product, &ps_prod);
    assert_eq!(dec_xfer_w_params.purpose, DeliveryPurpose::Resale);
    assert_eq!(dec_xfer_w_payload.expected_author_public_key, None);
    assert_eq!(
        prove_mint_mat_params,
        build_prove_mint_material_params(ProveMintMaterialParamsOverrides)
    );
    assert_eq!(
        prove_mint_mat_payload,
        build_prove_mint_material_payload(
            &anchor,
            &mint_stmt,
            &mint_witness,
            mint_nonces,
            ProveMintMaterialPayloadOverrides,
        )
    );
    assert_eq!(
        prove_xfer_mat_params,
        build_prove_transfer_material_params(ProveTransferMaterialParamsOverrides)
    );
    assert_eq!(
        prove_xfer_mat_payload,
        build_prove_transfer_material_payload(
            &anchor,
            &xfer_stmt,
            &xfer_witness,
            xfer_nonces,
            ProveTransferMaterialPayloadOverrides,
        )
    );
    assert_eq!(
        prove_mint_bor_params,
        build_prove_mint_from_borrowed_products_params(
            ProveMintFromBorrowedProductsParamsOverrides
        )
    );
    assert_eq!(
        prove_mint_bor_payload.context.purpose(),
        DeliveryPurpose::Mint
    );
    assert_eq!(
        prove_xfer_bor_params,
        build_prove_transfer_from_borrowed_products_params(
            ProveTransferFromBorrowedProductsParamsOverrides
        )
    );
    assert_eq!(
        prove_xfer_bor_payload.context.purpose(),
        DeliveryPurpose::Resale
    );
    assert_eq!(
        prove_cl_mint_params,
        build_prove_classical_mint_params(ProveClassicalMintParamsOverrides)
    );
    assert_eq!(
        prove_cl_mint_payload.context.purpose(),
        DeliveryPurpose::Mint
    );
    assert_eq!(
        prove_cl_xfer_params,
        build_prove_classical_transfer_params(ProveClassicalTransferParamsOverrides)
    );
    assert_eq!(
        prove_cl_xfer_payload.context.purpose(),
        DeliveryPurpose::Resale
    );
    assert_eq!(
        conf_err.failed_check,
        SchnorrProverConformanceCheck::CollaboratorAndSuiteAdmission
    );
    assert_eq!(conf_ok.cases_verified, 8);
    assert_eq!(parity_ok.cases_verified, 4);
} // all_exported_test_support_builders_construct_valid_values_without_default_bounds
