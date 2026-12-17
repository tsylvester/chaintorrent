//! Unit tests for statement receipt decoding (`decode_mint_statement_product`, `decode_transfer_statement_product`) and Fiat–Shamir challenge transcript serialization and hashing (`build_mint_challenge_transcript`, `build_transfer_challenge_transcript`).

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    VerifierForm, build_delivery_statement_product,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::elgamal_envelope::{
    ElGamalEnvelopeError, ElGamalPublicKeyMaterialOverrides, build_elgamal_public_key_material,
};

use super::mock_fixtures::{SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture};
use super::mock_product_helpers::{
    encode_envelope_product_from_evm_slices, encode_mint_statement_product_from_context,
    encode_public_key_product_for_suite, encode_transfer_statement_product_from_context,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};
use super::test_support_field_math::cofactor_coset_evm_point_bytes;
use super::test_support_models::{
    SyntheticPairingBackend, SyntheticScalarHashBackend, SyntheticScalarHashFault,
};
use super::{
    BuildMintChallengeTranscriptParams, BuildMintChallengeTranscriptPayload,
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload,
    DecodeTransferStatementProductParams, DecodeTransferStatementProductPayload,
    ISchnorrProverCapability, SHARED_T3_DIGEST_ABSENT_TAG, SHARED_T3_DIGEST_PRESENT_TAG,
    SchnorrIdentityScope, SchnorrMintFirstMessagesOverrides,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverError,
    SchnorrStatementContextConstructorParamsOverrides, SchnorrVerificationAnchorOverrides,
    build_schnorr_mint_first_messages, build_schnorr_prover_capability,
    build_schnorr_statement_context, build_schnorr_verification_anchor,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-TRANSCRIPT-BUILD-METADATA-OR-ELEMENT-HYGIENE-REFUSAL, BRANCH-TRANSCRIPT-BUILD-OVERFLOW-OR-CHALLENGE-REFUSAL, BRANCH-TRANSCRIPT-BUILD-VALID
/// Contract: build_mint_challenge_transcript and build_transfer_challenge_transcript reject tampered encodings or identity points, refuse scalar-hash errors and zero Fiat-Shamir challenges, and serialize deterministic domain-separated injective transcripts encoding SHARED_T3_DIGEST_ABSENT_TAG vs SHARED_T3_DIGEST_PRESENT_TAG.
/// Arrange: BLS12-381 healthy, zero-challenge, and payload-overflow capabilities alongside classical and Alternative D mint and transfer fixtures.
/// Act: build classical and Alternative D transcripts, tamper cached evm_bytes, and invoke transcript builders on zero-challenge and overflow-fault capabilities.
/// Assert: valid transcripts are deterministic, distinct between mint and transfer, include SHARED_T3_DIGEST_PRESENT_TAG + 64B T3 digest on Alternative D, and refusals return InconsistentMaterialEncoding, PairingCapability(ZeroScalarDisallowed), and ScalarHash(PayloadBytesExceedMax).
#[test]
fn challenge_transcript_builders_serialize_injective_frames_and_refuse_hygiene_or_hash_failures() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let healthy_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let zero_hash = SyntheticScalarHashBackend::with_fault(
        HashToScalarAlgorithmId::CShake256Wide,
        SyntheticScalarHashFault::ForceZeroChallenge,
    );
    let err_hash = SyntheticScalarHashBackend::with_fault(
        HashToScalarAlgorithmId::CShake256Wide,
        SyntheticScalarHashFault::ForcePayloadExceedsMax,
    );

    let prover = build_schnorr_prover_capability(
        pairing,
        healthy_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let zero_prover = build_schnorr_prover_capability(
        pairing,
        zero_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let err_prover = build_schnorr_prover_capability(
        pairing,
        err_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    let classical_mint = build_valid_schnorr_mint_fixture(
        &prover,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let alt_d_mint = build_valid_schnorr_mint_fixture(
        &prover,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let classical_xfer = build_valid_schnorr_transfer_fixture(
        &prover,
        SchnorrValidTransferFixtureOverrides::default(),
    );

    let tampered_first = build_schnorr_mint_first_messages(
        &pairing,
        SchnorrMintFirstMessagesOverrides {
            r_c1_g1_evm_bytes: Some(vec![0xFF_u8; 128]),
            ..SchnorrMintFirstMessagesOverrides::default()
        },
    );

    // Act
    let tr_classical = prover
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &classical_mint.anchor,
                statement: &classical_mint.statement_material,
                first_messages: &classical_mint.proof_material.first_messages,
            },
        )
        .expect("classical mint transcript builds");
    let tr_classical_repeat = prover
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &classical_mint.anchor,
                statement: &classical_mint.statement_material,
                first_messages: &classical_mint.proof_material.first_messages,
            },
        )
        .expect("repeated classical mint transcript builds");
    let tr_alt_d = prover
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &alt_d_mint.anchor,
                statement: &alt_d_mint.statement_material,
                first_messages: &alt_d_mint.proof_material.first_messages,
            },
        )
        .expect("Alternative D mint transcript builds");
    let tr_xfer = prover
        .build_transfer_challenge_transcript(
            BuildTransferChallengeTranscriptParams,
            BuildTransferChallengeTranscriptPayload {
                anchor: &classical_xfer.anchor,
                statement: &classical_xfer.statement_material,
                first_messages: &classical_xfer.proof_material.first_messages,
            },
        )
        .expect("classical transfer transcript builds");

    let tampered_refusal = prover.build_mint_challenge_transcript(
        BuildMintChallengeTranscriptParams,
        BuildMintChallengeTranscriptPayload {
            anchor: &classical_mint.anchor,
            statement: &classical_mint.statement_material,
            first_messages: &tampered_first,
        },
    );
    let zero_c_refusal = zero_prover.build_mint_challenge_transcript(
        BuildMintChallengeTranscriptParams,
        BuildMintChallengeTranscriptPayload {
            anchor: &classical_mint.anchor,
            statement: &classical_mint.statement_material,
            first_messages: &classical_mint.proof_material.first_messages,
        },
    );
    let overflow_refusal = err_prover.build_transfer_challenge_transcript(
        BuildTransferChallengeTranscriptParams,
        BuildTransferChallengeTranscriptPayload {
            anchor: &classical_xfer.anchor,
            statement: &classical_xfer.statement_material,
            first_messages: &classical_xfer.proof_material.first_messages,
        },
    );

    // Assert
    assert_eq!(tr_classical, tr_classical_repeat);
    assert_eq!(
        tr_alt_d.transcript_bytes.len(),
        tr_classical.transcript_bytes.len() + 64
    );
    assert!(
        tr_classical
            .transcript_bytes
            .contains(&SHARED_T3_DIGEST_ABSENT_TAG)
    );
    assert!(
        tr_alt_d
            .transcript_bytes
            .contains(&SHARED_T3_DIGEST_PRESENT_TAG)
    );
    assert_ne!(
        tr_classical.challenge_c_be_bytes,
        tr_xfer.challenge_c_be_bytes
    );
    assert_eq!(
        tampered_refusal,
        Err(SchnorrProverError::InconsistentMaterialEncoding)
    );
    assert_eq!(
        zero_c_refusal,
        Err(SchnorrProverError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            }
        ))
    );
    assert_eq!(
        overflow_refusal,
        Err(SchnorrProverError::ScalarHash(
            ScalarHashError::PayloadBytesExceedMax {
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
            }
        ))
    );
} // challenge_transcript_builders_serialize_injective_frames_and_refuse_hygiene_or_hash_failures

/// Covers: CD-01, CD-02, CR-09, BRANCH-STATEMENT-DECODE-SUITE-RELATION-OR-ANCHOR-REFUSAL, BRANCH-STATEMENT-DECODE-RECEIPT-OR-CONTEXT-DISAGREEMENT, BRANCH-STATEMENT-DECODE-EMBEDDED-KEY-OR-ENVELOPE-REFUSAL, BRANCH-STATEMENT-DECODE-VALID
/// Contract: decode_mint_statement_product and decode_transfer_statement_product validate suite/relation/anchor metadata, reconstruct SchnorrStatementContext, enforce anchor digest and expected_context agreement, and reject embedded public keys or envelopes outside the prime subgroup.
/// Arrange: BN254 SchnorrProverCapability with valid mint and transfer fixtures plus non-pairing statement, mismatched expected_context, mismatched anchor digest, cofactor-coset embedded recipient public key, and cofactor-coset embedded transfer envelope.
/// Act: decode valid mint and transfer statement products and evaluate each refusal variation.
/// Assert: valid calls return exact SchnorrMintStatementMaterial and SchnorrTransferStatementMaterial, and each refusal returns its exact SchnorrProverError variant.
#[test]
fn decode_statement_products_enforces_anchor_context_and_embedded_subframe_bindings() {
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

    let lnp_stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        view: None,
    });
    let wrong_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            chain_id: Some(999_999),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let bad_anchor = build_schnorr_verification_anchor(
        &pairing,
        SchnorrVerificationAnchorOverrides {
            parameter_set_digest_bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            ..SchnorrVerificationAnchorOverrides::default()
        },
    );

    let coset_g1 =
        cofactor_coset_evm_point_bytes(PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G1);
    let coset_pk_material = build_elgamal_public_key_material(
        &pairing,
        ElGamalPublicKeyMaterialOverrides {
            pk1_g1_evm_bytes: Some(coset_g1.clone()),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );
    let coset_pk = encode_public_key_product_for_suite(
        mint_fx.statement_context.suite_id_bytes(),
        &coset_pk_material,
    );
    let coset_pk_stmt = encode_mint_statement_product_from_context(
        &mint_fx.statement_context,
        coset_pk,
        mint_fx.new_envelope_product.clone(),
    );
    let coset_env = encode_envelope_product_from_evm_slices(
        xfer_fx.statement_context.credential_form(),
        xfer_fx.statement_context.parameter_set_digest_bytes(),
        [0x93_u8; BYTES64_IDENTIFIER_BYTES],
        &coset_g1,
        &xfer_fx.statement_material.new_envelope.c2_g1_evm_bytes,
        &xfer_fx.anchor.hpub_g2_evm_bytes,
        &xfer_fx.anchor.hpub_g2_evm_bytes,
    );
    let coset_env_stmt = encode_transfer_statement_product_from_context(
        &xfer_fx.statement_context,
        xfer_fx.author_public_key_product.clone(),
        xfer_fx.recipient_public_key_product.clone(),
        xfer_fx.previous_envelope_product.clone(),
        coset_env,
    );

    let subgroup_err =
        SchnorrProverError::ElGamalEnvelope(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            },
        ));
    let mint_refusal_cases = [
        (
            "non_pairing_statement",
            None,
            &mint_fx.anchor,
            &lnp_stmt,
            SchnorrProverError::NonPairingVerifierForm {
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
        ),
        (
            "relation_disagreement",
            Some(xfer_fx.statement_context),
            &mint_fx.anchor,
            &mint_fx.statement_product,
            SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: false,
                purpose: DeliveryPurpose::Resale,
            },
        ),
        (
            "anchor_digest_disagreement",
            None,
            &bad_anchor,
            &mint_fx.statement_product,
            SchnorrProverError::ParameterSetDigestDisagreement,
        ),
        (
            "expected_context_disagreement",
            Some(wrong_ctx),
            &mint_fx.anchor,
            &mint_fx.statement_product,
            SchnorrProverError::StatementContextDisagreesWithProduct,
        ),
        (
            "embedded_pk_coset",
            Some(mint_fx.statement_context),
            &mint_fx.anchor,
            &coset_pk_stmt,
            subgroup_err.clone(),
        ),
    ];

    // Act
    let decoded_mint = prover.decode_mint_statement_product(
        DecodeMintStatementProductParams {
            expected_context: Some(mint_fx.statement_context),
        },
        DecodeMintStatementProductPayload {
            anchor: &mint_fx.anchor,
            statement_product: &mint_fx.statement_product,
        },
    );
    let decoded_xfer = prover.decode_transfer_statement_product(
        DecodeTransferStatementProductParams {
            expected_context: Some(xfer_fx.statement_context),
        },
        DecodeTransferStatementProductPayload {
            anchor: &xfer_fx.anchor,
            statement_product: &xfer_fx.statement_product,
        },
    );
    let mint_refusals: Vec<_> = mint_refusal_cases
        .iter()
        .map(|&(name, ctx, anchor, stmt, ref expected)| {
            let actual = prover.decode_mint_statement_product(
                DecodeMintStatementProductParams {
                    expected_context: ctx,
                },
                DecodeMintStatementProductPayload {
                    anchor,
                    statement_product: stmt,
                },
            );
            (name, actual, expected.clone())
        })
        .collect();
    let embedded_env_refusal = prover.decode_transfer_statement_product(
        DecodeTransferStatementProductParams {
            expected_context: Some(xfer_fx.statement_context),
        },
        DecodeTransferStatementProductPayload {
            anchor: &xfer_fx.anchor,
            statement_product: &coset_env_stmt,
        },
    );

    // Assert
    assert_eq!(decoded_mint, Ok(mint_fx.statement_material));
    assert_eq!(decoded_xfer, Ok(xfer_fx.statement_material));
    for (name, actual, expected) in mint_refusals {
        assert_eq!(actual, Err(expected), "mint decode refusal case {name}");
    }
    assert_eq!(embedded_env_refusal, Err(subgroup_err));
} // decode_statement_products_enforces_anchor_context_and_embedded_subframe_bindings
