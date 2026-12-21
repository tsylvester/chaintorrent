//! Unit tests proving `verify_unchained_transcript` and `verify_delivery_proof_product` acceptance,
//! parallel-repetition refusal, and transcript alignment/wire canonicality refusal branches (`CD-03`, `CR-09`, `X29`, `X31`).

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::abdlop_commitment::{AbdlopBindingRegime, SINGLE_PROTOCOL_EXECUTION_COUNT};
use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, ERASED_RZ_EXACT_NORM_CLAIM_COUNT, Lnp22VeHintInvariantKind,
    Lnp22VeParameterPreset, Lnp22VeProofTranscript, Lnp22VeProofTranscriptConstructorParams,
    Lnp22VeSeededDeliveryFixtureParams, PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT,
    build_seeded_lnp22_ve_delivery_fixture, build_seeded_planted_bezout_delivery_fixture,
};

use super::test_prepare_and_decode::test_verifier_engine;
use super::{
    ILnp22VeVerifierCapability, LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerificationStage,
    Lnp22VeVerifierError, MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES, VerifyDeliveryProofProductParams,
    VerifyDeliveryProofProductPayload, VerifyUnchainedTranscriptParams,
    VerifyUnchainedTranscriptPayload,
};

/// Covers: CD-03, CR-09, X29, X31, BRANCH-VERIFY-UNCHAINED-TRANSCRIPT-SUCCESS, BRANCH-VERIFY-PROOF-PRODUCT-SUCCESS
/// Contract: verify_unchained_transcript and verify_delivery_proof_product accept authentic proofs across CompressingRegimeB ErasedRzLinear (7 claims), CompressingRegimeB PlantedBezoutOrthogonal (5 claims), and StatisticallyBindingRegimeA Alternative D conjunctive deliveries.
/// Arrange: default verifier engine and seeded fixtures for Cat3 Regime B ErasedRzLinear, Cat3 Regime B PlantedBezoutOrthogonal, and Cat5 Regime A Alternative D Resale.
/// Act: invoke verify_unchained_transcript and verify_delivery_proof_product on each fixture.
/// Assert: every call returns Ok with matching receipt fields, 4 verified linear equations, 7 or 5 verified exact norm claims, and final_stage == QromRoundChainAndExactNorms.
#[test]
fn verify_transcript_and_product_accept_regime_b_planted_bezout_and_regime_a_alt_d() {
    // Arrange
    let verifier = test_verifier_engine();
    let erased_b = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let bezout_b =
        build_seeded_planted_bezout_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 1,
        });
    let alt_d_a = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeA,
        verifier_form: VerifierForm::AlternativeDConjunctiveRegimeA,
        purpose: DeliveryPurpose::Resale,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });

    // Act
    let r1 = verifier
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: erased_b.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &erased_b.public_parameters,
                statement_product: &erased_b.statement_product,
                proof_product: &erased_b.delivery_proof_product,
                transcript_context: &erased_b.transcript_context,
            },
        )
        .expect("Cat3 Regime B ErasedRzLinear verifies");
    let r2 = verifier
        .verify_unchained_transcript(
            VerifyUnchainedTranscriptParams {
                parameters: bezout_b.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyUnchainedTranscriptPayload {
                public_parameters: &bezout_b.public_parameters,
                prepared_statement: &bezout_b.prepared_statement,
                transcript: &bezout_b.transcript,
                transcript_context: &bezout_b.transcript_context,
            },
        )
        .expect("Cat3 Regime B PlantedBezoutOrthogonal verifies");
    let r3 = verifier
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: alt_d_a.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &alt_d_a.public_parameters,
                statement_product: &alt_d_a.statement_product,
                proof_product: &alt_d_a.delivery_proof_product,
                transcript_context: &alt_d_a.transcript_context,
            },
        )
        .expect("Cat5 Regime A Alternative D Resale verifies");

    // Assert
    assert_eq!(
        r1.verified_receipt.verified_linear_equations(),
        LNP22_VE_LINEAR_EQUATION_COUNT
    );
    assert_eq!(
        r1.verified_receipt.verified_exact_norm_claims(),
        ERASED_RZ_EXACT_NORM_CLAIM_COUNT
    );
    assert_eq!(
        r1.verified_receipt.final_stage(),
        Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    );
    assert_eq!(r1.prepared_statement, erased_b.prepared_statement);

    assert_eq!(
        r2.verified_receipt.hint_invariant_kind(),
        Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal
    );
    assert_eq!(
        r2.verified_receipt.verified_exact_norm_claims(),
        PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT
    );
    assert_eq!(
        r2.verified_receipt.final_stage(),
        Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    );

    assert_eq!(
        r3.verified_receipt.binding_regime(),
        AbdlopBindingRegime::StatisticallyBindingRegimeA
    );
    assert_eq!(
        r3.verified_receipt.shared_t3_context_digest(),
        alt_d_a.prepared_statement.shared_t3_context_digest()
    );
    assert_eq!(
        r3.verified_receipt.final_stage(),
        Lnp22VeVerificationStage::QromRoundChainAndExactNorms
    );
} // verify_transcript_and_product_accept_regime_b_planted_bezout_and_regime_a_alt_d

/// Covers: X31, CD-03, CR-09, BRANCH-VERIFY-PARALLEL-REPETITION-FORBIDDEN, BRANCH-VERIFY-TRANSCRIPT-ALIGNMENT-OR-WIRE-REFUSAL
/// Contract: verify_unchained_transcript and verify_delivery_proof_product refuse execution_count != 1 ahead of algebraic checks, and verify_unchained_transcript refuses oversized transcript_context, purpose mismatch, and non-canonical wire bytes.
/// Arrange: default verifier engine, Cat3 Regime B fixture, oversized transcript_context, purpose-mismatched transcript, and wire-mutated transcript.
/// Act: invoke verify_unchained_transcript and verify_delivery_proof_product on each invalid case.
/// Assert: each refusal returns exact whole-error equality with ParallelRepetitionForbidden, TranscriptContextExceedsMaximum, PurposeMismatch, or NonCanonicalTranscriptWireBytes.
#[test]
fn verify_refuses_parallel_repetition_context_overflow_purpose_mismatch_and_non_canonical_wire() {
    // Arrange
    let verifier = test_verifier_engine();
    let fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let oversized_ctx = vec![0x42_u8; MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES.saturating_add(1)];
    let wrong_purpose_transcript =
        Lnp22VeProofTranscript::try_new(Lnp22VeProofTranscriptConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose: DeliveryPurpose::Resale,
            round_challenge_digests: *fixture.transcript.round_challenge_digests(),
            commitment: fixture.transcript.commitment().clone(),
            projected_response: fixture.transcript.projected_response().to_vec(),
            trace_garbage_evaluations: fixture.transcript.trace_garbage_evaluations().to_vec(),
            quadratic_mask_difference: fixture.transcript.quadratic_mask_difference().clone(),
            w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
            opening_response: fixture.transcript.opening_response().clone(),
            challenge: fixture.transcript.challenge().clone(),
            commitment_and_opening_bytes: fixture
                .transcript
                .commitment_and_opening_bytes()
                .to_vec(),
        })
        .expect("wrong-purpose transcript constructs");
    let mut bad_wire = fixture.transcript.commitment_and_opening_bytes().to_vec();
    let tail_idx = bad_wire.len().saturating_sub(1);
    bad_wire[tail_idx] ^= 0x01;
    let non_canonical_transcript =
        Lnp22VeProofTranscript::try_new(Lnp22VeProofTranscriptConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose: DeliveryPurpose::Mint,
            round_challenge_digests: *fixture.transcript.round_challenge_digests(),
            commitment: fixture.transcript.commitment().clone(),
            projected_response: fixture.transcript.projected_response().to_vec(),
            trace_garbage_evaluations: fixture.transcript.trace_garbage_evaluations().to_vec(),
            quadratic_mask_difference: fixture.transcript.quadratic_mask_difference().clone(),
            w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
            opening_response: fixture.transcript.opening_response().clone(),
            challenge: fixture.transcript.challenge().clone(),
            commitment_and_opening_bytes: bad_wire,
        })
        .expect("non-canonical transcript constructs");

    // Act
    let par_transcript = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: 0,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &fixture.transcript_context,
        },
    );
    let par_product = verifier.verify_delivery_proof_product(
        VerifyDeliveryProofProductParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: 4,
        },
        VerifyDeliveryProofProductPayload {
            public_parameters: &fixture.public_parameters,
            statement_product: &fixture.statement_product,
            proof_product: &fixture.delivery_proof_product,
            transcript_context: &fixture.transcript_context,
        },
    );
    let ctx_err = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &oversized_ctx,
        },
    );
    let purpose_err = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &wrong_purpose_transcript,
            transcript_context: &fixture.transcript_context,
        },
    );
    let wire_err = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &non_canonical_transcript,
            transcript_context: &fixture.transcript_context,
        },
    );

    // Assert
    assert_eq!(
        par_transcript,
        Err(Lnp22VeVerifierError::ParallelRepetitionForbidden {
            requested_executions: 0,
        })
    );
    assert_eq!(
        par_product,
        Err(Lnp22VeVerifierError::ParallelRepetitionForbidden {
            requested_executions: 4,
        })
    );
    assert_eq!(
        ctx_err,
        Err(Lnp22VeVerifierError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES,
            actual_byte_length: oversized_ctx.len(),
        })
    );
    assert_eq!(
        purpose_err,
        Err(Lnp22VeVerifierError::PurposeMismatch {
            expected_purpose: DeliveryPurpose::Mint,
            actual_purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        wire_err,
        Err(Lnp22VeVerifierError::NonCanonicalTranscriptWireBytes {
            stage: Lnp22VeVerificationStage::TranscriptWireAndChallenge,
        })
    );
} // verify_refuses_parallel_repetition_context_overflow_purpose_mismatch_and_non_canonical_wire
