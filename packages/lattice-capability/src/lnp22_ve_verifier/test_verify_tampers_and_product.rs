//! Unit tests proving `verify_unchained_transcript` tamper refusals (`ABDLOP` trace-garbage vanishing, `E84`
//! `cSHAKE256-512` round-chain / linear-syndrome mismatch, `ChallengeStage` symmetric challenge mismatch) and
//! `verify_delivery_proof_product` relational receipt refusal branches (`CD-03`, `CR-09`, `X29`, `X31`).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofConstructorParamsOverrides,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementsError, VerifierForm,
    build_delivery_proof_product,
};

use crate::abdlop_commitment::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, AbdlopCommitmentError,
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesReturn, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeMaskedRoundReturn, ComputeOpeningResponseParams,
    ComputeOpeningResponsePayload, ComputeOpeningResponseReturn, ConjugateInnerProductParams,
    ConjugateInnerProductPayload, ConjugateInnerProductReturn, DecodeCommitmentFrameParams,
    DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn, DecomposeExactL2NormSlackParams,
    DecomposeExactL2NormSlackPayload, DecomposeExactL2NormSlackReturn,
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveAggregationStageChallengeReturn, DeriveBatchingStageChallengeParams,
    DeriveBatchingStageChallengePayload, DeriveBatchingStageChallengeReturn,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveChallengeStageSymmetricReturn, DeriveChallengeStageSymmetricSuccessReturn,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    DeriveProjectionStageChallengeReturn, EncodeCommitmentFrameParams,
    EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsReturn,
    EvaluateRejectionSampleParams, EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn,
    ExpandPublicMatrixParams, ExpandPublicMatrixPayload, ExpandPublicMatrixReturn, FiatShamirStage,
    IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, PackTraceGarbageEvaluationsReturn,
    ProjectApproximateRangeParams, ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    SINGLE_PROTOCOL_EXECUTION_COUNT, SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
    SampleAbdlopMasksReturn, ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
    VerifyTraceGarbageVanishingReturn,
};
use crate::discrete_gaussian::{DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams};
use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, EncodeProofTranscriptParams, EncodeProofTranscriptPayload,
    ILnp22VeProverCapability, Lnp22VeParameterPreset, Lnp22VeProofTranscript,
    Lnp22VeProofTranscriptConstructorParams, Lnp22VePublicParameters,
    Lnp22VePublicParametersConstructorParams, Lnp22VeSeededDeliveryFixture,
    Lnp22VeSeededDeliveryFixtureParams, build_default_lnp22_ve_prover_engine,
    build_seeded_lnp22_ve_delivery_fixture,
};
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingEngine, LatticeRingEngineConstructorParams, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::mock_conformance_refusal_laws::tweak_crt_element_coeff0;
use super::test_prepare_and_decode::test_verifier_engine;
use super::{
    ILnp22VeVerifierCapability, Lnp22VeVerifierEngine, Lnp22VeVerifierEngineConstructorParams,
    Lnp22VeVerifierError, MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES, VerifyDeliveryProofProductParams,
    VerifyDeliveryProofProductPayload, VerifyUnchainedTranscriptParams,
    VerifyUnchainedTranscriptPayload,
};

fn reencode_transcript_from_parts(
    fixture: &Lnp22VeSeededDeliveryFixture,
    mut params: Lnp22VeProofTranscriptConstructorParams,
) -> Lnp22VeProofTranscript {
    let prover = build_default_lnp22_ve_prover_engine();
    let dummy = Lnp22VeProofTranscript::try_new(params.clone()).expect("dummy transcript valid");
    let canonical_bytes = prover
        .encode_proof_transcript(
            EncodeProofTranscriptParams {
                parameters: fixture.parameter_set.clone(),
            },
            EncodeProofTranscriptPayload { transcript: &dummy },
        )
        .expect("re-encoding mutated transcript succeeds")
        .commitment_and_opening_bytes;
    params.commitment_and_opening_bytes = canonical_bytes;
    Lnp22VeProofTranscript::try_new(params).expect("re-encoded transcript valid")
}

struct ChallengeMismatchAbdlopWrapper {
    inner: AbdlopCommitmentEngine,
}

impl IAbdlopCommitmentCapability for ChallengeMismatchAbdlopWrapper {
    fn expand_public_matrix(
        &self,
        params: ExpandPublicMatrixParams,
        payload: ExpandPublicMatrixPayload<'_>,
    ) -> ExpandPublicMatrixReturn {
        self.inner.expand_public_matrix(params, payload)
    }
    fn sample_abdlop_randomness_and_masks(
        &self,
        params: SampleAbdlopMasksParams,
        payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn {
        self.inner
            .sample_abdlop_randomness_and_masks(params, payload)
    }
    fn commit_messages(
        &self,
        params: CommitMessagesParams,
        payload: CommitMessagesPayload<'_>,
    ) -> CommitMessagesReturn {
        self.inner.commit_messages(params, payload)
    }
    fn compute_masked_commitment_round(
        &self,
        params: ComputeMaskedRoundParams,
        payload: ComputeMaskedRoundPayload<'_>,
    ) -> ComputeMaskedRoundReturn {
        self.inner.compute_masked_commitment_round(params, payload)
    }
    fn evaluate_rejection_sample(
        &self,
        params: EvaluateRejectionSampleParams,
        payload: EvaluateRejectionSamplePayload<'_>,
    ) -> EvaluateRejectionSampleReturn {
        self.inner.evaluate_rejection_sample(params, payload)
    }
    fn compute_opening_response(
        &self,
        params: ComputeOpeningResponseParams,
        payload: ComputeOpeningResponsePayload<'_>,
    ) -> ComputeOpeningResponseReturn {
        self.inner.compute_opening_response(params, payload)
    }
    fn verify_opening_relation(
        &self,
        params: VerifyOpeningRelationParams,
        payload: VerifyOpeningRelationPayload<'_>,
    ) -> VerifyOpeningRelationReturn {
        self.inner.verify_opening_relation(params, payload)
    }
    fn encode_commitment_frame(
        &self,
        params: EncodeCommitmentFrameParams,
        payload: EncodeCommitmentFramePayload<'_>,
    ) -> EncodeCommitmentFrameReturn {
        self.inner.encode_commitment_frame(params, payload)
    }
    fn decode_commitment_frame(
        &self,
        params: DecodeCommitmentFrameParams,
        payload: DecodeCommitmentFramePayload<'_>,
    ) -> DecodeCommitmentFrameReturn {
        self.inner.decode_commitment_frame(params, payload)
    }
    fn conjugate_inner_product(
        &self,
        params: ConjugateInnerProductParams,
        payload: ConjugateInnerProductPayload<'_>,
    ) -> ConjugateInnerProductReturn {
        self.inner.conjugate_inner_product(params, payload)
    }
    fn decompose_exact_l2_norm_slack(
        &self,
        params: DecomposeExactL2NormSlackParams,
        payload: DecomposeExactL2NormSlackPayload<'_>,
    ) -> DecomposeExactL2NormSlackReturn {
        self.inner.decompose_exact_l2_norm_slack(params, payload)
    }
    fn evaluate_exact_norm_residuals(
        &self,
        params: EvaluateExactNormResidualsParams,
        payload: EvaluateExactNormResidualsPayload<'_>,
    ) -> EvaluateExactNormResidualsReturn {
        self.inner.evaluate_exact_norm_residuals(params, payload)
    }
    fn project_approximate_range(
        &self,
        params: ProjectApproximateRangeParams,
        payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn {
        self.inner.project_approximate_range(params, payload)
    }
    fn verify_approximate_range_bound(
        &self,
        params: VerifyApproximateRangeBoundParams,
        payload: VerifyApproximateRangeBoundPayload<'_>,
    ) -> VerifyApproximateRangeBoundReturn {
        self.inner.verify_approximate_range_bound(params, payload)
    }
    fn pack_trace_garbage_evaluations(
        &self,
        params: PackTraceGarbageEvaluationsParams,
        payload: PackTraceGarbageEvaluationsPayload<'_>,
    ) -> PackTraceGarbageEvaluationsReturn {
        self.inner.pack_trace_garbage_evaluations(params, payload)
    }
    fn verify_trace_garbage_vanishing(
        &self,
        params: VerifyTraceGarbageVanishingParams,
        payload: VerifyTraceGarbageVanishingPayload<'_>,
    ) -> VerifyTraceGarbageVanishingReturn {
        self.inner.verify_trace_garbage_vanishing(params, payload)
    }
    fn derive_projection_stage_challenge(
        &self,
        params: DeriveProjectionStageChallengeParams,
        payload: DeriveProjectionStageChallengePayload<'_>,
    ) -> DeriveProjectionStageChallengeReturn {
        self.inner
            .derive_projection_stage_challenge(params, payload)
    }
    fn derive_aggregation_stage_challenge(
        &self,
        params: DeriveAggregationStageChallengeParams,
        payload: DeriveAggregationStageChallengePayload<'_>,
    ) -> DeriveAggregationStageChallengeReturn {
        self.inner
            .derive_aggregation_stage_challenge(params, payload)
    }
    fn derive_batching_stage_challenge(
        &self,
        params: DeriveBatchingStageChallengeParams,
        payload: DeriveBatchingStageChallengePayload<'_>,
    ) -> DeriveBatchingStageChallengeReturn {
        self.inner.derive_batching_stage_challenge(params, payload)
    }
    fn derive_challenge_stage_symmetric(
        &self,
        params: DeriveChallengeStageSymmetricParams,
        payload: DeriveChallengeStageSymmetricPayload<'_>,
    ) -> DeriveChallengeStageSymmetricReturn {
        let mut ok = self
            .inner
            .derive_challenge_stage_symmetric(params.clone(), payload)?;
        let mut alt_coeffs = vec![0_i64; 256];
        alt_coeffs[0] = if ok.challenge.polynomial().coefficients()[0] == 1 {
            -1
        } else {
            1
        };
        let alt_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Primary256,
            coefficients: alt_coeffs,
        })
        .expect("alt challenge poly valid");
        let alt_challenge = self
            .inner
            .validate_symmetric_challenge(
                ValidateSymmetricChallengeParams {
                    modulus_ring: params.modulus_ring,
                    challenge_kappa: params.challenge_kappa,
                    challenge_eta: params.challenge_eta,
                },
                ValidateSymmetricChallengePayload {
                    candidate: &alt_poly,
                },
            )
            .expect("alt symmetric challenge valid")
            .challenge;
        ok.challenge = alt_challenge;
        Ok(DeriveChallengeStageSymmetricSuccessReturn {
            chaining_digest: ok.chaining_digest,
            challenge: ok.challenge,
        })
    }
    fn validate_symmetric_challenge(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn {
        self.inner.validate_symmetric_challenge(params, payload)
    }
}

/// Covers: CD-03, CR-09, X29, X31, BRANCH-VERIFY-ABDLOP-OPENING-RANGE-OR-GARBAGE-REFUSAL, BRANCH-VERIFY-QROM-ROUND-CHAIN-OR-EXACT-NORM-REFUSAL, BRANCH-VERIFY-SYMMETRIC-CHALLENGE-MISMATCH
/// Contract: verify_unchained_transcript refuses canonically re-encoded ABDLOP trace-garbage defects with intact AbdlopCommitmentError, refuses mutated d_1 or target_syndrome_u with QromRoundDigestMismatch at round 3, and refuses ChallengeStage symmetric challenge mismatch with SymmetricChallengeTranscriptMismatch.
/// Arrange: Cat3 Regime B fixture with (a) canonically re-encoded tampered trace_garbage_evaluations, (b) canonically re-encoded tampered d_1, (c) public_parameters with mutated target_syndrome_u, and (d) ChallengeMismatchAbdlopWrapper engine.
/// Act: invoke verify_unchained_transcript across all four tamper scenarios.
/// Assert: trace-garbage tamper returns AbdlopCommitment(TraceGarbageEvaluationNonZero), d_1 and syndrome tampers return QromRoundDigestMismatch at ChallengeStage, and challenge wrapper returns SymmetricChallengeTranscriptMismatch.
#[test]
fn verify_unchained_transcript_catches_abdlop_garbage_qrom_chain_linear_and_challenge_tampers() {
    // Arrange
    let verifier = test_verifier_engine();
    let fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });

    let mut bad_garbage = fixture.transcript.trace_garbage_evaluations().to_vec();
    bad_garbage[0] = tweak_crt_element_coeff0(&bad_garbage[0]);
    let garbage_transcript = reencode_transcript_from_parts(
        &fixture,
        Lnp22VeProofTranscriptConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose: fixture.transcript.purpose(),
            round_challenge_digests: *fixture.transcript.round_challenge_digests(),
            commitment: fixture.transcript.commitment().clone(),
            projected_response: fixture.transcript.projected_response().to_vec(),
            trace_garbage_evaluations: bad_garbage,
            quadratic_mask_difference: fixture.transcript.quadratic_mask_difference().clone(),
            w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
            opening_response: fixture.transcript.opening_response().clone(),
            challenge: fixture.transcript.challenge().clone(),
            commitment_and_opening_bytes: fixture
                .transcript
                .commitment_and_opening_bytes()
                .to_vec(),
        },
    );

    let d1_transcript = reencode_transcript_from_parts(
        &fixture,
        Lnp22VeProofTranscriptConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose: fixture.transcript.purpose(),
            round_challenge_digests: *fixture.transcript.round_challenge_digests(),
            commitment: fixture.transcript.commitment().clone(),
            projected_response: fixture.transcript.projected_response().to_vec(),
            trace_garbage_evaluations: fixture.transcript.trace_garbage_evaluations().to_vec(),
            quadratic_mask_difference: tweak_crt_element_coeff0(
                fixture.transcript.quadratic_mask_difference(),
            ),
            w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
            opening_response: fixture.transcript.opening_response().clone(),
            challenge: fixture.transcript.challenge().clone(),
            commitment_and_opening_bytes: fixture
                .transcript
                .commitment_and_opening_bytes()
                .to_vec(),
        },
    );

    let mut bad_u = fixture.public_parameters.target_syndrome_u().to_vec();
    let mut u0_coeffs = bad_u[0].coefficients().to_vec();
    let p_mod = fixture.parameter_set.payload_ring().modulus();
    u0_coeffs[0] = u0_coeffs[0].wrapping_add(1).checked_rem(p_mod).unwrap_or(0);
    bad_u[0] = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: fixture.parameter_set.payload_ring().clone(),
        coefficients: u0_coeffs,
    })
    .expect("mutated syndrome u valid");
    let bad_u_pp = Lnp22VePublicParameters::try_new(Lnp22VePublicParametersConstructorParams {
        parameter_set: fixture.parameter_set.clone(),
        parameter_set_digest: *fixture.public_parameters.parameter_set_digest(),
        abdlop_matrix_seed: *fixture.public_parameters.abdlop_matrix_seed(),
        abdlop_matrix: fixture.public_parameters.abdlop_matrix().clone(),
        a_rest_rows: fixture.public_parameters.a_rest_rows().to_vec(),
        target_syndrome_u: bad_u,
        public_hint_relation: fixture.public_parameters.public_hint_relation().clone(),
    })
    .expect("mutated public parameters valid");

    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gauss = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let abdlop = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
        ring_capability: ring,
        gaussian_capability: gauss,
    });
    let mismatch_verifier = Lnp22VeVerifierEngine::new(Lnp22VeVerifierEngineConstructorParams {
        lattice_ring: ring,
        abdlop_commitment: ChallengeMismatchAbdlopWrapper { inner: abdlop },
    });

    // Act
    let garbage_err = verifier
        .verify_unchained_transcript(
            VerifyUnchainedTranscriptParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyUnchainedTranscriptPayload {
                public_parameters: &fixture.public_parameters,
                prepared_statement: &fixture.prepared_statement,
                transcript: &garbage_transcript,
                transcript_context: &fixture.transcript_context,
            },
        )
        .expect_err("non-zero trace garbage slot refused");
    let d1_err = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &d1_transcript,
            transcript_context: &fixture.transcript_context,
        },
    );
    let syndrome_err = verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &bad_u_pp,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &fixture.transcript_context,
        },
    );
    let challenge_err = mismatch_verifier.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &fixture.transcript_context,
        },
    );

    // Assert
    let expected_garbage_inner = AbdlopCommitmentError::TraceGarbageEvaluationNonZero {
        polynomial_index: 0,
        coefficient_index: 0,
    };
    assert_eq!(
        garbage_err,
        Lnp22VeVerifierError::AbdlopCommitment(expected_garbage_inner.clone())
    );
    assert_eq!(
        garbage_err
            .source()
            .and_then(|s| s.downcast_ref::<AbdlopCommitmentError>()),
        Some(&expected_garbage_inner)
    );
    assert_eq!(
        d1_err,
        Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::ChallengeStage,
            round_index: 3,
        })
    );
    assert_eq!(
        syndrome_err,
        Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::ChallengeStage,
            round_index: 3,
        })
    );
    assert_eq!(
        challenge_err,
        Err(Lnp22VeVerifierError::SymmetricChallengeTranscriptMismatch)
    );
} // verify_unchained_transcript_catches_abdlop_garbage_qrom_chain_linear_and_challenge_tampers

/// Covers: CD-03, CR-09, BRANCH-VERIFY-PROOF-PRODUCT-RECEIPT-OR-RELATION-REFUSAL
/// Contract: verify_delivery_proof_product refuses oversized transcript_context, mismatched DeliveryProofProduct form, and mutated Alternative D shared_t3_context_digest with intact DeliveryStatementsError or typed verifier refusal.
/// Arrange: Cat3 Regime B fixture paired with a SchnorrG2DirectMint proof product and oversized context, plus a Cat5 Regime B Alternative D fixture with a mutated shared_t3_context_digest in DeliveryProofProduct.
/// Act: invoke verify_delivery_proof_product on all three invalid inputs.
/// Assert: oversized context returns TranscriptContextExceedsMaximum, wrong proof form returns DeliveryStatements, and mismatched shared_t3_context_digest returns DeliveryStatements.
#[test]
fn verify_delivery_proof_product_refuses_context_overflow_wrong_form_and_alt_d_t3_mismatch() {
    // Arrange
    let verifier = test_verifier_engine();
    let fixture = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });
    let alt_d_fixture =
        build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Mint,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        });
    let oversized_ctx = vec![0xAA_u8; MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES.saturating_add(1)];
    let wrong_form_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
        ..Default::default()
    });

    let alt_form = alt_d_fixture.delivery_proof_product.form_descriptor();
    let mut alt_view = alt_d_fixture
        .delivery_proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: alt_form,
            expected_statement: None,
        })
        .expect("Alt D proof decodes");
    if let DeliveryProofView::AlternativeDConjunctiveRegimeBMint(ref mut v) = alt_view {
        v.shared_t3_context_digest[0] ^= 0xFF;
    }
    let bad_t3_proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: alt_form,
        view: alt_view,
    })
    .expect("mutated Alt D proof encodes");

    // Act
    let ctx_err = verifier.verify_delivery_proof_product(
        VerifyDeliveryProofProductParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyDeliveryProofProductPayload {
            public_parameters: &fixture.public_parameters,
            statement_product: &fixture.statement_product,
            proof_product: &fixture.delivery_proof_product,
            transcript_context: &oversized_ctx,
        },
    );
    let form_err = verifier
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
                proof_product: &wrong_form_proof,
                transcript_context: &fixture.transcript_context,
            },
        )
        .expect_err("wrong proof form refused");
    let t3_err = verifier
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: alt_d_fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &alt_d_fixture.public_parameters,
                statement_product: &alt_d_fixture.statement_product,
                proof_product: &bad_t3_proof,
                transcript_context: &alt_d_fixture.transcript_context,
            },
        )
        .expect_err("mismatched Alt D t3 digest refused");

    // Assert
    let expected_form_inner = DeliveryStatementsError::DeliveryProofFormMismatch {
        expected_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
        actual_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
    };
    let expected_t3_inner = DeliveryStatementsError::StatementProofRelationMismatch;
    assert_eq!(
        ctx_err,
        Err(Lnp22VeVerifierError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES,
            actual_byte_length: oversized_ctx.len(),
        })
    );
    assert_eq!(
        form_err,
        Lnp22VeVerifierError::DeliveryStatements(expected_form_inner.clone())
    );
    assert_eq!(
        form_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&expected_form_inner)
    );
    assert_eq!(
        t3_err,
        Lnp22VeVerifierError::DeliveryStatements(expected_t3_inner.clone())
    );
    assert_eq!(
        t3_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&expected_t3_inner)
    );
} // verify_delivery_proof_product_refuses_context_overflow_wrong_form_and_alt_d_t3_mismatch
