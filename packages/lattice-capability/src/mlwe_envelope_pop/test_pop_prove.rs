//! Unit tests proving `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession proving branches across
//! category/parameter mismatches, `(s_B, t_B)` keypair mismatches, rejection-budget exhaustion, and valid proving.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::abdlop_commitment::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParamsOverrides,
    AbdlopCommitmentError, AbdlopSampledMasksOverrides, CommitMessagesParams,
    CommitMessagesPayload, CommitMessagesReturn, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeMaskedRoundReturn, ComputeOpeningResponseParams,
    ComputeOpeningResponsePayload, ComputeOpeningResponseReturn, ConjugateInnerProductParams,
    ConjugateInnerProductPayload, ConjugateInnerProductReturn, DecodeCommitmentFrameParams,
    DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn, DecomposeExactL2NormSlackParams,
    DecomposeExactL2NormSlackPayload, DecomposeExactL2NormSlackReturn,
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveAggregationStageChallengeReturn, DeriveBatchingStageChallengeParams,
    DeriveBatchingStageChallengePayload, DeriveBatchingStageChallengeReturn,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveChallengeStageSymmetricReturn, DeriveProjectionStageChallengeParams,
    DeriveProjectionStageChallengePayload, DeriveProjectionStageChallengeReturn,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn,
    EvaluateExactNormResidualsParams, EvaluateExactNormResidualsPayload,
    EvaluateExactNormResidualsReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, ExpandPublicMatrixReturn, FiatShamirStage,
    IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, PackTraceGarbageEvaluationsReturn,
    ProjectApproximateRangeParams, ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    RejectionSamplingMode, SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
    SampleAbdlopMasksReturn, SampleAbdlopMasksSuccessReturnOverrides,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
    VerifyTraceGarbageVanishingReturn, build_abdlop_commitment_engine, build_abdlop_sampled_masks,
    build_sample_abdlop_masks_success_return,
};
use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    LatticeRingEngineConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_lattice_ring_engine, build_signed_polynomial,
};

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlweParameterPreset, MlweSecurityCategory,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlweEnvelopePopEngineConstructorParamsOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_envelope_parameter_set, build_mlwe_envelope_pop_engine,
    build_mlwe_pop_registration_context,
};
use super::mock_keygen_pop_ops::{
    GenerateRecipientKeypairParamsOverrides, GenerateRecipientKeypairPayloadOverrides,
    ProveShortKeyPopParamsOverrides, ProveShortKeyPopPayloadOverrides,
    build_generate_recipient_keypair_params, build_generate_recipient_keypair_payload,
    build_prove_short_key_pop_params, build_prove_short_key_pop_payload,
};

struct AlwaysAbortingAbdlopCapability {
    inner: AbdlopCommitmentEngine,
}

impl IAbdlopCommitmentCapability for AlwaysAbortingAbdlopCapability {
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
        _payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn {
        let abdlop = &params.abdlop;
        let degree = abdlop.modulus_ring().degree();
        let d = degree.degree();
        let proj_len = abdlop.projection_rows().checked_div(d).unwrap_or(1);
        let mut unit_coeffs = vec![0_i64; d];
        unit_coeffs[0] = 1;
        let unit_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(degree),
            coefficients: Some(unit_coeffs),
        });
        let masks = build_abdlop_sampled_masks(AbdlopSampledMasksOverrides {
            degree: Some(degree),
            s2: Some(vec![unit_poly.clone(); abdlop.randomness_cols_m2()]),
            y1: Some(vec![unit_poly.clone(); abdlop.ajtai_cols_m1()]),
            y2: Some(vec![unit_poly.clone(); abdlop.randomness_cols_m2()]),
            ye: Some(vec![unit_poly; proj_len]),
        });
        Ok(build_sample_abdlop_masks_success_return(
            SampleAbdlopMasksSuccessReturnOverrides { masks: Some(masks) },
        ))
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
        _params: ProjectApproximateRangeParams,
        _payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn {
        Err(AbdlopCommitmentError::RejectionSampleAborted {
            mode: RejectionSamplingMode::BimodalRej0,
        })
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
        self.inner.derive_challenge_stage_symmetric(params, payload)
    }

    fn validate_symmetric_challenge(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn {
        self.inner.validate_symmetric_challenge(params, payload)
    }
}

/// Covers: LC-08, CR-04@v2, BRANCH-POP-PROVE-INPUT-OR-CATEGORY-MISMATCH, BRANCH-POP-PROVE-KEYPAIR-MISMATCH, BRANCH-POP-PROVE-REJECTION-EXHAUSTED, BRANCH-POP-PROVE-SUCCESS
/// Contract: prove_short_key_pop refuses category/parameter/seed mismatches, mismatched (s_B, t_B) pairs, and exhausted rejection budgets, and emits valid 0x09 T1 PoP proofs.
/// Arrange: Cat3 keypair, mismatched second Cat3 secret key, Cat5 registration context, AlwaysAbortingAbdlopCapability engine with max_pop_rejection_trials 3, and real engine.
/// Act: invoke prove_short_key_pop on category mismatch, mismatched secret key, always-aborting capability, and matching Cat3 inputs.
/// Assert: returns CategoryMismatch, SecretKeyPublicKeyMismatch, PopRejectionBudgetExhausted { max_trials: 3 }, and Ok with ChallengeStage digest and 1024..=262144 proof bytes.
#[test]
fn prove_short_key_pop_enforces_category_keypair_and_budget_checks_and_emits_valid_proof() {
    // Arrange
    let cat3 =
        build_mlwe_envelope_parameter_set(MlweEnvelopeParameterSetConstructorParamsOverrides {
            max_pop_rejection_trials: Some(3),
            ..Default::default()
        });
    let full_cat3 = MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
        .expect("Cat3 preset valid");
    let engine = build_default_mlwe_envelope_pop_engine();
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let aborting_engine = build_mlwe_envelope_pop_engine(
        ring,
        gauss,
        AlwaysAbortingAbdlopCapability {
            inner: build_abdlop_commitment_engine(
                ring,
                gauss,
                AbdlopCommitmentEngineConstructorParamsOverrides::default(),
            ),
        },
        MlweEnvelopePopEngineConstructorParamsOverrides {},
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let kp_a = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                b"pop-keypair-a",
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("keypair a");
    let kp_b = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                b"pop-keypair-b",
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("keypair b");
    let kp_full = engine
        .generate_recipient_keypair(
            build_generate_recipient_keypair_params(GenerateRecipientKeypairParamsOverrides {
                parameters: Some(full_cat3.clone()),
            }),
            build_generate_recipient_keypair_payload(
                &seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                GenerateRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("full keypair");
    let ctx3 =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
            ..Default::default()
        });
    let ctx5 =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
            ..Default::default()
        });

    // Act
    let cat_mismatch = engine.prove_short_key_pop(
        build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_prove_short_key_pop_payload(
            &ctx5,
            &kp_a.public_key,
            &kp_a.secret_key,
            &seed,
            DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            ProveShortKeyPopPayloadOverrides,
        ),
    );
    let keypair_mismatch = engine.prove_short_key_pop(
        build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
            parameters: Some(cat3.clone()),
        }),
        build_prove_short_key_pop_payload(
            &ctx3,
            &kp_a.public_key,
            &kp_b.secret_key,
            &seed,
            DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            ProveShortKeyPopPayloadOverrides,
        ),
    );
    let budget_exhausted = aborting_engine.prove_short_key_pop(
        build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
            parameters: Some(cat3),
        }),
        build_prove_short_key_pop_payload(
            &ctx3,
            &kp_a.public_key,
            &kp_a.secret_key,
            &seed,
            DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            ProveShortKeyPopPayloadOverrides,
        ),
    );
    let proving_seed = super::mock_seeded::derive_trial0_pop_seed(
        full_cat3.pop_abdlop(),
        DEFAULT_MLWE_TEST_SEED,
        7,
    );
    let proven = engine
        .prove_short_key_pop(
            build_prove_short_key_pop_params(ProveShortKeyPopParamsOverrides {
                parameters: Some(full_cat3),
            }),
            build_prove_short_key_pop_payload(
                &ctx3,
                &kp_full.public_key,
                &kp_full.secret_key,
                &proving_seed,
                DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
                ProveShortKeyPopPayloadOverrides,
            ),
        )
        .expect("valid keypair proves T1 PoP");

    // Assert
    assert_eq!(
        cat_mismatch,
        Err(MlweEnvelopePopError::CategoryMismatch {
            expected_category: MlweSecurityCategory::Cat3,
            actual_category: MlweSecurityCategory::Cat5,
        })
    );
    assert_eq!(
        keypair_mismatch,
        Err(MlweEnvelopePopError::SecretKeyPublicKeyMismatch)
    );
    assert_eq!(
        budget_exhausted,
        Err(MlweEnvelopePopError::PopRejectionBudgetExhausted { max_trials: 3 })
    );
    assert_eq!(
        proven.final_chaining_digest.stage(),
        FiatShamirStage::ChallengeStage
    );
    assert!((1_024..=262_144).contains(&proven.pop_proof.t1_pop_proof_bytes().len()));
} // prove_short_key_pop_enforces_category_keypair_and_budget_checks_and_emits_valid_proof
