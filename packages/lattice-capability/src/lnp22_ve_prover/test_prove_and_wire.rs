//! Unit tests proving `prove_unchained_delivery` and `prove_single_use_delivery` across
//! `CompressingRegimeB`, `StatisticallyBindingRegimeA`, `PlantedBezoutOrthogonal`, `Alternative D`,
//! bounded rejection exhaustion, and pre-effect move recovery for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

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
    DeriveChallengeStageSymmetricReturn, DeriveProjectionStageChallengeParams,
    DeriveProjectionStageChallengePayload, DeriveProjectionStageChallengeReturn,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn,
    EvaluateExactNormResidualsParams, EvaluateExactNormResidualsPayload,
    EvaluateExactNormResidualsReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, ExpandPublicMatrixReturn, IAbdlopCommitmentCapability,
    PackTraceGarbageEvaluationsParams, PackTraceGarbageEvaluationsPayload,
    PackTraceGarbageEvaluationsReturn, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, ProjectApproximateRangeReturn, RejectionSamplingMode,
    SINGLE_PROTOCOL_EXECUTION_COUNT, SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
    SampleAbdlopMasksReturn, ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
    VerifyTraceGarbageVanishingReturn,
};
use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::mlwe_envelope_pop::build_default_mlwe_envelope_pop_engine;
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingEngine, LatticeRingEngineConstructorParams, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::mock_seeded::{Lnp22VeSeededDeliverySetup, build_seeded_delivery_setup};
use super::{
    DEFAULT_LNP22_VE_TEST_SEED, ILnp22VeProverCapability, Lnp22VeDeliveryWitness,
    Lnp22VeDeliveryWitnessConstructorParams, Lnp22VeParameterPreset,
    Lnp22VeParameterSetConstructorParamsOverrides, Lnp22VeProofTranscript, Lnp22VeProverEngine,
    Lnp22VeProverEngineConstructorParams, Lnp22VeProverError, Lnp22VeSeededDeliveryFixtureParams,
    ProveUnchainedDeliveryParams, ProveUnchainedDeliveryPayload,
    build_default_lnp22_ve_prover_engine, build_lnp22_ve_parameter_set,
    build_seeded_lnp22_ve_delivery_fixture,
};

fn prove_setup_with_nonce_retry(
    engine: &Lnp22VeProverEngine,
    setup: &Lnp22VeSeededDeliverySetup,
    seed_wrapper: &boundary_wrappers::secret_wrapper::SecretWrapper,
) -> Lnp22VeProofTranscript {
    let mut outcome: Result<Lnp22VeProofTranscript, Lnp22VeProverError> =
        Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 64 });
    for nonce in 0..64_u64 {
        let mut ctx = setup.transcript_context.clone();
        if nonce > 0 {
            ctx.extend_from_slice(&nonce.to_le_bytes());
        }
        match engine.prove_unchained_delivery(
            ProveUnchainedDeliveryParams {
                parameters: setup.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters: &setup.public_parameters,
                prepared_statement: &setup.prepared_statement,
                witness: &setup.witness,
                proving_seed: seed_wrapper,
                transcript_context: &ctx,
            },
        ) {
            Ok(ok) => {
                outcome = Ok(ok.transcript);
                break;
            }
            Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }) => continue,
            Err(err) => {
                outcome = Err(err);
                break;
            }
        }
    }
    outcome.expect("seeded setup proves cleanly within bounded nonces")
}

#[derive(Clone, Debug)]
struct AlwaysAbortingAbdlopFake {
    inner: AbdlopCommitmentEngine<LatticeRingEngine, DiscreteGaussianEngine>,
}

impl AlwaysAbortingAbdlopFake {
    fn new() -> Self {
        Self {
            inner: AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
                ring_capability: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
                gaussian_capability: DiscreteGaussianEngine::new(
                    DiscreteGaussianEngineConstructorParams,
                ),
            }),
        }
    }
}

macro_rules! delegate_abdlop_methods {
    ($(fn $method:ident(&self, params: $params:ty, payload: $payload:ty) -> $ret:ty;)+) => {
        $(
            fn $method(&self, params: $params, payload: $payload) -> $ret {
                self.inner.$method(params, payload)
            }
        )+
    };
}

impl IAbdlopCommitmentCapability for AlwaysAbortingAbdlopFake {
    delegate_abdlop_methods! {
        fn expand_public_matrix(&self, params: ExpandPublicMatrixParams, payload: ExpandPublicMatrixPayload<'_>) -> ExpandPublicMatrixReturn;
        fn sample_abdlop_randomness_and_masks(&self, params: SampleAbdlopMasksParams, payload: SampleAbdlopMasksPayload<'_>) -> SampleAbdlopMasksReturn;
        fn commit_messages(&self, params: CommitMessagesParams, payload: CommitMessagesPayload<'_>) -> CommitMessagesReturn;
        fn compute_masked_commitment_round(&self, params: ComputeMaskedRoundParams, payload: ComputeMaskedRoundPayload<'_>) -> ComputeMaskedRoundReturn;
        fn evaluate_rejection_sample(&self, params: EvaluateRejectionSampleParams, payload: EvaluateRejectionSamplePayload<'_>) -> EvaluateRejectionSampleReturn;
        fn compute_opening_response(&self, params: ComputeOpeningResponseParams, payload: ComputeOpeningResponsePayload<'_>) -> ComputeOpeningResponseReturn;
        fn verify_opening_relation(&self, params: VerifyOpeningRelationParams, payload: VerifyOpeningRelationPayload<'_>) -> VerifyOpeningRelationReturn;
        fn encode_commitment_frame(&self, params: EncodeCommitmentFrameParams, payload: EncodeCommitmentFramePayload<'_>) -> EncodeCommitmentFrameReturn;
        fn decode_commitment_frame(&self, params: DecodeCommitmentFrameParams, payload: DecodeCommitmentFramePayload<'_>) -> DecodeCommitmentFrameReturn;
        fn conjugate_inner_product(&self, params: ConjugateInnerProductParams, payload: ConjugateInnerProductPayload<'_>) -> ConjugateInnerProductReturn;
        fn decompose_exact_l2_norm_slack(&self, params: DecomposeExactL2NormSlackParams, payload: DecomposeExactL2NormSlackPayload<'_>) -> DecomposeExactL2NormSlackReturn;
        fn evaluate_exact_norm_residuals(&self, params: EvaluateExactNormResidualsParams, payload: EvaluateExactNormResidualsPayload<'_>) -> EvaluateExactNormResidualsReturn;
        fn verify_approximate_range_bound(&self, params: VerifyApproximateRangeBoundParams, payload: VerifyApproximateRangeBoundPayload<'_>) -> VerifyApproximateRangeBoundReturn;
        fn pack_trace_garbage_evaluations(&self, params: PackTraceGarbageEvaluationsParams, payload: PackTraceGarbageEvaluationsPayload<'_>) -> PackTraceGarbageEvaluationsReturn;
        fn verify_trace_garbage_vanishing(&self, params: VerifyTraceGarbageVanishingParams, payload: VerifyTraceGarbageVanishingPayload<'_>) -> VerifyTraceGarbageVanishingReturn;
        fn derive_projection_stage_challenge(&self, params: DeriveProjectionStageChallengeParams, payload: DeriveProjectionStageChallengePayload<'_>) -> DeriveProjectionStageChallengeReturn;
        fn derive_aggregation_stage_challenge(&self, params: DeriveAggregationStageChallengeParams, payload: DeriveAggregationStageChallengePayload<'_>) -> DeriveAggregationStageChallengeReturn;
        fn derive_batching_stage_challenge(&self, params: DeriveBatchingStageChallengeParams, payload: DeriveBatchingStageChallengePayload<'_>) -> DeriveBatchingStageChallengeReturn;
        fn derive_challenge_stage_symmetric(&self, params: DeriveChallengeStageSymmetricParams, payload: DeriveChallengeStageSymmetricPayload<'_>) -> DeriveChallengeStageSymmetricReturn;
        fn validate_symmetric_challenge(&self, params: ValidateSymmetricChallengeParams, payload: ValidateSymmetricChallengePayload<'_>) -> ValidateSymmetricChallengeReturn;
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
}

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-PROVE-UNCHAINED-SUCCESS, BRANCH-PROVE-PARALLEL-REPETITION-FORBIDDEN, BRANCH-PROVE-INPUT-OR-WITNESS-MISMATCH
/// Contract: prove_unchained_delivery emits deterministic 1-step 4-round E84 QROM transcripts in CompressingRegimeB and refuses execution_count != 1 and tampered witnesses.
/// Arrange: seeded Regime B fixture, tampered witness, and execution_count = 0.
/// Act: prove Regime B fixture and invoke prove_unchained_delivery with execution_count = 0 and tampered witness.
/// Assert: Regime B proof reproduces fixture transcript with w_high_in_regime_b present, execution_count = 0 returns ParallelRepetitionForbidden, and tampered witness fails closed with CredentialSyndromeMismatch.
#[test]
fn prove_unchained_delivery_succeeds_in_regime_b_and_enforces_parallel_and_witness_guards() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let reg_b_fix = build_seeded_lnp22_ve_delivery_fixture(Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Replacement,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    });

    let mut bad_erest = reg_b_fix.witness.e_rest().to_vec();
    let mut c0 = bad_erest[0].coefficients().to_vec();
    c0[0] = c0[0].saturating_add(1);
    bad_erest[0] = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: c0,
    })
    .expect("poly valid");
    let tampered_witness =
        Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
            parameter_set: reg_b_fix.parameter_set.clone(),
            witness_origin: reg_b_fix.witness.witness_origin(),
            a_head: reg_b_fix.witness.a_head().to_vec(),
            e_rest: bad_erest,
            coset_perturbation_r: reg_b_fix.witness.coset_perturbation_r().cloned(),
            b_eph_pos: reg_b_fix.witness.b_eph_pos().to_vec(),
            b_eph_neg: reg_b_fix.witness.b_eph_neg().to_vec(),
            s_eph: reg_b_fix.witness.s_eph().to_vec(),
            r_kem_0: reg_b_fix.witness.r_kem_0().to_vec(),
            e_kem_0: reg_b_fix.witness.e_kem_0().to_vec(),
            e_kem_1: reg_b_fix.witness.e_kem_1().clone(),
            e_str: reg_b_fix.witness.e_str().to_vec(),
        })
        .expect("tampered witness valid");

    // Act
    let proved_b = engine
        .prove_unchained_delivery(
            ProveUnchainedDeliveryParams {
                parameters: reg_b_fix.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters: &reg_b_fix.public_parameters,
                prepared_statement: &reg_b_fix.prepared_statement,
                witness: &reg_b_fix.witness,
                proving_seed: &seed_wrapper,
                transcript_context: &reg_b_fix.transcript_context,
            },
        )
        .expect("Regime B proof succeeds");

    let err_exec_0 = engine.prove_unchained_delivery(
        ProveUnchainedDeliveryParams {
            parameters: reg_b_fix.parameter_set.clone(),
            execution_count: 0,
        },
        ProveUnchainedDeliveryPayload {
            public_parameters: &reg_b_fix.public_parameters,
            prepared_statement: &reg_b_fix.prepared_statement,
            witness: &reg_b_fix.witness,
            proving_seed: &seed_wrapper,
            transcript_context: &reg_b_fix.transcript_context,
        },
    );
    let err_tampered = engine.prove_unchained_delivery(
        ProveUnchainedDeliveryParams {
            parameters: reg_b_fix.parameter_set,
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        ProveUnchainedDeliveryPayload {
            public_parameters: &reg_b_fix.public_parameters,
            prepared_statement: &reg_b_fix.prepared_statement,
            witness: &tampered_witness,
            proving_seed: &seed_wrapper,
            transcript_context: &reg_b_fix.transcript_context,
        },
    );

    // Assert
    assert!(proved_b.transcript.w_high_in_regime_b().is_some());
    assert_eq!(proved_b.transcript, reg_b_fix.transcript);
    assert_eq!(
        err_exec_0,
        Err(Lnp22VeProverError::ParallelRepetitionForbidden {
            requested_executions: 0,
        })
    );
    assert_eq!(
        err_tampered,
        Err(Lnp22VeProverError::CredentialSyndromeMismatch { row_index: 0 })
    );
} // prove_unchained_delivery_succeeds_in_regime_b_and_enforces_parallel_and_witness_guards

/// Covers: CR-09, X31, BRANCH-PROVE-REJECTION-BUDGET-EXHAUSTED
/// Contract: prove_unchained_delivery fails closed with ProvingRejectionBudgetExhausted when every trial in 0..max_rejection_trials aborts.
/// Arrange: seeded Cat3 Regime B setup re-prepared with max_rejection_trials = 3 and AlwaysAbortingAbdlopFake.
/// Act: invoke prove_unchained_delivery on AlwaysAbortingAbdlopFake.
/// Assert: returns Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 3 }).
#[test]
fn prove_unchained_delivery_exhausts_rejection_budget_when_all_trials_abort() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let reg_b_setup = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Replacement,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;
    let ps_budget_3 = build_lnp22_ve_parameter_set(Lnp22VeParameterSetConstructorParamsOverrides {
        max_rejection_trials: Some(3),
        ..Lnp22VeParameterSetConstructorParamsOverrides::default()
    });
    let pp_3 = engine
        .prepare_public_parameters(
            super::PreparePublicParametersParams {
                parameters: ps_budget_3.clone(),
            },
            super::PreparePublicParametersPayload {
                c12_public_parameters: &reg_b_setup.c12_public_parameters,
                parameter_set_product: Some(&reg_b_setup.parameter_set_product),
            },
        )
        .expect("pp_3 valid")
        .public_parameters;
    let st_3 = engine
        .prepare_delivery_statement(
            super::PrepareDeliveryStatementParams {
                parameters: ps_budget_3.clone(),
            },
            super::PrepareDeliveryStatementPayload {
                public_parameters: &pp_3,
                statement_product: &reg_b_setup.statement_product,
            },
        )
        .expect("st_3 valid")
        .prepared_statement;
    let wit_3 = Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
        parameter_set: ps_budget_3.clone(),
        witness_origin: reg_b_setup.witness.witness_origin(),
        a_head: reg_b_setup.witness.a_head().to_vec(),
        e_rest: reg_b_setup.witness.e_rest().to_vec(),
        coset_perturbation_r: reg_b_setup.witness.coset_perturbation_r().cloned(),
        b_eph_pos: reg_b_setup.witness.b_eph_pos().to_vec(),
        b_eph_neg: reg_b_setup.witness.b_eph_neg().to_vec(),
        s_eph: reg_b_setup.witness.s_eph().to_vec(),
        r_kem_0: reg_b_setup.witness.r_kem_0().to_vec(),
        e_kem_0: reg_b_setup.witness.e_kem_0().to_vec(),
        e_kem_1: reg_b_setup.witness.e_kem_1().clone(),
        e_str: reg_b_setup.witness.e_str().to_vec(),
    })
    .expect("wit_3 valid");
    let aborting_engine = Lnp22VeProverEngine::new(Lnp22VeProverEngineConstructorParams {
        lattice_ring: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        abdlop_commitment: AlwaysAbortingAbdlopFake::new(),
        mlwe_envelope_pop: build_default_mlwe_envelope_pop_engine(),
    });

    // Act
    let err_exhausted = aborting_engine.prove_unchained_delivery(
        ProveUnchainedDeliveryParams {
            parameters: ps_budget_3,
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        ProveUnchainedDeliveryPayload {
            public_parameters: &pp_3,
            prepared_statement: &st_3,
            witness: &wit_3,
            proving_seed: &seed_wrapper,
            transcript_context: &reg_b_setup.transcript_context,
        },
    );

    // Assert
    assert_eq!(
        err_exhausted,
        Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 3 })
    );
} // prove_unchained_delivery_exhausts_rejection_budget_when_all_trials_abort

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-PROVE-UNCHAINED-SUCCESS
/// Contract: prove_unchained_delivery emits fixed-width 4-round E84 QROM transcripts in StatisticallyBindingRegimeA (omitting w_high_in_regime_b).
/// Arrange: seeded Cat3 Regime A Resale setup with default proving seed.
/// Act: prove setup via prove_unchained_delivery.
/// Assert: Regime A omits w_high_in_regime_b and matches encoded_proof_byte_length.
#[test]
fn prove_unchained_delivery_succeeds_in_regime_a() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let reg_a_setup = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeA,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeA,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;

    // Act
    let proved_a_tr = prove_setup_with_nonce_retry(&engine, &reg_a_setup, &seed_wrapper);

    // Assert
    assert!(proved_a_tr.w_high_in_regime_b().is_none());
    assert_eq!(
        proved_a_tr.commitment_and_opening_bytes().len(),
        reg_a_setup.parameter_set.encoded_proof_byte_length()
    );
} // prove_unchained_delivery_succeeds_in_regime_a

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-PROVE-UNCHAINED-SUCCESS
/// Contract: prove_unchained_delivery emits fixed-width 4-round E84 QROM transcripts on Category 5 Alternative D conjunctive statements.
/// Arrange: seeded Cat5 Alternative D Resale setup with default proving seed.
/// Act: prove setup via prove_unchained_delivery.
/// Assert: transcript carries AlternativeDConjunctiveRegimeB and matches encoded_proof_byte_length.
#[test]
fn prove_unchained_delivery_succeeds_for_alt_d_conjunctive_statement() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let alt_d_setup = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;

    // Act
    let proved_alt_d_tr = prove_setup_with_nonce_retry(&engine, &alt_d_setup, &seed_wrapper);

    // Assert
    assert_eq!(
        proved_alt_d_tr.verifier_form(),
        VerifierForm::AlternativeDConjunctiveRegimeB
    );
    assert_eq!(
        proved_alt_d_tr.commitment_and_opening_bytes().len(),
        alt_d_setup.parameter_set.encoded_proof_byte_length()
    );
} // prove_unchained_delivery_succeeds_for_alt_d_conjunctive_statement

/// Covers: CD-01, CD-02, CR-09, X29, X31, BRANCH-PROVE-UNCHAINED-SUCCESS
/// Contract: prove_unchained_delivery emits fixed-width 4-round E84 QROM transcripts under PlantedBezoutOrthogonal (5 exact-norm claims).
/// Arrange: seeded Cat3 PlantedBezoutOrthogonal Resale setup with default proving seed.
/// Act: prove setup via prove_unchained_delivery.
/// Assert: transcript wire length matches encoded_proof_byte_length and w_high_in_regime_b is present.
#[test]
fn prove_unchained_delivery_succeeds_under_planted_bezout_orthogonal() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
    });
    let bezout_setup = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        true,
    )
    .setup;

    // Act
    let proved_bezout_tr = prove_setup_with_nonce_retry(&engine, &bezout_setup, &seed_wrapper);

    // Assert
    assert!(proved_bezout_tr.w_high_in_regime_b().is_some());
    assert_eq!(
        proved_bezout_tr.commitment_and_opening_bytes().len(),
        bezout_setup.parameter_set.encoded_proof_byte_length()
    );
} // prove_unchained_delivery_succeeds_under_planted_bezout_orthogonal
