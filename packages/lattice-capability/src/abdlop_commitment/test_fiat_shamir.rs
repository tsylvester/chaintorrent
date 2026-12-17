//! Unit tests proving `E84` `512`-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir stage ordering, zero outer
//! parallel repetition (`CR-11`, `X31`), `256`-trial Lemma 2.15 budget exhaustion, and exact multi-limb
//! `σ_{-1}`-symmetric challenge validation.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::MAX_FIELD_FRAME_BYTES;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET2_P,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRingSource, FiatShamirStage,
    MAX_BATCHED_QUADRATIC_RELATIONS, MAX_CHALLENGE_SAMPLE_TRIALS, MAX_EVALUATION_RELATIONS,
    MAX_PROJECTED_COLUMNS, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    QromChainingDigestOverrides, build_abdlop_commitment_engine, build_abdlop_modulus_ring,
    build_qrom_chaining_digest,
};
use super::mock_gadget_fs::{
    DeriveAggregationStageChallengeParamsOverrides,
    DeriveAggregationStageChallengePayloadOverrides, DeriveBatchingStageChallengeParamsOverrides,
    DeriveBatchingStageChallengePayloadOverrides, DeriveChallengeStageSymmetricParamsOverrides,
    DeriveChallengeStageSymmetricPayloadOverrides, DeriveProjectionStageChallengeParamsOverrides,
    DeriveProjectionStageChallengePayloadOverrides, ValidateSymmetricChallengeParamsOverrides,
    ValidateSymmetricChallengePayloadOverrides, build_derive_aggregation_stage_challenge_params,
    build_derive_aggregation_stage_challenge_payload, build_derive_batching_stage_challenge_params,
    build_derive_batching_stage_challenge_payload, build_derive_challenge_stage_symmetric_params,
    build_derive_challenge_stage_symmetric_payload, build_derive_projection_stage_challenge_params,
    build_derive_projection_stage_challenge_payload, build_validate_symmetric_challenge_params,
    build_validate_symmetric_challenge_payload,
};

/// Covers: CR-11, X31, BRANCH-FS-PROJECTION-PARALLEL-REPETITION-FORBIDDEN, BRANCH-FS-PROJECTION-BOUNDS-INVALID, BRANCH-FS-PROJECTION-SUCCESS
/// Contract: derive_projection_stage_challenge refuses outer parallel repetition (execution_count != 1) and invalid transcript/column bounds, deriving h_1 and Bin_1 RO1 matrix on valid inputs.
/// Arrange: Subring128 degree, execution_count 0 and 2, empty statement_bytes, unaligned projected_columns 130, and valid single-execution transcript inputs.
/// Act: invoke derive_projection_stage_challenge across parallel-repetition, invalid-bounds, and valid single-execution cases.
/// Assert: execution_count 0/2 return ParallelRepetitionForbidden, empty statement returns TranscriptBytesOutOfBounds, unaligned columns return ProjectedColumnsInvalid, and valid call emits 64-byte h_1 and {-1,0,1} RO1 matrix.
#[test]
fn derive_projection_stage_challenge_forbids_parallel_repetition_checks_bounds_and_expands_ro1() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );

    // Act
    let par_err_0 = engine.derive_projection_stage_challenge(
        build_derive_projection_stage_challenge_params(
            DeriveProjectionStageChallengeParamsOverrides {
                execution_count: Some(0),
                degree: Some(CyclotomicDegree::Subring128),
                ..Default::default()
            },
        ),
        build_derive_projection_stage_challenge_payload(
            b"ctx",
            b"stmt",
            b"msg1",
            DeriveProjectionStageChallengePayloadOverrides,
        ),
    );
    let par_err_2 = engine.derive_projection_stage_challenge(
        build_derive_projection_stage_challenge_params(
            DeriveProjectionStageChallengeParamsOverrides {
                execution_count: Some(2),
                degree: Some(CyclotomicDegree::Subring128),
                ..Default::default()
            },
        ),
        build_derive_projection_stage_challenge_payload(
            b"ctx",
            b"stmt",
            b"msg1",
            DeriveProjectionStageChallengePayloadOverrides,
        ),
    );
    let stmt_err = engine.derive_projection_stage_challenge(
        build_derive_projection_stage_challenge_params(
            DeriveProjectionStageChallengeParamsOverrides {
                execution_count: Some(SINGLE_PROTOCOL_EXECUTION_COUNT),
                degree: Some(CyclotomicDegree::Subring128),
                ..Default::default()
            },
        ),
        build_derive_projection_stage_challenge_payload(
            b"ctx",
            b"",
            b"msg1",
            DeriveProjectionStageChallengePayloadOverrides,
        ),
    );
    let col_err = engine.derive_projection_stage_challenge(
        build_derive_projection_stage_challenge_params(
            DeriveProjectionStageChallengeParamsOverrides {
                execution_count: Some(SINGLE_PROTOCOL_EXECUTION_COUNT),
                degree: Some(CyclotomicDegree::Subring128),
                projected_columns: Some(130),
                ..Default::default()
            },
        ),
        build_derive_projection_stage_challenge_payload(
            b"ctx",
            b"stmt",
            b"msg1",
            DeriveProjectionStageChallengePayloadOverrides,
        ),
    );
    let ok = engine
        .derive_projection_stage_challenge(
            build_derive_projection_stage_challenge_params(
                DeriveProjectionStageChallengeParamsOverrides {
                    execution_count: Some(SINGLE_PROTOCOL_EXECUTION_COUNT),
                    degree: Some(CyclotomicDegree::Subring128),
                    projection_rows: Some(128),
                    projected_columns: Some(256),
                },
            ),
            build_derive_projection_stage_challenge_payload(
                b"ctx",
                b"stmt",
                b"msg1",
                DeriveProjectionStageChallengePayloadOverrides,
            ),
        )
        .expect("single execution projection stage valid");

    // Assert
    assert_eq!(
        par_err_0,
        Err(AbdlopCommitmentError::ParallelRepetitionForbidden {
            requested_executions: 0,
        })
    );
    assert_eq!(
        par_err_2,
        Err(AbdlopCommitmentError::ParallelRepetitionForbidden {
            requested_executions: 2,
        })
    );
    assert_eq!(
        stmt_err,
        Err(AbdlopCommitmentError::TranscriptBytesOutOfBounds {
            min_bytes: 1,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        col_err,
        Err(AbdlopCommitmentError::ProjectedColumnsInvalid {
            degree: CyclotomicDegree::Subring128,
            max_columns: MAX_PROJECTED_COLUMNS,
            actual_columns: 130,
        })
    );
    assert_eq!(ok.chaining_digest.stage, FiatShamirStage::ProjectionStage);
    assert_eq!(ok.projection_matrix.projection_rows(), 128);
    assert_eq!(ok.projection_matrix.projected_columns(), 256);
    assert!(
        ok.projection_matrix
            .entries()
            .iter()
            .all(|&e| (-1..=1).contains(&e))
    );
} // derive_projection_stage_challenge_forbids_parallel_repetition_checks_bounds_and_expands_ro1

/// Covers: CR-11, X31, BRANCH-FS-AGGREGATION-STAGE-ORDER-OR-BOUNDS-INVALID, BRANCH-FS-AGGREGATION-SUCCESS, BRANCH-FS-BATCHING-STAGE-ORDER-OR-BOUNDS-INVALID, BRANCH-FS-BATCHING-SUCCESS
/// Contract: derive_aggregation_stage_challenge and derive_batching_stage_challenge enforce strict E84 stage transitions and arity bounds, expanding RO2 Z_q scalars and RO3 R_q weights.
/// Arrange: Subring128 CompositeCrt ring, Stage-1 h_1 digest, out-of-order BatchingStage digest, evaluation_count 0, quadratic_count 0, and valid Stage-2/Stage-3 inputs.
/// Act: invoke derive_aggregation_stage_challenge and derive_batching_stage_challenge across wrong preceding stages, zero counts, and ordered transitions.
/// Assert: wrong stage tags return InvalidStageTransition, zero counts return EvaluationCountOutOfBounds and QuadraticBatchCountOutOfBounds, and ordered transitions emit h_2/RO2 and h_3/RO3.
#[test]
fn derive_aggregation_and_batching_stages_enforce_e84_chaining_order_and_expand_ro2_and_ro3() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let crt_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    let h1 = build_qrom_chaining_digest(QromChainingDigestOverrides {
        stage: Some(FiatShamirStage::ProjectionStage),
        bytes: None,
    });
    let wrong_for_agg = build_qrom_chaining_digest(QromChainingDigestOverrides {
        stage: Some(FiatShamirStage::BatchingStage),
        bytes: None,
    });

    // Act
    let agg_stage_err = engine.derive_aggregation_stage_challenge(
        build_derive_aggregation_stage_challenge_params(
            DeriveAggregationStageChallengeParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                ..Default::default()
            },
        ),
        build_derive_aggregation_stage_challenge_payload(
            &wrong_for_agg,
            b"msg2",
            DeriveAggregationStageChallengePayloadOverrides,
        ),
    );
    let agg_count_err = engine.derive_aggregation_stage_challenge(
        build_derive_aggregation_stage_challenge_params(
            DeriveAggregationStageChallengeParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                evaluation_count: Some(0),
                ..Default::default()
            },
        ),
        build_derive_aggregation_stage_challenge_payload(
            &h1,
            b"msg2",
            DeriveAggregationStageChallengePayloadOverrides,
        ),
    );
    let agg_ok = engine
        .derive_aggregation_stage_challenge(
            build_derive_aggregation_stage_challenge_params(
                DeriveAggregationStageChallengeParamsOverrides {
                    modulus_ring: Some(crt_ring.clone()),
                    garbage_boost_lambda: Some(4),
                    evaluation_count: Some(3),
                },
            ),
            build_derive_aggregation_stage_challenge_payload(
                &h1,
                b"msg2",
                DeriveAggregationStageChallengePayloadOverrides,
            ),
        )
        .expect("ProjectionStage -> AggregationStage valid");

    let batch_stage_err = engine.derive_batching_stage_challenge(
        build_derive_batching_stage_challenge_params(DeriveBatchingStageChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            quadratic_count: Some(2),
        }),
        build_derive_batching_stage_challenge_payload(
            &h1,
            b"msg3",
            DeriveBatchingStageChallengePayloadOverrides,
        ),
    );
    let batch_count_err = engine.derive_batching_stage_challenge(
        build_derive_batching_stage_challenge_params(DeriveBatchingStageChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            quadratic_count: Some(0),
        }),
        build_derive_batching_stage_challenge_payload(
            &agg_ok.chaining_digest,
            b"msg3",
            DeriveBatchingStageChallengePayloadOverrides,
        ),
    );
    let batch_ok = engine
        .derive_batching_stage_challenge(
            build_derive_batching_stage_challenge_params(
                DeriveBatchingStageChallengeParamsOverrides {
                    modulus_ring: Some(crt_ring.clone()),
                    quadratic_count: Some(3),
                },
            ),
            build_derive_batching_stage_challenge_payload(
                &agg_ok.chaining_digest,
                b"msg3",
                DeriveBatchingStageChallengePayloadOverrides,
            ),
        )
        .expect("AggregationStage -> BatchingStage valid");

    // Assert
    assert_eq!(
        agg_stage_err,
        Err(AbdlopCommitmentError::InvalidStageTransition {
            expected_previous_stage: FiatShamirStage::ProjectionStage,
            actual_previous_stage: FiatShamirStage::BatchingStage,
            target_stage: FiatShamirStage::AggregationStage,
        })
    );
    assert_eq!(
        agg_count_err,
        Err(AbdlopCommitmentError::EvaluationCountOutOfBounds {
            min_evaluations: 1,
            max_evaluations: MAX_EVALUATION_RELATIONS,
            actual_evaluations: 0,
        })
    );
    assert_eq!(
        agg_ok.chaining_digest.stage,
        FiatShamirStage::AggregationStage
    );
    assert_eq!(agg_ok.aggregation_scalars.len(), 4);
    assert!(
        agg_ok
            .aggregation_scalars
            .iter()
            .all(|row| row.len() == 3 && row.iter().all(|&s| s < crt_ring.modulus()))
    );
    assert_eq!(
        batch_stage_err,
        Err(AbdlopCommitmentError::InvalidStageTransition {
            expected_previous_stage: FiatShamirStage::AggregationStage,
            actual_previous_stage: FiatShamirStage::ProjectionStage,
            target_stage: FiatShamirStage::BatchingStage,
        })
    );
    assert_eq!(
        batch_count_err,
        Err(AbdlopCommitmentError::QuadraticBatchCountOutOfBounds {
            min_relations: 1,
            max_relations: MAX_BATCHED_QUADRATIC_RELATIONS,
            actual_relations: 0,
        })
    );
    assert_eq!(
        batch_ok.chaining_digest.stage,
        FiatShamirStage::BatchingStage
    );
    assert_eq!(batch_ok.batching_weights.len(), 3);
} // derive_aggregation_and_batching_stages_enforce_e84_chaining_order_and_expand_ro2_and_ro3

/// Covers: CR-11, X31, BRANCH-FS-CHALLENGE-STAGE-ORDER-OR-BOUNDS-INVALID, BRANCH-FS-CHALLENGE-BUDGET-EXHAUSTED, BRANCH-FS-CHALLENGE-SUCCESS, BRANCH-VALIDATE-CHALLENGE-DEGREE-OR-AMPLITUDE-INVALID, BRANCH-VALIDATE-CHALLENGE-SYMMETRY-OR-NORM-INVALID, BRANCH-VALIDATE-CHALLENGE-SUCCESS
/// Contract: derive_challenge_stage_symmetric and validate_symmetric_challenge enforce BatchingStage -> ChallengeStage order, 256-trial budget, [-kappa, kappa] amplitude, sigma_{-1} symmetry, and exact multi-limb ||sigma_{-1}(c^32)*c^32||_1 <= eta^64.
/// Arrange: Subring128 CompositeCrt ring, BatchingStage h_3, wrong AggregationStage digest, impossible eta == 1, valid eta == 96, over-amplitude c[2] = 3, asymmetric c[64] = 1 and c[3] != -c[125], and operator-norm-exceeding c.
/// Act: invoke derive_challenge_stage_symmetric and validate_symmetric_challenge across every invalid and valid case.
/// Assert: each invalid case returns its exact whole AbdlopCommitmentError variant and valid RO4 challenge passes validate_symmetric_challenge.
#[test]
fn challenge_stage_and_symmetric_validator_enforce_stage_budget_amplitude_symmetry_and_exact_operator_norm()
 {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let crt_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    let wrong_prev = build_qrom_chaining_digest(QromChainingDigestOverrides {
        stage: Some(FiatShamirStage::AggregationStage),
        bytes: None,
    });
    let h3 = build_qrom_chaining_digest(QromChainingDigestOverrides {
        stage: Some(FiatShamirStage::BatchingStage),
        bytes: None,
    });

    let wrong_deg = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let mut amp_c = vec![0_i64; 128];
    amp_c[2] = 3;
    let amp_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(amp_c),
    });
    let mut asym_c = vec![0_i64; 128];
    asym_c[3] = 1;
    asym_c[125] = 1;
    let asym_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(asym_c),
    });
    let mut mid_c = vec![0_i64; 128];
    mid_c[64] = 1;
    let mid_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(mid_c),
    });
    let mut norm_c = vec![0_i64; 128];
    norm_c[0] = 2;
    let norm_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(norm_c),
    });

    // Act
    let stage_err = engine.derive_challenge_stage_symmetric(
        build_derive_challenge_stage_symmetric_params(
            DeriveChallengeStageSymmetricParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                ..Default::default()
            },
        ),
        build_derive_challenge_stage_symmetric_payload(
            &wrong_prev,
            b"msg4",
            DeriveChallengeStageSymmetricPayloadOverrides,
        ),
    );
    let budget_err = engine.derive_challenge_stage_symmetric(
        build_derive_challenge_stage_symmetric_params(
            DeriveChallengeStageSymmetricParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                challenge_kappa: Some(1),
                challenge_eta: Some(1),
            },
        ),
        build_derive_challenge_stage_symmetric_payload(
            &h3,
            b"msg4",
            DeriveChallengeStageSymmetricPayloadOverrides,
        ),
    );
    let chal_ok = engine
        .derive_challenge_stage_symmetric(
            build_derive_challenge_stage_symmetric_params(
                DeriveChallengeStageSymmetricParamsOverrides {
                    modulus_ring: Some(crt_ring.clone()),
                    challenge_kappa: Some(1),
                    challenge_eta: Some(96),
                },
            ),
            build_derive_challenge_stage_symmetric_payload(
                &h3,
                b"msg4",
                DeriveChallengeStageSymmetricPayloadOverrides,
            ),
        )
        .expect("BatchingStage -> ChallengeStage derives valid symmetric challenge");

    let deg_err = engine.validate_symmetric_challenge(
        build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            ..Default::default()
        }),
        build_validate_symmetric_challenge_payload(
            &wrong_deg,
            ValidateSymmetricChallengePayloadOverrides,
        ),
    );
    let amp_err = engine.validate_symmetric_challenge(
        build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            challenge_kappa: Some(2),
            challenge_eta: Some(96),
        }),
        build_validate_symmetric_challenge_payload(
            &amp_poly,
            ValidateSymmetricChallengePayloadOverrides,
        ),
    );
    let asym_err = engine.validate_symmetric_challenge(
        build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            challenge_kappa: Some(2),
            challenge_eta: Some(96),
        }),
        build_validate_symmetric_challenge_payload(
            &asym_poly,
            ValidateSymmetricChallengePayloadOverrides,
        ),
    );
    let mid_err = engine.validate_symmetric_challenge(
        build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            challenge_kappa: Some(2),
            challenge_eta: Some(96),
        }),
        build_validate_symmetric_challenge_payload(
            &mid_poly,
            ValidateSymmetricChallengePayloadOverrides,
        ),
    );
    let op_norm_err = engine.validate_symmetric_challenge(
        build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            challenge_kappa: Some(2),
            challenge_eta: Some(1),
        }),
        build_validate_symmetric_challenge_payload(
            &norm_poly,
            ValidateSymmetricChallengePayloadOverrides,
        ),
    );
    let revalidated = engine
        .validate_symmetric_challenge(
            build_validate_symmetric_challenge_params(ValidateSymmetricChallengeParamsOverrides {
                modulus_ring: Some(crt_ring),
                challenge_kappa: Some(1),
                challenge_eta: Some(96),
            }),
            build_validate_symmetric_challenge_payload(
                chal_ok.challenge.polynomial(),
                ValidateSymmetricChallengePayloadOverrides,
            ),
        )
        .expect("RO4 derived challenge revalidates cleanly");

    // Assert
    assert_eq!(
        stage_err,
        Err(AbdlopCommitmentError::InvalidStageTransition {
            expected_previous_stage: FiatShamirStage::BatchingStage,
            actual_previous_stage: FiatShamirStage::AggregationStage,
            target_stage: FiatShamirStage::ChallengeStage,
        })
    );
    assert_eq!(
        budget_err,
        Err(
            AbdlopCommitmentError::ChallengeOperatorNormBudgetExhausted {
                max_trials: MAX_CHALLENGE_SAMPLE_TRIALS,
                max_eta: 1,
            }
        )
    );
    assert_eq!(
        deg_err,
        Err(AbdlopCommitmentError::DegreeMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            actual_degree: CyclotomicDegree::Primary256,
        })
    );
    assert_eq!(
        amp_err,
        Err(AbdlopCommitmentError::ChallengeCoefficientOutOfBounds {
            index: 2,
            max_abs_kappa: 2,
            actual_coefficient: 3,
        })
    );
    assert_eq!(
        asym_err,
        Err(AbdlopCommitmentError::ChallengeNotConjugateSymmetric { index: 3 })
    );
    assert_eq!(
        mid_err,
        Err(AbdlopCommitmentError::ChallengeNotConjugateSymmetric { index: 64 })
    );
    assert_eq!(
        op_norm_err,
        Err(AbdlopCommitmentError::ChallengeOperatorNormExceeded { max_eta: 1 })
    );
    assert_eq!(revalidated.challenge, chal_ok.challenge);
} // challenge_stage_and_symmetric_validator_enforce_stage_budget_amplitude_symmetry_and_exact_operator_norm
