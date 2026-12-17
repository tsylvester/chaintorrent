//! `E84` `cSHAKE256-512` QROM Fiat–Shamir, `BS33` `FieldFrame` commitment round-trip, and top-level runner loop
//! for [`super::mock_conformance::run_abdlop_commitment_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitment, AbdlopCommitmentError, AbdlopParameterSet,
    AbdlopRingElement, FiatShamirStage, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::{
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    IAbdlopCommitmentCapability,
};
use super::interface_ops::{
    DecodeCommitmentFrameParams, DecodeCommitmentFramePayload, EncodeCommitmentFrameParams,
    EncodeCommitmentFramePayload,
};
use super::mock::{
    AbdlopParameterSetConstructorParamsOverrides, SeededAbdlopWitnessParams,
    build_abdlop_parameter_set, build_seeded_abdlop_witness_vector,
};
use super::mock_conformance::{
    AbdlopCommitmentConformanceCheck, AbdlopCommitmentConformanceError,
    AbdlopCommitmentConformanceParams, AbdlopCommitmentConformancePayload,
    AbdlopCommitmentConformanceReturn, AbdlopCommitmentConformanceSuccessReturn,
};
use super::mock_conformance_laws::{
    embed_signed_in_ring, op_failed, verify_commit_and_opening_round_trip,
    verify_exact_binary_norm_law, verify_matrix_determinism_law,
    verify_projection_and_trace_garbage_law,
};

fn verify_e84_qrom_fiat_shamir_law<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    let check =
        AbdlopCommitmentConformanceCheck::E84RoundChainedQromFiatShamirAndZeroParallelRepetition;
    let ring = abdlop.modulus_ring();
    let degree = ring.degree();
    let d = degree.degree();

    let parallel_refusal = capability.derive_projection_stage_challenge(
        DeriveProjectionStageChallengeParams {
            execution_count: 2,
            degree,
            projection_rows: abdlop.projection_rows(),
            projected_columns: d,
        },
        DeriveProjectionStageChallengePayload {
            context_tag: b"ct.abdlop.conformance.fs",
            statement_bytes: b"stmt",
            stage_message_bytes: b"msg1",
        },
    );
    if parallel_refusal
        != Err(AbdlopCommitmentError::ParallelRepetitionForbidden {
            requested_executions: 2,
        })
    {
        return Err(AbdlopCommitmentConformanceError::RefusalContractBroken {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
            actual_error: parallel_refusal.err().map(Box::new),
        });
    }

    let s1 = capability
        .derive_projection_stage_challenge(
            DeriveProjectionStageChallengeParams {
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                degree,
                projection_rows: abdlop.projection_rows(),
                projected_columns: d,
            },
            DeriveProjectionStageChallengePayload {
                context_tag: b"ct.abdlop.conformance.fs",
                statement_bytes: b"stmt",
                stage_message_bytes: b"msg1",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    let s2 = capability
        .derive_aggregation_stage_challenge(
            DeriveAggregationStageChallengeParams {
                modulus_ring: ring.clone(),
                garbage_boost_lambda: abdlop.garbage_boost_lambda(),
                evaluation_count: 3,
            },
            DeriveAggregationStageChallengePayload {
                previous_digest: &s1.chaining_digest,
                stage_message_bytes: b"msg2",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    let s3 = capability
        .derive_batching_stage_challenge(
            DeriveBatchingStageChallengeParams {
                modulus_ring: ring.clone(),
                quadratic_count: 2,
            },
            DeriveBatchingStageChallengePayload {
                previous_digest: &s2.chaining_digest,
                stage_message_bytes: b"msg3",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    let s4 = capability
        .derive_challenge_stage_symmetric(
            DeriveChallengeStageSymmetricParams {
                modulus_ring: ring.clone(),
                challenge_kappa: abdlop.challenge_kappa(),
                challenge_eta: abdlop.challenge_eta(),
            },
            DeriveChallengeStageSymmetricPayload {
                previous_digest: &s3.chaining_digest,
                stage_message_bytes: b"msg4",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;

    if s1.chaining_digest.stage != FiatShamirStage::ProjectionStage
        || s2.chaining_digest.stage != FiatShamirStage::AggregationStage
        || s3.chaining_digest.stage != FiatShamirStage::BatchingStage
        || s4.chaining_digest.stage != FiatShamirStage::ChallengeStage
        || s2.aggregation_scalars.len() != abdlop.garbage_boost_lambda()
        || s3.batching_weights.len() != 2
    {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
        });
    }
    Ok(())
}

fn verify_field_frame_and_secret_safety_law<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    commitment: &AbdlopCommitment,
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    let check = AbdlopCommitmentConformanceCheck::CommitmentFieldFrameRoundTripAndSecretSafety;
    let ring = abdlop.modulus_ring();

    let encoded = capability
        .encode_commitment_frame(
            EncodeCommitmentFrameParams {
                abdlop: abdlop.clone(),
            },
            EncodeCommitmentFramePayload { commitment },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .encoded_bytes;
    let decoded = capability
        .decode_commitment_frame(
            DecodeCommitmentFrameParams {
                abdlop: abdlop.clone(),
            },
            DecodeCommitmentFramePayload {
                encoded_bytes: &encoded,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .commitment;
    if &decoded != commitment {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
        });
    }

    let other_regime = match abdlop.regime() {
        AbdlopBindingRegime::CompressingRegimeB => AbdlopBindingRegime::StatisticallyBindingRegimeA,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => AbdlopBindingRegime::CompressingRegimeB,
    };
    let mismatched_abdlop =
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(other_regime),
            modulus_ring: Some(ring.clone()),
            ..Default::default()
        });
    let decode_mismatch = capability.decode_commitment_frame(
        DecodeCommitmentFrameParams {
            abdlop: mismatched_abdlop,
        },
        DecodeCommitmentFramePayload {
            encoded_bytes: &encoded,
        },
    );
    if decode_mismatch != Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding) {
        return Err(AbdlopCommitmentConformanceError::RefusalContractBroken {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
            actual_error: decode_mismatch.err().map(Box::new),
        });
    }
    Ok(())
}

fn verify_one_conformance_case<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    matrix_seed: [u8; 32],
    sampler_seed: &SecretWrapper,
    s1: &[SignedPolynomial],
    message_m: &[AbdlopRingElement],
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    verify_matrix_determinism_law(capability, abdlop, matrix_seed, sample_index)?;
    verify_exact_binary_norm_law(capability, abdlop, s1, sample_index)?;
    verify_e84_qrom_fiat_shamir_law(capability, abdlop, sample_index)?;
    let accepted = verify_commit_and_opening_round_trip(
        capability,
        abdlop,
        matrix_seed,
        sampler_seed,
        s1,
        message_m,
        sample_index,
    )?;
    verify_field_frame_and_secret_safety_law(
        capability,
        abdlop,
        &accepted.commitment,
        sample_index,
    )?;
    verify_projection_and_trace_garbage_law(
        capability,
        abdlop,
        sampler_seed,
        &accepted.masks,
        s1,
        sample_index,
    )?;
    Ok(())
}

pub(super) fn verify_all_conformance_laws<C: IAbdlopCommitmentCapability>(
    capability: &C,
    params: AbdlopCommitmentConformanceParams,
    payload: &AbdlopCommitmentConformancePayload,
) -> AbdlopCommitmentConformanceReturn {
    let mut cases_verified: usize = 0;

    for (idx, reg) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).unwrap_or(0);
        verify_one_conformance_case(
            capability,
            &reg.abdlop,
            reg.matrix_seed,
            &reg.sampler_seed,
            &reg.ajtai_witness_s1,
            &reg.bdlop_message_m,
            sample_index,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let sampler_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(params.seed.to_vec()),
    });

    for abdlop in &payload.parameter_sets {
        let degree = abdlop.modulus_ring().degree();
        for sample_offset in 0..params.sample_count {
            let sample_index = u64::from(sample_offset);
            let s1 = build_seeded_abdlop_witness_vector(SeededAbdlopWitnessParams {
                degree,
                polynomial_count: abdlop.ajtai_cols_m1(),
                max_abs_coeff: 1,
                seed: params.seed,
                sample_index,
            });
            let msg_polys = build_seeded_abdlop_witness_vector(SeededAbdlopWitnessParams {
                degree,
                polynomial_count: abdlop.bdlop_rows_ell().max(1),
                max_abs_coeff: 5,
                seed: params.seed,
                sample_index: sample_index.saturating_add(1_000),
            });
            let message_m: Vec<_> = msg_polys
                .iter()
                .take(abdlop.bdlop_rows_ell())
                .map(|p| embed_signed_in_ring(abdlop.modulus_ring(), p))
                .collect();

            verify_one_conformance_case(
                capability,
                abdlop,
                params.seed,
                &sampler_seed,
                &s1,
                &message_m,
                sample_index,
            )?;
            cases_verified = cases_verified.saturating_add(1);
        }
    }

    Ok(AbdlopCommitmentConformanceSuccessReturn { cases_verified })
}
