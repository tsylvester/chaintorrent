//! `1`-step unchained `4`-round `E84` `cSHAKE256-512` QROM Fiat–Shamir prover (`prove_unchained_delivery`) across
//! `CompressingRegimeB`, `StatisticallyBindingRegimeA`, `ErasedRzLinear`, `PlantedBezoutOrthogonal`, and `Alternative D`.

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentError, CommitMessagesParams, CommitMessagesPayload,
    ComputeMaskedRoundParams, ComputeMaskedRoundPayload, ComputeOpeningResponseParams,
    ComputeOpeningResponsePayload, DeriveAggregationStageChallengeParams,
    DeriveAggregationStageChallengePayload, DeriveBatchingStageChallengeParams,
    DeriveBatchingStageChallengePayload, DeriveChallengeStageSymmetricParams,
    DeriveChallengeStageSymmetricPayload, DeriveProjectionStageChallengeParams,
    DeriveProjectionStageChallengePayload, EncodeCommitmentFrameParams,
    EncodeCommitmentFramePayload, IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, RejectionSamplingMode, SINGLE_PROTOCOL_EXECUTION_COUNT,
    SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
};
use crate::discrete_gaussian::{
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::crt_algebra::{crt_add, crt_embed_signed, crt_neg, crt_sub};
use super::interface::{
    BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT, LNP22_VE_PROVING_MASKS_DOMAIN_TAG,
    LNP22_VE_QROM_CONTEXT_TAG, LNP22_VE_REJECTION_DOMAIN_TAG, Lnp22VeProverError,
};
use super::interface_containers::{
    Lnp22VeProofTranscript, Lnp22VeProofTranscriptConstructorParams,
};
use super::interface_ops::{
    ProveUnchainedDeliveryParams, ProveUnchainedDeliveryPayload, ProveUnchainedDeliveryReturn,
    ProveUnchainedDeliverySuccessReturn,
};
use super::prove_mask_ops::{
    BuiltAjtaiWitness, append_rp_linear_masks_u64le, build_ajtai_witness_and_verify_exact_claims,
    encode_signed_polys_i64le, evaluate_b1_times_y21, frame_statement_and_context,
    sample_trial_bdlop_auxiliaries,
};
use super::quadratic_ops::{Lnp22EvalVector, Lnp22Ro2AggregatedSystem};
use super::transcript_container::pack_crt_elements_u64le;
use super::wire_ops::{UnpackedTranscriptComponents, serialize_unpacked_transcript};
use super::witness_ops::{
    evaluate_and_verify_active_claim_vectors, verify_envelope_ciphertext_reproduction,
};

/// Proves a `1`-step unchained or `Alternative D` `LNP22` delivery statement in `4` `E84` QROM rounds.
pub(super) fn prove_unchained_delivery_impl<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    params: ProveUnchainedDeliveryParams,
    payload: ProveUnchainedDeliveryPayload<'_>,
) -> ProveUnchainedDeliveryReturn
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    if params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT {
        return Err(Lnp22VeProverError::ParallelRepetitionForbidden {
            requested_executions: params.execution_count,
        });
    }
    if payload.public_parameters.parameter_set() != &params.parameters
        || payload.prepared_statement.parameter_set() != &params.parameters
        || payload.witness.parameter_set() != &params.parameters
    {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    if payload.prepared_statement.parameter_set_digest()
        != payload.public_parameters.parameter_set_digest()
    {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }
    let expected_origin = payload.prepared_statement.purpose().witness_origin();
    if payload.witness.witness_origin() != expected_origin {
        return Err(Lnp22VeProverError::WitnessOriginMismatch {
            expected_origin,
            actual_origin: payload.witness.witness_origin(),
        });
    }

    let declared_seed_len = payload
        .proving_seed
        .form_descriptor()
        .declared_byte_length();
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&declared_seed_len) {
        return Err(Lnp22VeProverError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length: declared_seed_len,
        });
    }
    if payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
        return Err(Lnp22VeProverError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length: payload.transcript_context.len(),
        });
    }

    let active_claims_raw = evaluate_and_verify_active_claim_vectors(
        ring_cap,
        payload.public_parameters,
        payload.witness,
    )?;
    verify_envelope_ciphertext_reproduction(ring_cap, payload.prepared_statement, payload.witness)?;

    let abdlop = params.parameters.abdlop().clone();
    let modulus_ring = abdlop.modulus_ring().clone();
    let proj_l2_bound_sq = abdlop.max_projection_l2_squared();
    let BuiltAjtaiWitness {
        s1_guard,
        s1_elements,
        claim_count,
    } = build_ajtai_witness_and_verify_exact_claims(
        ring_cap,
        abdlop_cap,
        &params.parameters,
        payload.witness,
        active_claims_raw,
    )?;

    let framed_statement = frame_statement_and_context(
        payload.prepared_statement.transcript_statement_bytes(),
        payload.transcript_context,
    )?;
    let max_trials = params.parameters.max_rejection_trials();
    let proj_rows = abdlop.projection_rows();
    let proj_len = proj_rows
        .checked_div(RING_DEGREE_PRIMARY)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let projected_columns = abdlop.ajtai_cols_m1().saturating_mul(RING_DEGREE_PRIMARY);
    let evaluation_count = proj_rows
        .saturating_add(BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT)
        .saturating_add(1)
        .saturating_add(claim_count);
    let half_lambda = abdlop
        .garbage_boost_lambda()
        .checked_div(2)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let quadratic_count = half_lambda.saturating_add(1);
    let head_len = abdlop
        .randomness_cols_m2()
        .saturating_sub(abdlop.ajtai_rows_n());
    let abdlop_matrix = payload.public_parameters.abdlop_matrix();

    for trial_idx in 0..max_trials {
        let trial_u64 =
            u64::try_from(trial_idx).map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let masks = abdlop_cap
            .sample_abdlop_randomness_and_masks(
                SampleAbdlopMasksParams {
                    abdlop: abdlop.clone(),
                    stream_counter: trial_u64,
                },
                SampleAbdlopMasksPayload {
                    seed: payload.proving_seed,
                    domain_tag: LNP22_VE_PROVING_MASKS_DOMAIN_TAG,
                    transcript_context: payload.transcript_context,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?
            .masks;

        let aux = sample_trial_bdlop_auxiliaries(
            &params.parameters,
            payload.proving_seed.expose_secret_bytes(),
            payload.transcript_context,
            &framed_statement,
            trial_u64,
        )?;

        let mut b_coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
        b_coeffs[0] = i64::from(aux.bimodal_bit);
        let mut b_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Primary256,
            coefficients: b_coeffs,
        })
        .map_err(Lnp22VeProverError::LatticeRing)?;
        let b_element = crt_embed_signed(ring_cap, &modulus_ring, &b_poly)?;
        super::secret_containers::scrub_signed_polynomial(&mut b_poly);

        let mut ye_elements = Vec::with_capacity(proj_len);
        for ye_poly in masks.ye() {
            ye_elements.push(crt_embed_signed(ring_cap, &modulus_ring, ye_poly)?);
        }

        let mut message_m = Vec::with_capacity(abdlop.bdlop_rows_ell());
        message_m.extend_from_slice(&ye_elements);
        message_m.push(b_element.clone());
        message_m.extend_from_slice(&aux.garbage_masks);
        message_m.push(aux.q1_mask.clone());

        let committed = abdlop_cap
            .commit_messages(
                CommitMessagesParams {
                    abdlop: abdlop.clone(),
                },
                CommitMessagesPayload {
                    matrix: abdlop_matrix,
                    ajtai_witness_s1: &s1_guard.0,
                    bdlop_message_m: &message_m,
                    randomness_s2: masks.s2(),
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let stage1_msg = abdlop_cap
            .encode_commitment_frame(
                EncodeCommitmentFrameParams {
                    abdlop: abdlop.clone(),
                },
                EncodeCommitmentFramePayload {
                    commitment: &committed.commitment,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?
            .encoded_bytes;

        let stage1 = abdlop_cap
            .derive_projection_stage_challenge(
                DeriveProjectionStageChallengeParams {
                    execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                    degree: CyclotomicDegree::Primary256,
                    projection_rows: proj_rows,
                    projected_columns,
                },
                DeriveProjectionStageChallengePayload {
                    context_tag: LNP22_VE_QROM_CONTEXT_TAG,
                    statement_bytes: &framed_statement,
                    stage_message_bytes: &stage1_msg,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let projected_response = match abdlop_cap.project_approximate_range(
            ProjectApproximateRangeParams {
                degree: CyclotomicDegree::Primary256,
                projection_rows: proj_rows,
                bimodal_sign: aux.bimodal_sign,
                width: abdlop.stdev_projection(),
                max_projection_l2_squared: proj_l2_bound_sq,
                stream_counter: trial_u64,
            },
            ProjectApproximateRangePayload {
                seed: payload.proving_seed,
                domain_tag: LNP22_VE_REJECTION_DOMAIN_TAG,
                projection_matrix: &stage1.projection_matrix,
                witness_vector: &s1_guard.0,
                mask_ye: masks.ye(),
            },
        ) {
            Ok(ok) => ok.projected_response,
            Err(
                AbdlopCommitmentError::RejectionSampleAborted { .. }
                | AbdlopCommitmentError::ProjectionNormExceeded { .. },
            ) => continue,
            Err(err) => return Err(Lnp22VeProverError::AbdlopCommitment(err)),
        };

        let mut stage2_msg = Vec::with_capacity(proj_len.saturating_mul(2_048));
        encode_signed_polys_i64le(&projected_response, &mut stage2_msg);

        let stage2 = abdlop_cap
            .derive_aggregation_stage_challenge(
                DeriveAggregationStageChallengeParams {
                    modulus_ring: modulus_ring.clone(),
                    garbage_boost_lambda: abdlop.garbage_boost_lambda(),
                    evaluation_count,
                },
                DeriveAggregationStageChallengePayload {
                    previous_digest: &stage1.chaining_digest,
                    stage_message_bytes: &stage2_msg,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let ro2_system = Lnp22Ro2AggregatedSystem::build(
            ring_cap,
            payload.public_parameters,
            &stage1.projection_matrix,
            &projected_response,
            &stage2.aggregation_scalars,
        )?;
        let s_eval = Lnp22EvalVector::from_unconjugated(
            ring_cap,
            &modulus_ring,
            s1_elements.clone(),
            ye_elements,
            b_element,
            aux.garbage_masks.clone(),
        )?;
        let s_terms = ro2_system.precompute_eval_terms(ring_cap, &s_eval)?;
        let aggregated_pairs = ro2_system.evaluate_prover_ro2_pairs(ring_cap, &s_eval, &s_terms)?;

        let trace_garbage_evaluations = abdlop_cap
            .pack_trace_garbage_evaluations(
                PackTraceGarbageEvaluationsParams {
                    modulus_ring: modulus_ring.clone(),
                    garbage_boost_lambda: abdlop.garbage_boost_lambda(),
                },
                PackTraceGarbageEvaluationsPayload {
                    garbage_masks: &aux.garbage_masks,
                    aggregated_pairs: &aggregated_pairs,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?
            .packed_evaluations;

        let mut stage3_msg = Vec::with_capacity(half_lambda.saturating_mul(4_096));
        pack_crt_elements_u64le(
            ring_cap,
            &modulus_ring,
            &trace_garbage_evaluations,
            &mut stage3_msg,
        )?;

        let stage3 = abdlop_cap
            .derive_batching_stage_challenge(
                DeriveBatchingStageChallengeParams {
                    modulus_ring: modulus_ring.clone(),
                    quadratic_count,
                },
                DeriveBatchingStageChallengePayload {
                    previous_digest: &stage2.chaining_digest,
                    stage_message_bytes: &stage3_msg,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let masked_round = abdlop_cap
            .compute_masked_commitment_round(
                ComputeMaskedRoundParams {
                    abdlop: abdlop.clone(),
                },
                ComputeMaskedRoundPayload {
                    matrix: abdlop_matrix,
                    mask_y1: masks.y1(),
                    mask_y2: masks.y2(),
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?
            .masked_round;

        let mut y1_elements = Vec::with_capacity(masks.y1().len());
        for y1_poly in masks.y1() {
            y1_elements.push(crt_embed_signed(ring_cap, &modulus_ring, y1_poly)?);
        }
        let y2_head = masks
            .y2()
            .get(..head_len)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let b1_y21_rows = evaluate_b1_times_y21(ring_cap, abdlop_matrix, &modulus_ring, y2_head)?;
        let mut neg_b1_y21 = Vec::with_capacity(b1_y21_rows.len());
        for row_el in &b1_y21_rows {
            neg_b1_y21.push(crt_neg(ring_cap, &modulus_ring, row_el)?);
        }

        let y_ye = neg_b1_y21
            .get(..proj_len)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?
            .to_vec();
        let y_b = neg_b1_y21
            .get(proj_len)
            .cloned()
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let g_start = proj_len.saturating_add(1);
        let y_g = neg_b1_y21
            .get(g_start..g_start.saturating_add(half_lambda))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?
            .to_vec();
        let b1_quad_y21 = b1_y21_rows
            .get(abdlop.bdlop_rows_ell().saturating_sub(1))
            .cloned()
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

        let y_eval = Lnp22EvalVector::from_unconjugated(
            ring_cap,
            &modulus_ring,
            y1_elements,
            y_ye,
            y_b,
            y_g,
        )?;
        let y_terms = ro2_system.precompute_eval_terms(ring_cap, &y_eval)?;
        let g0 = ro2_system.eval_ro3_batched_deg2(
            ring_cap,
            &stage3.batching_weights,
            &y_eval,
            &y_terms,
            &y_eval,
            &y_terms,
        )?;
        let g1_part = ro2_system.eval_ro3_batched_deg2_cross_sum(
            ring_cap,
            &stage3.batching_weights,
            &s_eval,
            &s_terms,
            &y_eval,
            &y_terms,
        )?;
        let f1_y = ro2_system.eval_ro3_batched_deg1(
            ring_cap,
            &stage3.batching_weights,
            &y_eval,
            &y_terms,
        )?;
        let g1 = crt_add(ring_cap, &modulus_ring, &g1_part, &f1_y)?;

        let d1_element = crt_sub(ring_cap, &modulus_ring, &g1, &aux.q1_mask)?;
        let v_quad_element = crt_add(ring_cap, &modulus_ring, &g0, &b1_quad_y21)?;

        let mut stage4_msg = Vec::with_capacity(32_768);
        pack_crt_elements_u64le(
            ring_cap,
            &modulus_ring,
            masked_round.w_high_or_full(),
            &mut stage4_msg,
        )?;
        pack_crt_elements_u64le(
            ring_cap,
            &modulus_ring,
            std::slice::from_ref(&d1_element),
            &mut stage4_msg,
        )?;
        pack_crt_elements_u64le(
            ring_cap,
            &modulus_ring,
            std::slice::from_ref(&v_quad_element),
            &mut stage4_msg,
        )?;
        append_rp_linear_masks_u64le(
            ring_cap,
            payload.public_parameters,
            payload.prepared_statement,
            masks.y1(),
            &mut stage4_msg,
        )?;

        let stage4 = abdlop_cap
            .derive_challenge_stage_symmetric(
                DeriveChallengeStageSymmetricParams {
                    modulus_ring: modulus_ring.clone(),
                    challenge_kappa: abdlop.challenge_kappa(),
                    challenge_eta: abdlop.challenge_eta(),
                },
                DeriveChallengeStageSymmetricPayload {
                    previous_digest: &stage3.chaining_digest,
                    stage_message_bytes: &stage4_msg,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let opening_response = match abdlop_cap.compute_opening_response(
            ComputeOpeningResponseParams {
                abdlop: abdlop.clone(),
                s2_rejection_mode: RejectionSamplingMode::StandardRej1,
                stream_counter: trial_u64,
            },
            ComputeOpeningResponsePayload {
                seed: payload.proving_seed,
                domain_tag: LNP22_VE_REJECTION_DOMAIN_TAG,
                opening: &committed.opening,
                masked_round: &masked_round,
                mask_y1: masks.y1(),
                mask_y2: masks.y2(),
                challenge: &stage4.challenge,
            },
        ) {
            Ok(ok) => ok.response,
            Err(
                AbdlopCommitmentError::RejectionSampleAborted { .. }
                | AbdlopCommitmentError::OpeningNormExceeded { .. },
            ) => continue,
            Err(err) => return Err(Lnp22VeProverError::AbdlopCommitment(err)),
        };

        let w_high_in_regime_b = match abdlop.regime() {
            AbdlopBindingRegime::CompressingRegimeB => Some(masked_round.w_high_or_full().to_vec()),
            AbdlopBindingRegime::StatisticallyBindingRegimeA => None,
        };
        let commitment_and_opening_bytes = serialize_unpacked_transcript(
            ring_cap,
            abdlop_cap,
            &params.parameters,
            UnpackedTranscriptComponents {
                commitment: &committed.commitment,
                projected_response: &projected_response,
                trace_garbage_evaluations: &trace_garbage_evaluations,
                quadratic_mask_difference: &d1_element,
                w_high_in_regime_b: w_high_in_regime_b.as_deref(),
                opening_response: &opening_response,
                challenge: &stage4.challenge,
            },
        )?;

        let round_challenge_digests = [
            stage1.chaining_digest,
            stage2.chaining_digest,
            stage3.chaining_digest,
            stage4.chaining_digest,
        ];
        let transcript =
            Lnp22VeProofTranscript::try_new(Lnp22VeProofTranscriptConstructorParams {
                parameter_set: params.parameters,
                verifier_form: payload.prepared_statement.verifier_form(),
                purpose: payload.prepared_statement.purpose(),
                round_challenge_digests,
                commitment: committed.commitment,
                projected_response,
                trace_garbage_evaluations,
                quadratic_mask_difference: d1_element,
                w_high_in_regime_b,
                opening_response,
                challenge: stage4.challenge,
                commitment_and_opening_bytes,
            })?;
        let proof_view = transcript.to_proof_view();
        return Ok(ProveUnchainedDeliverySuccessReturn {
            transcript,
            proof_view,
        });
    }

    Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials })
}
