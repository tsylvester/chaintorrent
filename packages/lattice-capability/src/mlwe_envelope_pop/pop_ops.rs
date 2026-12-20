//! `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession prover (`prove_short_key_pop`) over `p | q_{pop}`
//! composite CRT and `4`-stage `E84` `cSHAKE256-512` QROM chaining.

use crate::abdlop_commitment::{
    AbdlopCommitmentError, CommitMessagesParams, CommitMessagesPayload, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeOpeningResponseParams, ComputeOpeningResponsePayload,
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload,
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, ExactNormClaim, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, RejectionSamplingMode, SINGLE_PROTOCOL_EXECUTION_COUNT,
    SampleAbdlopMasksParams, SampleAbdlopMasksPayload,
};
use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::descriptors::scrub_signed_poly_vec;
use super::interface::{
    MLWE_T1_POP_CONTEXT_TAG, MlweEnvelopePopEngine, MlweEnvelopePopError, MlweSecurityCategory,
    MlweT1PopProof, MlweT1PopProofConstructorParams, POP_BIMODAL_SIGN_EVALUATION_COUNT,
    POP_EXACT_NORM_EVALUATION_COUNT,
};
use super::interface_keygen_pop_ops::{
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, ProveShortKeyPopParams,
    ProveShortKeyPopPayload, ProveShortKeyPopReturn, ProveShortKeyPopSuccessReturn,
};
use super::keygen_ops::validate_seed_and_context_bounds;
use super::pop_algebra::{
    T1PopWireComponents, crt_add, crt_conjugate, crt_embed_signed, crt_embed_signed_slice, crt_neg,
    crt_slice_to_ntt_vec, crt_sub, encode_signed_poly_vec_i64le, encode_t1_pop_proof_wire,
    pack_crt_elements_slice, pack_rp_polynomials_slice,
};
use super::pop_quadratic::{PopEvalVector, Ro2AggregatedSystem, Ro3BatchingWeights};
pub(super) use super::pop_witness_ops::PopTestCorruptionMode;
use super::pop_witness_ops::sample_trial_bdlop_auxiliaries;

struct ScrubbingSignedVec(Vec<SignedPolynomial>);

impl Drop for ScrubbingSignedVec {
    fn drop(&mut self) {
        scrub_signed_poly_vec(&mut self.0);
    }
}

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    pub(super) fn prove_short_key_pop_with_mode(
        &self,
        params: ProveShortKeyPopParams,
        payload: ProveShortKeyPopPayload<'_>,
        corruption: PopTestCorruptionMode,
    ) -> ProveShortKeyPopReturn {
        let ctx_category = MlweSecurityCategory::try_from_envelope_algebra(
            payload.registration_context.envelope_algebra(),
        )?;
        if ctx_category != params.parameters.security_category() {
            return Err(MlweEnvelopePopError::CategoryMismatch {
                expected_category: params.parameters.security_category(),
                actual_category: ctx_category,
            });
        }
        if payload.public_key.parameters() != &params.parameters
            || payload.secret_key.parameters() != &params.parameters
        {
            return Err(MlweEnvelopePopError::ParameterSetMismatch);
        }
        let seed_len = payload
            .proving_seed
            .form_descriptor()
            .declared_byte_length();
        validate_seed_and_context_bounds(seed_len, payload.transcript_context.len())?;

        let public_matrix = self
            .expand_recipient_public_matrix_impl(
                ExpandRecipientMatrixParams {
                    parameters: params.parameters.clone(),
                },
                ExpandRecipientMatrixPayload {
                    matrix_seed_b: *payload.public_key.matrix_seed_b(),
                },
            )?
            .matrix;

        let mut s1_guard = ScrubbingSignedVec(self.reconstruct_short_witness_w_pop(
            &params.parameters,
            &public_matrix,
            payload.public_key,
            payload.secret_key.s_b_polynomials(),
        )?);

        let pop_abdlop = params.parameters.pop_abdlop().clone();
        let modulus_ring = pop_abdlop.modulus_ring().clone();
        let gadget = self
            .abdlop_commitment
            .decompose_exact_l2_norm_slack(
                DecomposeExactL2NormSlackParams {
                    modulus_ring: modulus_ring.clone(),
                    bound_squared: params.parameters.pop_bound_squared(),
                    projection_l2_bound_squared: pop_abdlop.max_projection_l2_squared(),
                },
                DecomposeExactL2NormSlackPayload {
                    witness_vector: &s1_guard.0,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?
            .gadget;

        s1_guard.0.push(gadget.slack_bits_poly().clone());
        let s1_elements = crt_embed_signed_slice(&self.lattice_ring, &modulus_ring, &s1_guard.0)?;

        let nu_env = params.parameters.nu_env();
        let slack_idx = nu_env.saturating_mul(2);
        let norm_claim = ExactNormClaim {
            witness_elements: s1_elements[..slack_idx].to_vec(),
            power_weights_element: gadget.power_weights_element().clone(),
            slack_bits_element: s1_elements[slack_idx].clone(),
            bound_squared: params.parameters.pop_bound_squared(),
        };
        self.abdlop_commitment
            .evaluate_exact_norm_residuals(
                EvaluateExactNormResidualsParams {
                    modulus_ring: modulus_ring.clone(),
                    projection_l2_bound_squared: pop_abdlop.max_projection_l2_squared(),
                },
                EvaluateExactNormResidualsPayload {
                    claims: std::slice::from_ref(&norm_claim),
                    binary_elements: std::slice::from_ref(&s1_elements[slack_idx]),
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let abdlop_matrix = self
            .abdlop_commitment
            .expand_public_matrix(
                ExpandPublicMatrixParams {
                    abdlop: pop_abdlop.clone(),
                    matrix_seed: *payload.public_key.matrix_seed_b(),
                },
                ExpandPublicMatrixPayload {
                    domain_tag: MLWE_T1_POP_CONTEXT_TAG,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?
            .matrix;

        let mut s1_conj_elements = Vec::with_capacity(s1_elements.len());
        for el in &s1_elements {
            s1_conj_elements.push(crt_conjugate(&self.lattice_ring, &modulus_ring, el)?);
        }
        let s1_ntt = crt_slice_to_ntt_vec(&self.lattice_ring, &modulus_ring, &s1_elements)?;
        let s1_conj_ntt =
            crt_slice_to_ntt_vec(&self.lattice_ring, &modulus_ring, &s1_conj_elements)?;

        let statement_bytes = payload
            .registration_context
            .transcript_statement_bytes(payload.public_key);
        let max_trials = params.parameters.max_pop_rejection_trials();
        let proj_rows = pop_abdlop.projection_rows();
        let proj_len = proj_rows.checked_div(RING_DEGREE_PRIMARY).unwrap_or(1);
        let projected_columns = pop_abdlop
            .ajtai_cols_m1()
            .saturating_mul(RING_DEGREE_PRIMARY);
        let evaluation_count = proj_rows
            .saturating_add(POP_BIMODAL_SIGN_EVALUATION_COUNT)
            .saturating_add(POP_EXACT_NORM_EVALUATION_COUNT);
        let half_lambda = pop_abdlop
            .garbage_boost_lambda()
            .checked_div(2)
            .unwrap_or(1);
        let quadratic_count = half_lambda.saturating_add(1);
        let head_len = pop_abdlop
            .randomness_cols_m2()
            .saturating_sub(pop_abdlop.ajtai_rows_n());

        for trial_idx in 0..max_trials {
            let trial_u64 = u64::try_from(trial_idx).unwrap_or(0);
            let masks = self
                .abdlop_commitment
                .sample_abdlop_randomness_and_masks(
                    SampleAbdlopMasksParams {
                        abdlop: pop_abdlop.clone(),
                        stream_counter: trial_u64,
                    },
                    SampleAbdlopMasksPayload {
                        seed: payload.proving_seed,
                        domain_tag: MLWE_T1_POP_CONTEXT_TAG,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?
                .masks;

            let aux = sample_trial_bdlop_auxiliaries(
                &params.parameters,
                payload.proving_seed.expose_secret_bytes(),
                payload.transcript_context,
                &statement_bytes,
                trial_u64,
            )?;

            let mut b_coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
            b_coeffs[0] = i64::from(aux.bimodal_sign);
            let b_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree: CyclotomicDegree::Primary256,
                coefficients: b_coeffs,
            })
            .map_err(MlweEnvelopePopError::LatticeRing)?;
            let b_element = crt_embed_signed(&self.lattice_ring, &modulus_ring, &b_poly)?;
            drop(b_poly);
            let ye_elements =
                crt_embed_signed_slice(&self.lattice_ring, &modulus_ring, masks.ye())?;

            let mut message_m = Vec::with_capacity(pop_abdlop.bdlop_rows_ell());
            message_m.extend_from_slice(&ye_elements);
            message_m.push(b_element.clone());
            message_m.extend_from_slice(&aux.garbage_masks);
            message_m.push(aux.q1_mask.clone());

            let committed = self
                .abdlop_commitment
                .commit_messages(
                    CommitMessagesParams {
                        abdlop: pop_abdlop.clone(),
                    },
                    CommitMessagesPayload {
                        matrix: &abdlop_matrix,
                        ajtai_witness_s1: &s1_guard.0,
                        bdlop_message_m: &message_m,
                        randomness_s2: masks.s2(),
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

            let stage1_msg = self
                .abdlop_commitment
                .encode_commitment_frame(
                    EncodeCommitmentFrameParams {
                        abdlop: pop_abdlop.clone(),
                    },
                    EncodeCommitmentFramePayload {
                        commitment: &committed.commitment,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?
                .encoded_bytes;

            let stage1 = self
                .abdlop_commitment
                .derive_projection_stage_challenge(
                    DeriveProjectionStageChallengeParams {
                        execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                        degree: CyclotomicDegree::Primary256,
                        projection_rows: proj_rows,
                        projected_columns,
                    },
                    DeriveProjectionStageChallengePayload {
                        context_tag: MLWE_T1_POP_CONTEXT_TAG,
                        statement_bytes: &statement_bytes,
                        stage_message_bytes: &stage1_msg,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

            let projected_response = match self.abdlop_commitment.project_approximate_range(
                ProjectApproximateRangeParams {
                    degree: CyclotomicDegree::Primary256,
                    projection_rows: proj_rows,
                    bimodal_sign: aux.bimodal_sign,
                    width: pop_abdlop.stdev_projection(),
                    max_projection_l2_squared: pop_abdlop.max_projection_l2_squared(),
                    stream_counter: trial_u64,
                },
                ProjectApproximateRangePayload {
                    seed: payload.proving_seed,
                    domain_tag: MLWE_T1_POP_CONTEXT_TAG,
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
                Err(err) => return Err(MlweEnvelopePopError::AbdlopCommitment(err)),
            };

            let mut stage2_msg = Vec::with_capacity(proj_len.saturating_mul(2_048));
            encode_signed_poly_vec_i64le(&projected_response, &mut stage2_msg);

            let stage2 = self
                .abdlop_commitment
                .derive_aggregation_stage_challenge(
                    DeriveAggregationStageChallengeParams {
                        modulus_ring: modulus_ring.clone(),
                        garbage_boost_lambda: pop_abdlop.garbage_boost_lambda(),
                        evaluation_count,
                    },
                    DeriveAggregationStageChallengePayload {
                        previous_digest: &stage1.chaining_digest,
                        stage_message_bytes: &stage2_msg,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

            let ro2_system = Ro2AggregatedSystem::build(
                &self.lattice_ring,
                &params.parameters,
                &stage1.projection_matrix,
                &projected_response,
                &stage2.aggregation_scalars,
            )?;
            let s_eval = PopEvalVector::from_precomputed_v1(
                &self.lattice_ring,
                &modulus_ring,
                s1_ntt.clone(),
                s1_conj_ntt.clone(),
                &ye_elements,
                &b_element,
                aux.garbage_masks.clone(),
            )?;
            let aggregated_pairs =
                ro2_system.evaluate_prover_ro2_pairs(&self.lattice_ring, &s_eval)?;

            let packed_evaluations = self
                .abdlop_commitment
                .pack_trace_garbage_evaluations(
                    PackTraceGarbageEvaluationsParams {
                        modulus_ring: modulus_ring.clone(),
                        garbage_boost_lambda: pop_abdlop.garbage_boost_lambda(),
                    },
                    PackTraceGarbageEvaluationsPayload {
                        garbage_masks: &aux.garbage_masks,
                        aggregated_pairs: &aggregated_pairs,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?
                .packed_evaluations;

            let mut stage3_msg = Vec::with_capacity(half_lambda.saturating_mul(2_304));
            pack_crt_elements_slice(
                &self.lattice_ring,
                &modulus_ring,
                &packed_evaluations,
                &mut stage3_msg,
            )?;

            let stage3 = self
                .abdlop_commitment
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
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

            let masked_round = self
                .abdlop_commitment
                .compute_masked_commitment_round(
                    ComputeMaskedRoundParams {
                        abdlop: pop_abdlop.clone(),
                    },
                    ComputeMaskedRoundPayload {
                        matrix: &abdlop_matrix,
                        mask_y1: masks.y1(),
                        mask_y2: masks.y2(),
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?
                .masked_round;

            let y1_elements =
                crt_embed_signed_slice(&self.lattice_ring, &modulus_ring, masks.y1())?;
            let y21_elements =
                crt_embed_signed_slice(&self.lattice_ring, &modulus_ring, &masks.y2()[..head_len])?;

            let b1_y21_rows =
                self.compute_b1_times_vec(&abdlop_matrix, &modulus_ring, &y21_elements)?;
            let mut neg_b1_y21 = Vec::with_capacity(b1_y21_rows.len());
            for row_el in &b1_y21_rows {
                neg_b1_y21.push(crt_neg(&self.lattice_ring, &modulus_ring, row_el)?);
            }

            let y_ye = neg_b1_y21[..proj_len].to_vec();
            let y_b = neg_b1_y21[proj_len].clone();
            let g_start = proj_len.saturating_add(1);
            let y_g = neg_b1_y21[g_start..g_start.saturating_add(half_lambda)].to_vec();
            let b1_quad_y21 = b1_y21_rows[pop_abdlop.bdlop_rows_ell().saturating_sub(1)].clone();

            let batching_weights_ntt = Ro3BatchingWeights::from_elements(
                &self.lattice_ring,
                &modulus_ring,
                &stage3.batching_weights,
            )?;
            let y_eval = PopEvalVector::from_unconjugated(
                &self.lattice_ring,
                &modulus_ring,
                &y1_elements,
                &y_ye,
                &y_b,
                y_g,
            )?;
            let g0 = ro2_system.eval_ro3_batched_deg2(
                &self.lattice_ring,
                &batching_weights_ntt,
                &y_eval,
                &y_eval,
            )?;
            let f2_sy = ro2_system.eval_ro3_batched_deg2(
                &self.lattice_ring,
                &batching_weights_ntt,
                &s_eval,
                &y_eval,
            )?;
            let f2_ys = ro2_system.eval_ro3_batched_deg2(
                &self.lattice_ring,
                &batching_weights_ntt,
                &y_eval,
                &s_eval,
            )?;
            let f1_y = ro2_system.eval_ro3_batched_deg1(
                &self.lattice_ring,
                &batching_weights_ntt,
                &y_eval,
            )?;
            let g1_part = crt_add(&self.lattice_ring, &modulus_ring, &f2_sy, &f2_ys)?;
            let g1 = crt_add(&self.lattice_ring, &modulus_ring, &g1_part, &f1_y)?;

            let d1_element = crt_sub(&self.lattice_ring, &modulus_ring, &g1, &aux.q1_mask)?;
            let v_quad_raw = crt_add(&self.lattice_ring, &modulus_ring, &g0, &b1_quad_y21)?;
            let u_mask_raw = self.compute_bt_s_plus_e_mod_p(
                &public_matrix,
                &masks.y1()[..nu_env],
                &masks.y1()[nu_env..slack_idx],
            )?;
            let stage4_masked = self.apply_test_corruption(
                &params.parameters,
                &modulus_ring,
                v_quad_raw,
                u_mask_raw,
                corruption,
            )?;

            let mut stage4_msg = Vec::with_capacity(16_384);
            pack_crt_elements_slice(
                &self.lattice_ring,
                &modulus_ring,
                masked_round.w_high_or_full(),
                &mut stage4_msg,
            )?;
            pack_crt_elements_slice(
                &self.lattice_ring,
                &modulus_ring,
                std::slice::from_ref(&d1_element),
                &mut stage4_msg,
            )?;
            pack_crt_elements_slice(
                &self.lattice_ring,
                &modulus_ring,
                std::slice::from_ref(&stage4_masked.v_quad_element),
                &mut stage4_msg,
            )?;
            pack_rp_polynomials_slice(
                &self.lattice_ring,
                params.parameters.payload_ring(),
                &stage4_masked.u_mask_polynomials,
                &mut stage4_msg,
            )?;

            let stage4 = self
                .abdlop_commitment
                .derive_challenge_stage_symmetric(
                    DeriveChallengeStageSymmetricParams {
                        modulus_ring: modulus_ring.clone(),
                        challenge_kappa: pop_abdlop.challenge_kappa(),
                        challenge_eta: pop_abdlop.challenge_eta(),
                    },
                    DeriveChallengeStageSymmetricPayload {
                        previous_digest: &stage3.chaining_digest,
                        stage_message_bytes: &stage4_msg,
                    },
                )
                .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

            let opening_response = match self.abdlop_commitment.compute_opening_response(
                ComputeOpeningResponseParams {
                    abdlop: pop_abdlop.clone(),
                    s2_rejection_mode: RejectionSamplingMode::StandardRej1,
                    stream_counter: trial_u64,
                },
                ComputeOpeningResponsePayload {
                    seed: payload.proving_seed,
                    domain_tag: MLWE_T1_POP_CONTEXT_TAG,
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
                Err(err) => return Err(MlweEnvelopePopError::AbdlopCommitment(err)),
            };

            let w_high_or_full = masked_round.w_high_or_full().to_vec();
            let challenge_polynomial = stage4.challenge.polynomial().clone();
            let t1_pop_proof_bytes = encode_t1_pop_proof_wire(
                &self.lattice_ring,
                &self.abdlop_commitment,
                &T1PopWireComponents {
                    parameters: &params.parameters,
                    commitment: &committed.commitment,
                    projected_response: &projected_response,
                    packed_evaluations: &packed_evaluations,
                    w_high_or_full: &w_high_or_full,
                    d1_element: &d1_element,
                    v_quad_element: &stage4_masked.v_quad_element,
                    u_mask_polynomials: &stage4_masked.u_mask_polynomials,
                    challenge_polynomial: &challenge_polynomial,
                    opening_response: &opening_response,
                },
            )?;

            drop(s1_guard);
            let pop_proof = MlweT1PopProof::try_new(MlweT1PopProofConstructorParams {
                parameters: params.parameters,
                commitment: committed.commitment,
                projected_response,
                packed_evaluations,
                w_high_or_full,
                d1_element,
                v_quad_element: stage4_masked.v_quad_element,
                u_mask_polynomials: stage4_masked.u_mask_polynomials,
                challenge_polynomial,
                opening_response,
                t1_pop_proof_bytes,
            })?;

            return Ok(ProveShortKeyPopSuccessReturn {
                pop_proof,
                final_chaining_digest: stage4.chaining_digest,
            });
        }

        Err(MlweEnvelopePopError::PopRejectionBudgetExhausted { max_trials })
    }

    /// Proves a `0x09` `ctMlwePopVerify` `T1` short-key proof of possession.
    pub(super) fn prove_short_key_pop_impl(
        &self,
        params: ProveShortKeyPopParams,
        payload: ProveShortKeyPopPayload<'_>,
    ) -> ProveShortKeyPopReturn {
        self.prove_short_key_pop_with_mode(params, payload, PopTestCorruptionMode::None)
    }
}
