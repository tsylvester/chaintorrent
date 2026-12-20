//! `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession verifier (`verify_short_key_pop`) over `4`-stage
//! `E84` `cSHAKE256-512` QROM challenge replay, `ABDLOP` opening, `RO3` quadratic norm, and `R_p` linear key checks.

use crate::abdlop_commitment::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload,
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    ExpandPublicMatrixParams, ExpandPublicMatrixPayload, IAbdlopCommitmentCapability,
    SINGLE_PROTOCOL_EXECUTION_COUNT, ValidateSymmetricChallengeParams,
    ValidateSymmetricChallengePayload, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyOpeningRelationParams, VerifyOpeningRelationPayload,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
};
use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    NttForwardParams, NttForwardPayload, NttInnerProductParams, NttInnerProductPayload,
    NttInverseParams, NttInversePayload, RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload,
};

use super::interface::{
    MLWE_T1_POP_CONTEXT_TAG, MlweEnvelopePopEngine, MlweEnvelopePopError, MlweSecurityCategory,
    POP_BIMODAL_SIGN_EVALUATION_COUNT, POP_EXACT_NORM_EVALUATION_COUNT,
};
use super::interface_keygen_pop_ops::{
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload, VerifyShortKeyPopReturn, VerifyShortKeyPopSuccessReturn,
};
use super::pop_algebra::{
    crt_add, crt_embed_signed, crt_ntt_mul_element, crt_ntt_mul_ntt, crt_sub, crt_to_ntt,
    decode_t1_pop_proof_wire,
};
use super::pop_quadratic::{PopEvalVector, Ro2AggregatedSystem, Ro3BatchingWeights};

impl<R, G, A> MlweEnvelopePopEngine<R, G, A>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Verifies a `0x09` `ctMlwePopVerify` `T1` short-key proof of possession.
    pub(super) fn verify_short_key_pop_impl(
        &self,
        params: VerifyShortKeyPopParams,
        payload: VerifyShortKeyPopPayload<'_>,
    ) -> VerifyShortKeyPopReturn {
        let ctx_category = MlweSecurityCategory::try_from_envelope_algebra(
            payload.registration_context.envelope_algebra(),
        )?;
        if ctx_category != params.parameters.security_category() {
            return Err(MlweEnvelopePopError::CategoryMismatch {
                expected_category: params.parameters.security_category(),
                actual_category: ctx_category,
            });
        }
        if payload.public_key.parameters() != &params.parameters {
            return Err(MlweEnvelopePopError::ParameterSetMismatch);
        }

        let decoded = decode_t1_pop_proof_wire(
            &self.lattice_ring,
            &self.abdlop_commitment,
            &params.parameters,
            payload.t1_pop_proof_bytes,
        )?;

        let pop_abdlop = params.parameters.pop_abdlop().clone();
        let modulus_ring = pop_abdlop.modulus_ring().clone();

        let validated_challenge = self
            .abdlop_commitment
            .validate_symmetric_challenge(
                ValidateSymmetricChallengeParams {
                    modulus_ring: modulus_ring.clone(),
                    challenge_kappa: pop_abdlop.challenge_kappa(),
                    challenge_eta: pop_abdlop.challenge_eta(),
                },
                ValidateSymmetricChallengePayload {
                    candidate: &decoded.challenge_polynomial,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?
            .challenge;

        let statement_bytes = payload
            .registration_context
            .transcript_statement_bytes(payload.public_key);
        let proj_rows = pop_abdlop.projection_rows();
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
                    stage_message_bytes: &decoded.stage1_msg,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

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
                    stage_message_bytes: &decoded.stage2_msg,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let stage3 = self
            .abdlop_commitment
            .derive_batching_stage_challenge(
                DeriveBatchingStageChallengeParams {
                    modulus_ring: modulus_ring.clone(),
                    quadratic_count,
                },
                DeriveBatchingStageChallengePayload {
                    previous_digest: &stage2.chaining_digest,
                    stage_message_bytes: &decoded.stage3_msg,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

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
                    stage_message_bytes: &decoded.stage4_msg,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        if stage4.challenge.polynomial() != validated_challenge.polynomial() {
            return Err(MlweEnvelopePopError::PopChallengeMismatch);
        }

        self.abdlop_commitment
            .verify_approximate_range_bound(
                VerifyApproximateRangeBoundParams {
                    degree: CyclotomicDegree::Primary256,
                    projection_rows: proj_rows,
                    max_projection_l2_squared: pop_abdlop.max_projection_l2_squared(),
                },
                VerifyApproximateRangeBoundPayload {
                    projected_response: &decoded.projected_response,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        self.abdlop_commitment
            .verify_trace_garbage_vanishing(
                VerifyTraceGarbageVanishingParams {
                    modulus_ring: modulus_ring.clone(),
                    garbage_boost_lambda: pop_abdlop.garbage_boost_lambda(),
                },
                VerifyTraceGarbageVanishingPayload {
                    packed_evaluations: &decoded.packed_evaluations,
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

        self.abdlop_commitment
            .verify_opening_relation(
                VerifyOpeningRelationParams {
                    abdlop: pop_abdlop.clone(),
                },
                VerifyOpeningRelationPayload {
                    matrix: &abdlop_matrix,
                    commitment: &decoded.commitment,
                    w_high_or_full: &decoded.w_high_or_full,
                    response: &decoded.opening_response,
                    challenge: &validated_challenge,
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let c_el = validated_challenge.ring_element();
        let c_ntt = crt_to_ntt(&self.lattice_ring, &modulus_ring, c_el)?;
        let mut z1_elements = Vec::with_capacity(decoded.opening_response.z1.len());
        for z1_poly in &decoded.opening_response.z1 {
            z1_elements.push(crt_embed_signed(
                &self.lattice_ring,
                &modulus_ring,
                z1_poly,
            )?);
        }

        let head_len = pop_abdlop
            .randomness_cols_m2()
            .saturating_sub(pop_abdlop.ajtai_rows_n());
        let mut z21_elements = Vec::with_capacity(head_len);
        for z2_poly in decoded.opening_response.z2_response.iter().take(head_len) {
            z21_elements.push(crt_embed_signed(
                &self.lattice_ring,
                &modulus_ring,
                z2_poly,
            )?);
        }

        let b1_z21_rows =
            self.compute_b1_times_vec(&abdlop_matrix, &modulus_ring, &z21_elements)?;
        let ell = pop_abdlop.bdlop_rows_ell();
        let non_quad_ell = ell.saturating_sub(1);
        let mut zm_elements = Vec::with_capacity(non_quad_ell);
        for (k, b1_z21_k) in b1_z21_rows.iter().enumerate().take(non_quad_ell) {
            let c_tb = crt_ntt_mul_element(
                &self.lattice_ring,
                &modulus_ring,
                &c_ntt,
                &decoded.commitment.t_b[k],
            )?;
            zm_elements.push(crt_sub(&self.lattice_ring, &modulus_ring, &c_tb, b1_z21_k)?);
        }

        let tb_quad_plus_d1 = crt_add(
            &self.lattice_ring,
            &modulus_ring,
            &decoded.commitment.t_b[non_quad_ell],
            &decoded.d1_element,
        )?;
        let c_tb_d1 =
            crt_ntt_mul_element(&self.lattice_ring, &modulus_ring, &c_ntt, &tb_quad_plus_d1)?;
        let f_quad = crt_sub(
            &self.lattice_ring,
            &modulus_ring,
            &c_tb_d1,
            &b1_z21_rows[non_quad_ell],
        )?;

        let proj_len = proj_rows.checked_div(RING_DEGREE_PRIMARY).unwrap_or(1);
        let z_ye = zm_elements[..proj_len].to_vec();
        let z_b = zm_elements[proj_len].clone();
        let g_start = proj_len.saturating_add(1);
        let z_g = zm_elements[g_start..g_start.saturating_add(half_lambda)].to_vec();

        let nu_env = params.parameters.nu_env();
        let slack_idx = nu_env.saturating_mul(2);
        let _ = self
            .abdlop_commitment
            .conjugate_inner_product(
                ConjugateInnerProductParams {
                    modulus_ring: modulus_ring.clone(),
                },
                ConjugateInnerProductPayload {
                    lhs: &z1_elements[..slack_idx],
                    rhs: &z1_elements[..slack_idx],
                },
            )
            .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let z_eval = PopEvalVector::from_unconjugated(
            &self.lattice_ring,
            &modulus_ring,
            &z1_elements,
            &z_ye,
            &z_b,
            z_g,
        )?;
        let ro2_system = Ro2AggregatedSystem::build(
            &self.lattice_ring,
            &params.parameters,
            &stage1.projection_matrix,
            &decoded.projected_response,
            &stage2.aggregation_scalars,
        )?;
        let batching_weights_ntt = Ro3BatchingWeights::from_elements(
            &self.lattice_ring,
            &modulus_ring,
            &stage3.batching_weights,
        )?;

        let f2_zz = ro2_system.eval_ro3_batched_deg2(
            &self.lattice_ring,
            &batching_weights_ntt,
            &z_eval,
            &z_eval,
        )?;
        let f1_z =
            ro2_system.eval_ro3_batched_deg1(&self.lattice_ring, &batching_weights_ntt, &z_eval)?;
        let r0 = ro2_system.eval_ro3_batched_deg0(
            &self.lattice_ring,
            &decoded.packed_evaluations,
            &batching_weights_ntt,
        )?;
        let c_f1 = crt_ntt_mul_element(&self.lattice_ring, &modulus_ring, &c_ntt, &f1_z)?;
        let c_sq_ntt = crt_ntt_mul_ntt(&self.lattice_ring, &modulus_ring, &c_ntt, &c_ntt)?;
        let c2_r0 = crt_ntt_mul_element(&self.lattice_ring, &modulus_ring, &c_sq_ntt, &r0)?;
        let sum_21 = crt_add(&self.lattice_ring, &modulus_ring, &f2_zz, &c_f1)?;
        let sum_210 = crt_add(&self.lattice_ring, &modulus_ring, &sum_21, &c2_r0)?;
        let lhs_quad = crt_sub(&self.lattice_ring, &modulus_ring, &sum_210, &f_quad)?;

        if lhs_quad.primary_coefficients() != decoded.v_quad_element.primary_coefficients()
            || lhs_quad.auxiliary_coefficients() != decoded.v_quad_element.auxiliary_coefficients()
        {
            return Err(MlweEnvelopePopError::PopQuadraticNormRelationMismatch);
        }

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
        let lhs_key_rel = self.compute_bt_s_plus_e_mod_p(
            &public_matrix,
            &decoded.opening_response.z1[..nu_env],
            &decoded.opening_response.z1[nu_env..slack_idx],
        )?;

        let payload_ring = params.parameters.payload_ring().clone();
        let c_rp = self
            .lattice_ring
            .embed_signed(
                EmbedSignedParams {
                    ring: payload_ring.clone(),
                },
                EmbedSignedPayload {
                    polynomial: validated_challenge.polynomial(),
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        let c_rp_ntt = self
            .lattice_ring
            .ntt_forward(
                NttForwardParams {
                    ring: payload_ring.clone(),
                },
                NttForwardPayload { polynomial: &c_rp },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .ntt_polynomial;

        for (idx, lhs_poly) in lhs_key_rel.iter().enumerate().take(nu_env) {
            let tb_ntt = self
                .lattice_ring
                .ntt_forward(
                    NttForwardParams {
                        ring: payload_ring.clone(),
                    },
                    NttForwardPayload {
                        polynomial: &payload.public_key.t_b_polynomials()[idx],
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial;
            let c_tb_ntt = self
                .lattice_ring
                .ntt_inner_product(
                    NttInnerProductParams {
                        ring: payload_ring.clone(),
                    },
                    NttInnerProductPayload {
                        lhs: std::slice::from_ref(&c_rp_ntt),
                        rhs: std::slice::from_ref(&tb_ntt),
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .inner_product;
            let c_tb_rp = self
                .lattice_ring
                .ntt_inverse(
                    NttInverseParams {
                        ring: payload_ring.clone(),
                    },
                    NttInversePayload {
                        ntt_polynomial: &c_tb_ntt,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial;
            let rhs_col = self
                .lattice_ring
                .add_mod(
                    RingAddModParams {
                        ring: payload_ring.clone(),
                    },
                    RingAddModPayload {
                        lhs: &decoded.u_mask_polynomials[idx],
                        rhs: &c_tb_rp,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .sum;
            if lhs_poly != &rhs_col {
                return Err(MlweEnvelopePopError::PopLinearKeyRelationMismatch);
            }
        }

        Ok(VerifyShortKeyPopSuccessReturn {
            final_chaining_digest: stage4.chaining_digest,
        })
    }
}
