//! Core `1`-step unchained `E77`+`E84` reference transcript verification (`verify_unchained_transcript_impl`) and
//! end-to-end boundary product verification (`verify_delivery_proof_product_impl`) (`CD-03`, `CR-09`, `X29`, `X31`).

use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryProofView, DeliveryPurpose,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopPublicMatrix, AbdlopRingElement,
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload, FiatShamirStage,
    IAbdlopCommitmentCapability, QromChainingDigest, SINGLE_PROTOCOL_EXECUTION_COUNT,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    VerifyApproximateRangeBoundParams, VerifyApproximateRangeBoundPayload,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyTraceGarbageVanishingParams,
    VerifyTraceGarbageVanishingPayload,
};
use crate::lnp22_ve_prover::{
    BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT, LNP22_VE_QROM_CONTEXT_TAG, Lnp22VeProofTranscript,
};
use crate::ntt_ring::{CyclotomicDegree, ILatticeRingCapability, RING_DEGREE_PRIMARY};

use super::containers::validate_verifier_round_digests;
use super::crt_algebra::{
    crt_add, crt_embed_signed, crt_inner_product_precomputed_rhs, crt_mul_precomputed_rhs, crt_sub,
    crt_zero, pack_crt_elements_u64le, precompute_crt_ntt_element, precompute_crt_ntt_vec,
};
use super::interface::{
    LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerifiedDeliveryReceipt,
    Lnp22VeVerifiedDeliveryReceiptConstructorParams, Lnp22VeVerifierError,
    MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES,
};
use super::interface_ops::{
    ILnp22VeVerifierCapability, VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifierPrepareStatementParams, VerifierPrepareStatementPayload,
    VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
    VerifyDeliveryProofProductReturn, VerifyDeliveryProofProductSuccessReturn,
    VerifyUnchainedTranscriptParams, VerifyUnchainedTranscriptPayload,
    VerifyUnchainedTranscriptReturn, VerifyUnchainedTranscriptSuccessReturn,
};
use super::linear_ops::append_reconstructed_rp_linear_masks_u64le;
use super::quadratic_ops::Lnp22VerifierRo2System;
use super::wire_ops::verify_canonical_transcript_wire_bytes;

fn frame_statement_and_context(
    statement_bytes: &[u8],
    transcript_context: &[u8],
) -> Result<Vec<u8>, Lnp22VeVerifierError> {
    let stmt_len = u32::try_from(statement_bytes.len())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let ctx_len = u32::try_from(transcript_context.len())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let mut out = Vec::with_capacity(
        8_usize
            .saturating_add(statement_bytes.len())
            .saturating_add(transcript_context.len()),
    );
    out.extend_from_slice(&stmt_len.to_be_bytes());
    out.extend_from_slice(statement_bytes);
    out.extend_from_slice(&ctx_len.to_be_bytes());
    out.extend_from_slice(transcript_context);
    Ok(out)
}

fn encode_signed_polys_i64le(polys: &[crate::ntt_ring::SignedPolynomial], out: &mut Vec<u8>) {
    for poly in polys {
        for &c in poly.coefficients() {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
}

/// Reconstructs full `w = A_1 z_1 + A'_2 z_{2,1} + z_{2,2} - c · t_A mod q` under `StatisticallyBindingRegimeA`.
fn reconstruct_regime_a_full_w<R: ILatticeRingCapability>(
    ring_cap: &R,
    abdlop_matrix: &AbdlopPublicMatrix,
    transcript: &Lnp22VeProofTranscript,
) -> Result<Vec<AbdlopRingElement>, Lnp22VeVerifierError> {
    let ab = transcript.parameter_set().abdlop();
    let ring = ab.modulus_ring();
    let n = ab.ajtai_rows_n();
    let m2 = ab.randomness_cols_m2();
    let head_len = m2.saturating_sub(n);

    let mut z1_el = Vec::with_capacity(transcript.opening_response().z1.len());
    for poly in &transcript.opening_response().z1 {
        z1_el.push(crt_embed_signed(ring_cap, ring, poly)?);
    }
    let z1_ntt = precompute_crt_ntt_vec(ring_cap, ring, &z1_el)?;

    let z21_slice = transcript
        .opening_response()
        .z2_response
        .get(..head_len)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z22_slice = transcript
        .opening_response()
        .z2_response
        .get(head_len..m2)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let mut z21_el = Vec::with_capacity(z21_slice.len());
    for poly in z21_slice {
        z21_el.push(crt_embed_signed(ring_cap, ring, poly)?);
    }
    let z21_ntt = precompute_crt_ntt_vec(ring_cap, ring, &z21_el)?;
    let c_ntt = precompute_crt_ntt_element(ring_cap, ring, transcript.challenge().ring_element())?;

    let mut out = Vec::with_capacity(n);
    for row_idx in 0..n {
        let a1_row = abdlop_matrix
            .a1_rows()
            .get(row_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let a2_row = abdlop_matrix
            .a2_prime_rows()
            .get(row_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let z22_poly = z22_slice
            .get(row_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let ta_row = transcript
            .commitment()
            .t_a_high
            .get(row_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

        let a1_z1 = crt_inner_product_precomputed_rhs(ring_cap, ring, a1_row, &z1_ntt)?;
        let a2_z21 = if a2_row.is_empty() {
            crt_zero(ring)?
        } else {
            crt_inner_product_precomputed_rhs(ring_cap, ring, a2_row, &z21_ntt)?
        };
        let z22_el = crt_embed_signed(ring_cap, ring, z22_poly)?;
        let lhs = crt_add(ring, &crt_add(ring, &a1_z1, &a2_z21)?, &z22_el)?;
        let c_ta = crt_mul_precomputed_rhs(ring_cap, ring, ta_row, &c_ntt)?;
        out.push(crt_sub(ring, &lhs, &c_ta)?);
    }
    Ok(out)
}

fn validate_execution_and_context_bounds(
    execution_count: usize,
    transcript_context: &[u8],
) -> Result<(), Lnp22VeVerifierError> {
    if execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT {
        return Err(Lnp22VeVerifierError::ParallelRepetitionForbidden {
            requested_executions: execution_count,
        });
    }
    if transcript_context.len() > MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES {
        return Err(Lnp22VeVerifierError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES,
            actual_byte_length: transcript_context.len(),
        });
    }
    Ok(())
}

/// Verifies an unpacked `Lnp22VeProofTranscript` against `public_parameters` and `prepared_statement`.
pub(super) fn verify_unchained_transcript_impl<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    params: VerifyUnchainedTranscriptParams,
    payload: VerifyUnchainedTranscriptPayload<'_>,
) -> VerifyUnchainedTranscriptReturn
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    validate_execution_and_context_bounds(params.execution_count, payload.transcript_context)?;
    if payload.public_parameters.parameter_set() != &params.parameters
        || payload.prepared_statement.parameter_set() != &params.parameters
        || payload.transcript.parameter_set() != &params.parameters
    {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    }
    if payload.prepared_statement.parameter_set_digest()
        != payload.public_parameters.parameter_set_digest()
    {
        return Err(Lnp22VeVerifierError::ParameterSetDigestMismatch);
    }
    let stmt_vf = payload.prepared_statement.verifier_form();
    if !params.parameters.admits_verifier_form(stmt_vf) {
        return Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
            verifier_form: stmt_vf,
        });
    }
    if payload.transcript.verifier_form() != stmt_vf {
        return Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
            verifier_form: payload.transcript.verifier_form(),
        });
    }
    if payload.transcript.purpose() != payload.prepared_statement.purpose() {
        return Err(Lnp22VeVerifierError::PurposeMismatch {
            expected_purpose: payload.prepared_statement.purpose(),
            actual_purpose: payload.transcript.purpose(),
        });
    }
    if payload.prepared_statement.purpose() == DeliveryPurpose::Grant
        && (!payload
            .prepared_statement
            .identity_scope()
            .admits_holder_assisted_grant()
            || stmt_vf.is_conjunctive_hybrid())
    {
        return Err(
            Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
                purpose: payload.prepared_statement.purpose(),
            },
        );
    }
    validate_verifier_round_digests(payload.transcript.round_challenge_digests())?;

    let expected_wire_len = params.parameters.encoded_proof_byte_length();
    let actual_wire_len = payload.transcript.commitment_and_opening_bytes().len();
    if actual_wire_len != expected_wire_len {
        return Err(Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
            binding_regime: params.parameters.binding_regime(),
            min_bytes: expected_wire_len,
            max_bytes: expected_wire_len,
            actual_bytes: actual_wire_len,
        });
    }

    let w_high_or_full: Vec<AbdlopRingElement> = match (
        params.parameters.binding_regime(),
        payload.transcript.w_high_in_regime_b(),
    ) {
        (AbdlopBindingRegime::CompressingRegimeB, Some(w1)) => w1.to_vec(),
        (AbdlopBindingRegime::CompressingRegimeB, None) => {
            return Err(Lnp22VeVerifierError::MissingRegimeBHighBitsVector);
        }
        (AbdlopBindingRegime::StatisticallyBindingRegimeA, Some(_)) => {
            return Err(Lnp22VeVerifierError::UnexpectedRegimeAHighBitsVector);
        }
        (AbdlopBindingRegime::StatisticallyBindingRegimeA, None) => reconstruct_regime_a_full_w(
            ring_cap,
            payload.public_parameters.abdlop_matrix(),
            payload.transcript,
        )?,
    };

    // Non-malleable canonical fixed-width wire re-serialization check.
    let stage1_msg = verify_canonical_transcript_wire_bytes(
        ring_cap,
        abdlop_cap,
        &params.parameters,
        payload.transcript,
    )?;

    // 3. ABDLOP symmetric challenge, opening relation / UseGHint_q, wrap-free projection L2 bound, and trace garbage vanishing.
    let ab = params.parameters.abdlop();
    let modulus_ring = ab.modulus_ring().clone();
    let validated_challenge = abdlop_cap
        .validate_symmetric_challenge(
            ValidateSymmetricChallengeParams {
                modulus_ring: modulus_ring.clone(),
                challenge_kappa: ab.challenge_kappa(),
                challenge_eta: ab.challenge_eta(),
            },
            ValidateSymmetricChallengePayload {
                candidate: payload.transcript.challenge().polynomial(),
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?
        .challenge;

    let _ = abdlop_cap
        .verify_opening_relation(
            VerifyOpeningRelationParams { abdlop: ab.clone() },
            VerifyOpeningRelationPayload {
                matrix: payload.public_parameters.abdlop_matrix(),
                commitment: payload.transcript.commitment(),
                w_high_or_full: &w_high_or_full,
                response: payload.transcript.opening_response(),
                challenge: &validated_challenge,
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;

    let _ = abdlop_cap
        .verify_approximate_range_bound(
            VerifyApproximateRangeBoundParams {
                degree: CyclotomicDegree::Primary256,
                projection_rows: ab.projection_rows(),
                max_projection_l2_squared: ab.max_projection_l2_squared(),
            },
            VerifyApproximateRangeBoundPayload {
                projected_response: payload.transcript.projected_response(),
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;

    let _ = abdlop_cap
        .verify_trace_garbage_vanishing(
            VerifyTraceGarbageVanishingParams {
                modulus_ring: modulus_ring.clone(),
                garbage_boost_lambda: ab.garbage_boost_lambda(),
            },
            VerifyTraceGarbageVanishingPayload {
                packed_evaluations: payload.transcript.trace_garbage_evaluations(),
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;

    // 4. Ordered 4-stage E84 cSHAKE256-512 QROM Fiat-Shamir chain replay over exact norms & 4 R_p-linear equations.
    let expected_digests = payload.transcript.round_challenge_digests();
    let framed_statement = frame_statement_and_context(
        payload.prepared_statement.transcript_statement_bytes(),
        payload.transcript_context,
    )?;
    let proj_rows = ab.projection_rows();
    let proj_len = proj_rows
        .checked_div(RING_DEGREE_PRIMARY)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let projected_columns = ab.ajtai_cols_m1().saturating_mul(RING_DEGREE_PRIMARY);
    let claim_count = params
        .parameters
        .hint_invariant_kind()
        .exact_norm_claim_count();
    let evaluation_count = proj_rows
        .saturating_add(BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT)
        .saturating_add(1)
        .saturating_add(claim_count);
    let half_lambda = ab
        .garbage_boost_lambda()
        .checked_div(2)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let quadratic_count = half_lambda.saturating_add(1);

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
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;
    if stage1.chaining_digest != expected_digests[0] {
        return Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::ProjectionStage,
            round_index: 0,
        });
    }

    let mut stage2_msg = Vec::with_capacity(proj_len.saturating_mul(2_048));
    encode_signed_polys_i64le(payload.transcript.projected_response(), &mut stage2_msg);
    let stage2 = abdlop_cap
        .derive_aggregation_stage_challenge(
            DeriveAggregationStageChallengeParams {
                modulus_ring: modulus_ring.clone(),
                garbage_boost_lambda: ab.garbage_boost_lambda(),
                evaluation_count,
            },
            DeriveAggregationStageChallengePayload {
                previous_digest: &stage1.chaining_digest,
                stage_message_bytes: &stage2_msg,
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;
    if stage2.chaining_digest != expected_digests[1] {
        return Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::AggregationStage,
            round_index: 1,
        });
    }

    let mut stage3_msg = Vec::with_capacity(half_lambda.saturating_mul(4_096));
    pack_crt_elements_u64le(
        ring_cap,
        &modulus_ring,
        payload.transcript.trace_garbage_evaluations(),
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
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;
    if stage3.chaining_digest != expected_digests[2] {
        return Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::BatchingStage,
            round_index: 2,
        });
    }

    let ro2_system = Lnp22VerifierRo2System::build(
        ring_cap,
        payload.public_parameters,
        &stage1.projection_matrix,
        payload.transcript.projected_response(),
        &stage2.aggregation_scalars,
    )?;
    let v_quad_element = ro2_system.reconstruct_v_quad(
        ring_cap,
        payload.public_parameters.abdlop_matrix(),
        payload.transcript,
        &stage3.batching_weights,
    )?;

    let mut stage4_msg = Vec::with_capacity(32_768);
    pack_crt_elements_u64le(ring_cap, &modulus_ring, &w_high_or_full, &mut stage4_msg)?;
    pack_crt_elements_u64le(
        ring_cap,
        &modulus_ring,
        std::slice::from_ref(payload.transcript.quadratic_mask_difference()),
        &mut stage4_msg,
    )?;
    pack_crt_elements_u64le(
        ring_cap,
        &modulus_ring,
        std::slice::from_ref(&v_quad_element),
        &mut stage4_msg,
    )?;
    append_reconstructed_rp_linear_masks_u64le(
        ring_cap,
        payload.public_parameters,
        payload.prepared_statement,
        &payload.transcript.opening_response().z1,
        &validated_challenge,
        &mut stage4_msg,
    )?;

    let stage4 = abdlop_cap
        .derive_challenge_stage_symmetric(
            DeriveChallengeStageSymmetricParams {
                modulus_ring,
                challenge_kappa: ab.challenge_kappa(),
                challenge_eta: ab.challenge_eta(),
            },
            DeriveChallengeStageSymmetricPayload {
                previous_digest: &stage3.chaining_digest,
                stage_message_bytes: &stage4_msg,
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?;
    if stage4.chaining_digest != expected_digests[3] {
        return Err(Lnp22VeVerifierError::QromRoundDigestMismatch {
            stage: FiatShamirStage::ChallengeStage,
            round_index: 3,
        });
    }
    if stage4.challenge.polynomial() != payload.transcript.challenge().polynomial() {
        return Err(Lnp22VeVerifierError::SymmetricChallengeTranscriptMismatch);
    }

    let verified_receipt =
        Lnp22VeVerifiedDeliveryReceipt::try_new(Lnp22VeVerifiedDeliveryReceiptConstructorParams {
            statement_form: payload.prepared_statement.statement_form(),
            verifier_form: stmt_vf,
            binding_regime: params.parameters.binding_regime(),
            hint_invariant_kind: params.parameters.hint_invariant_kind(),
            purpose: payload.prepared_statement.purpose(),
            parameter_set_digest: *payload.prepared_statement.parameter_set_digest(),
            shared_t3_context_digest: payload
                .prepared_statement
                .shared_t3_context_digest()
                .copied(),
            round_challenge_digests: *expected_digests,
            verified_linear_equations: LNP22_VE_LINEAR_EQUATION_COUNT,
            verified_exact_norm_claims: claim_count,
            verified_proof_byte_length: expected_wire_len,
        })?;

    Ok(VerifyUnchainedTranscriptSuccessReturn { verified_receipt })
}

/// Verifies a boundary `(DeliveryStatementProduct, DeliveryProofProduct)` pair end-to-end.
pub(super) fn verify_delivery_proof_product_impl<V: ILnp22VeVerifierCapability>(
    verifier: &V,
    params: VerifyDeliveryProofProductParams,
    payload: VerifyDeliveryProofProductPayload<'_>,
) -> VerifyDeliveryProofProductReturn {
    validate_execution_and_context_bounds(params.execution_count, payload.transcript_context)?;

    let prepared_statement = verifier
        .prepare_delivery_statement(
            VerifierPrepareStatementParams {
                parameters: params.parameters.clone(),
            },
            VerifierPrepareStatementPayload {
                public_parameters: payload.public_parameters,
                statement_product: payload.statement_product,
            },
        )?
        .prepared_statement;

    let accepted_proof_form = payload
        .statement_product
        .form_descriptor()
        .expected_proof_form();
    let proof_view = payload
        .proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: accepted_proof_form,
            expected_statement: Some(payload.statement_product),
        })
        .map_err(Lnp22VeVerifierError::DeliveryStatements)?;

    let (proof_vf, proof_purpose, proof_t3, raw_digests, wire_bytes) = match proof_view {
        DeliveryProofView::Lnp22VeCat5RegimeB(v)
        | DeliveryProofView::Lnp22VeCat5RegimeA(v)
        | DeliveryProofView::Lnp22VeCat3RegimeB(v)
        | DeliveryProofView::Lnp22VeCat3RegimeA(v) => (
            v.verifier_form,
            v.purpose,
            None,
            v.round_challenge_digests,
            v.abdlop_commitment_and_opening_bytes,
        ),
        DeliveryProofView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(v) => (
            v.verifier_form,
            v.purpose,
            Some(v.shared_t3_context_digest),
            v.round_challenge_digests,
            v.abdlop_commitment_and_opening_bytes,
        ),
        DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(v) => (
            v.verifier_form,
            v.purpose,
            Some(v.shared_t3_context_digest),
            v.round_challenge_digests,
            v.abdlop_commitment_and_opening_bytes,
        ),
        DeliveryProofView::SchnorrG2DirectMint(_)
        | DeliveryProofView::SchnorrG2DirectTransfer(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageMint(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(_) => {
            return Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
                verifier_form: prepared_statement.verifier_form(),
            });
        }
    };

    match (proof_t3, prepared_statement.shared_t3_context_digest()) {
        (Some(p_t3), Some(s_t3)) if &p_t3 != s_t3 => {
            return Err(Lnp22VeVerifierError::SharedT3ContextDigestMismatch);
        }
        (None, Some(_)) => return Err(Lnp22VeVerifierError::MissingSharedT3ContextDigest),
        (Some(_), None) => return Err(Lnp22VeVerifierError::UnexpectedSharedT3ContextDigest),
        (Some(_), Some(_)) | (None, None) => {}
    }

    let round_challenge_digests = [0, 1, 2, 3].map(|idx| QromChainingDigest {
        stage: FiatShamirStage::ALL[idx],
        bytes: raw_digests[idx],
    });

    let transcript = verifier
        .decode_proof_transcript(
            VerifierDecodeTranscriptParams {
                parameters: params.parameters.clone(),
                verifier_form: proof_vf,
                purpose: proof_purpose,
            },
            VerifierDecodeTranscriptPayload {
                round_challenge_digests,
                commitment_and_opening_bytes: &wire_bytes,
            },
        )?
        .transcript;

    let verified_receipt = verifier
        .verify_unchained_transcript(
            VerifyUnchainedTranscriptParams {
                parameters: params.parameters,
                execution_count: params.execution_count,
            },
            VerifyUnchainedTranscriptPayload {
                public_parameters: payload.public_parameters,
                prepared_statement: &prepared_statement,
                transcript: &transcript,
                transcript_context: payload.transcript_context,
            },
        )?
        .verified_receipt;

    Ok(VerifyDeliveryProofProductSuccessReturn {
        verified_receipt,
        prepared_statement,
    })
}
