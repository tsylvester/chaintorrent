//! Law verification helpers for [`super::mock_conformance::run_abdlop_commitment_conformance`] across all `7`
//! [`super::mock_conformance::AbdlopCommitmentConformanceCheck`] laws.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use tiny_keccak::{Hasher, Shake, Xof};

use crate::ntt_ring::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CyclotomicDegree, EmbedSignedParams,
    EmbedSignedPayload, ILatticeRingCapability, LatticeRingEngineConstructorParamsOverrides,
    SignedPolynomial, SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine,
    build_signed_polynomial,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitment, AbdlopCommitmentError, AbdlopModulusRing,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopSampledMasks, ExactNormClaim, RejectionSamplingMode, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::{
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    EvaluateExactNormResidualsParams, EvaluateExactNormResidualsPayload,
    IAbdlopCommitmentCapability, PackTraceGarbageEvaluationsParams,
    PackTraceGarbageEvaluationsPayload, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyTraceGarbageVanishingParams,
    VerifyTraceGarbageVanishingPayload,
};
use super::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeOpeningResponseParams, ComputeOpeningResponsePayload,
    ExpandPublicMatrixParams, ExpandPublicMatrixPayload, SampleAbdlopMasksParams,
    SampleAbdlopMasksPayload, VerifyOpeningRelationParams, VerifyOpeningRelationPayload,
};
use super::mock::{
    AbdlopRingElementConstructorParamsOverrides, AbdlopSymmetricChallengeOverrides,
    DEFAULT_ABDLOP_DOMAIN_TAG, DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT, build_abdlop_ring_element,
    build_abdlop_symmetric_challenge,
};
use super::mock_conformance::{AbdlopCommitmentConformanceCheck, AbdlopCommitmentConformanceError};

fn seeded_symmetric_challenge_polynomial(
    degree: CyclotomicDegree,
    challenge_kappa: u64,
    seed: [u8; 32],
    sample_index: u64,
) -> SignedPolynomial {
    let d = degree.degree();
    let half_d = d.checked_div(2).unwrap_or(64);
    let kappa_i64 = i64::try_from(challenge_kappa.max(1)).expect("challenge_kappa fits i64");
    let span = challenge_kappa.max(1).saturating_mul(2).saturating_add(1);

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.abdlop_commitment.seeded_challenge.v1");
    shake.update(&u64::try_from(d).expect("degree fits u64").to_le_bytes());
    shake.update(&challenge_kappa.to_le_bytes());
    shake.update(&seed);
    shake.update(&sample_index.to_le_bytes());

    let mut coeffs = vec![0_i64; d];
    let mut word = [0_u8; 8];
    shake.squeeze(&mut word);
    let c0_rem = u64::from_le_bytes(word).checked_rem(span).unwrap_or(0);
    let c0_off = i64::try_from(c0_rem).expect("offset fits i64");
    coeffs[0] = c0_off.saturating_sub(kappa_i64);

    for j in 1..half_d {
        shake.squeeze(&mut word);
        let rem = u64::from_le_bytes(word).checked_rem(span).unwrap_or(0);
        let off = i64::try_from(rem).expect("offset fits i64");
        let cj = off.saturating_sub(kappa_i64);
        coeffs[j] = cj;
        coeffs[d.saturating_sub(j)] = cj.saturating_neg();
    }
    coeffs[half_d] = 0;

    build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(coeffs),
    })
}

pub(super) fn embed_signed_in_ring(
    ring: &AbdlopModulusRing,
    poly: &SignedPolynomial,
) -> AbdlopRingElement {
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let repr = match ring.source() {
        AbdlopModulusRingSource::SinglePrime(r) => AbdlopPolynomialRepresentation::SinglePrime(
            ring_engine
                .embed_signed(
                    EmbedSignedParams { ring: r.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .expect("valid signed polynomial embeds into single-prime ring")
                .polynomial,
        ),
        AbdlopModulusRingSource::CompositeCrt(crt) => {
            AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                ring_engine
                    .crt_embed_signed(
                        CrtEmbedSignedParams {
                            crt_ring: crt.clone(),
                        },
                        CrtEmbedSignedPayload { polynomial: poly },
                    )
                    .expect("valid signed polynomial embeds into CRT ring")
                    .crt_polynomial,
            ))
        }
    };
    build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(ring.clone()),
        polynomial: Some(repr),
    })
}

pub(super) fn op_failed(
    check: AbdlopCommitmentConformanceCheck,
    abdlop: &AbdlopParameterSet,
    sample_index: u64,
    error: AbdlopCommitmentError,
) -> AbdlopCommitmentConformanceError {
    AbdlopCommitmentConformanceError::OperationFailed {
        check,
        regime: abdlop.regime(),
        modulus_ring: abdlop.modulus_ring().clone(),
        sample_index,
        error: Box::new(error),
    }
}

pub(super) fn verify_matrix_determinism_law<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    matrix_seed: [u8; 32],
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    let check = AbdlopCommitmentConformanceCheck::PublicMatrixDeterminismAndDomainSeparation;
    let first = capability
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop: abdlop.clone(),
                matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: b"ct.abdlop.conformance.matrix.a",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .matrix;
    let replay = capability
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop: abdlop.clone(),
                matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: b"ct.abdlop.conformance.matrix.a",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .matrix;
    let other_domain = capability
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop: abdlop.clone(),
                matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: b"ct.abdlop.conformance.matrix.b",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .matrix;

    if first != replay || first == other_domain {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: abdlop.modulus_ring().clone(),
            sample_index,
        });
    }
    Ok(())
}

pub(super) struct AcceptedCommitRoundArtifact {
    pub(super) commitment: AbdlopCommitment,
    pub(super) masks: AbdlopSampledMasks,
}

pub(super) fn verify_commit_and_opening_round_trip<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    matrix_seed: [u8; 32],
    sampler_seed: &SecretWrapper,
    s1: &[SignedPolynomial],
    message_m: &[AbdlopRingElement],
    sample_index: u64,
) -> Result<AcceptedCommitRoundArtifact, AbdlopCommitmentConformanceError> {
    let check = match abdlop.regime() {
        AbdlopBindingRegime::CompressingRegimeB => {
            AbdlopCommitmentConformanceCheck::RegimeBCompressedCommitHintAndOpeningRoundTrip
        }
        AbdlopBindingRegime::StatisticallyBindingRegimeA => {
            AbdlopCommitmentConformanceCheck::RegimeAStatisticallyBindingCommitAndOpeningRoundTrip
        }
    };
    let matrix = capability
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop: abdlop.clone(),
                matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: DEFAULT_ABDLOP_DOMAIN_TAG,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .matrix;

    let challenge_poly = seeded_symmetric_challenge_polynomial(
        abdlop.modulus_ring().degree(),
        abdlop.challenge_kappa(),
        matrix_seed,
        sample_index,
    );
    let challenge = build_abdlop_symmetric_challenge(AbdlopSymmetricChallengeOverrides {
        modulus_ring: Some(abdlop.modulus_ring().clone()),
        challenge_kappa: Some(abdlop.challenge_kappa()),
        challenge_eta: Some(abdlop.challenge_eta()),
        candidate: Some(challenge_poly),
    });

    let mut accepted_pair = None;
    for trial in 0..64_u64 {
        let stream_counter = sample_index.saturating_mul(128).saturating_add(trial);
        let masks = capability
            .sample_abdlop_randomness_and_masks(
                SampleAbdlopMasksParams {
                    abdlop: abdlop.clone(),
                    stream_counter,
                },
                SampleAbdlopMasksPayload {
                    seed: sampler_seed,
                    domain_tag: DEFAULT_ABDLOP_DOMAIN_TAG,
                    transcript_context: DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                },
            )
            .map_err(|e| op_failed(check, abdlop, sample_index, e))?
            .masks;
        let committed = capability
            .commit_messages(
                CommitMessagesParams {
                    abdlop: abdlop.clone(),
                },
                CommitMessagesPayload {
                    matrix: &matrix,
                    ajtai_witness_s1: s1,
                    bdlop_message_m: message_m,
                    randomness_s2: masks.s2(),
                },
            )
            .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
        let masked_round = capability
            .compute_masked_commitment_round(
                ComputeMaskedRoundParams {
                    abdlop: abdlop.clone(),
                },
                ComputeMaskedRoundPayload {
                    matrix: &matrix,
                    mask_y1: masks.y1(),
                    mask_y2: masks.y2(),
                },
            )
            .map_err(|e| op_failed(check, abdlop, sample_index, e))?
            .masked_round;

        match capability.compute_opening_response(
            ComputeOpeningResponseParams {
                abdlop: abdlop.clone(),
                s2_rejection_mode: RejectionSamplingMode::StandardRej1,
                stream_counter,
            },
            ComputeOpeningResponsePayload {
                seed: sampler_seed,
                domain_tag: DEFAULT_ABDLOP_DOMAIN_TAG,
                opening: &committed.opening,
                masked_round: &masked_round,
                mask_y1: masks.y1(),
                mask_y2: masks.y2(),
                challenge: &challenge,
            },
        ) {
            Ok(opened) => {
                accepted_pair = Some((committed.commitment, masked_round, opened.response, masks));
                break;
            }
            Err(AbdlopCommitmentError::RejectionSampleAborted { .. }) => {}
            Err(error) => return Err(op_failed(check, abdlop, sample_index, error)),
        }
    }

    let Some((commitment, masked_round, response, masks)) = accepted_pair else {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: abdlop.modulus_ring().clone(),
            sample_index,
        });
    };

    let expect_hints = abdlop.gamma_cut() > 0;
    if response.compression_hints.is_some() != expect_hints {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: abdlop.modulus_ring().clone(),
            sample_index,
        });
    }

    let verified = capability
        .verify_opening_relation(
            VerifyOpeningRelationParams {
                abdlop: abdlop.clone(),
            },
            VerifyOpeningRelationPayload {
                matrix: &matrix,
                commitment: &commitment,
                w_high_or_full: masked_round.w_high_or_full(),
                response: &response,
                challenge: &challenge,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    if verified.verified_ajtai_rows != abdlop.ajtai_rows_n() {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: abdlop.modulus_ring().clone(),
            sample_index,
        });
    }
    Ok(AcceptedCommitRoundArtifact { commitment, masks })
}

fn is_constant_coeff_zero(el: &AbdlopRingElement) -> bool {
    let primary_zero = el.primary_coefficients().first().copied() == Some(0);
    let aux_zero = el
        .auxiliary_coefficients()
        .is_none_or(|aux| aux.first().copied() == Some(0));
    primary_zero && aux_zero
}

pub(super) fn verify_exact_binary_norm_law<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    s1: &[SignedPolynomial],
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    let check = AbdlopCommitmentConformanceCheck::ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting;
    let ring = abdlop.modulus_ring();
    let d_u128 = u128::try_from(ring.degree().degree()).unwrap_or(256);
    let m1_u128 = u128::try_from(s1.len()).unwrap_or(2);
    let bound_squared = m1_u128.saturating_mul(d_u128).saturating_add(16);
    let proj_bound_sq = 64_u128;

    let gadget = capability
        .decompose_exact_l2_norm_slack(
            DecomposeExactL2NormSlackParams {
                modulus_ring: ring.clone(),
                bound_squared,
                projection_l2_bound_squared: proj_bound_sq,
            },
            DecomposeExactL2NormSlackPayload { witness_vector: s1 },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .gadget;

    let witness_elements: Vec<_> = s1.iter().map(|p| embed_signed_in_ring(ring, p)).collect();
    let slack_el = embed_signed_in_ring(ring, gadget.slack_bits_poly());
    let claim = ExactNormClaim {
        witness_elements,
        power_weights_element: gadget.power_weights_element().clone(),
        slack_bits_element: slack_el.clone(),
        bound_squared,
    };
    let residuals = capability
        .evaluate_exact_norm_residuals(
            EvaluateExactNormResidualsParams {
                modulus_ring: ring.clone(),
                projection_l2_bound_squared: proj_bound_sq,
            },
            EvaluateExactNormResidualsPayload {
                claims: std::slice::from_ref(&claim),
                binary_elements: std::slice::from_ref(&slack_el),
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    if !is_constant_coeff_zero(&residuals.binary_residual)
        || residuals.norm_residuals.len() != 1
        || !is_constant_coeff_zero(&residuals.norm_residuals[0])
    {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
        });
    }

    let wrap_refusal = capability.decompose_exact_l2_norm_slack(
        DecomposeExactL2NormSlackParams {
            modulus_ring: ring.clone(),
            bound_squared: ring.modulus(),
            projection_l2_bound_squared: proj_bound_sq,
        },
        DecomposeExactL2NormSlackPayload { witness_vector: s1 },
    );
    if wrap_refusal
        != Err(AbdlopCommitmentError::WrapFreeModulusTooSmall {
            bound_squared: ring.modulus(),
            projection_l2_bound_squared: proj_bound_sq,
            modulus: ring.modulus(),
        })
    {
        return Err(AbdlopCommitmentConformanceError::RefusalContractBroken {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
            actual_error: wrap_refusal.err().map(Box::new),
        });
    }
    Ok(())
}

pub(super) fn verify_projection_and_trace_garbage_law<C: IAbdlopCommitmentCapability>(
    capability: &C,
    abdlop: &AbdlopParameterSet,
    sampler_seed: &SecretWrapper,
    initial_masks: &AbdlopSampledMasks,
    s1: &[SignedPolynomial],
    sample_index: u64,
) -> Result<(), AbdlopCommitmentConformanceError> {
    let check = AbdlopCommitmentConformanceCheck::ApproximateRangeProjectionAndTraceGarbageLaws;
    let ring = abdlop.modulus_ring();
    let degree = ring.degree();
    let d = degree.degree();

    let ro1 = capability
        .derive_projection_stage_challenge(
            DeriveProjectionStageChallengeParams {
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                degree,
                projection_rows: abdlop.projection_rows(),
                projected_columns: s1.len().saturating_mul(d),
            },
            DeriveProjectionStageChallengePayload {
                context_tag: b"ct.abdlop.conformance.fs",
                statement_bytes: b"conformance-statement",
                stage_message_bytes: b"stage1-commit",
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;

    let mut projected = None;
    for trial in 0..32_u64 {
        let counter = sample_index.saturating_mul(64).saturating_add(trial);
        let sampled_extra;
        let ye_slice = if trial == 0 {
            initial_masks.ye()
        } else {
            sampled_extra = capability
                .sample_abdlop_randomness_and_masks(
                    SampleAbdlopMasksParams {
                        abdlop: abdlop.clone(),
                        stream_counter: counter,
                    },
                    SampleAbdlopMasksPayload {
                        seed: sampler_seed,
                        domain_tag: DEFAULT_ABDLOP_DOMAIN_TAG,
                        transcript_context: DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT,
                    },
                )
                .map_err(|e| op_failed(check, abdlop, sample_index, e))?
                .masks;
            sampled_extra.ye()
        };
        match capability.project_approximate_range(
            ProjectApproximateRangeParams {
                degree,
                projection_rows: abdlop.projection_rows(),
                bimodal_sign: 1,
                width: abdlop.stdev_projection(),
                max_projection_l2_squared: abdlop.max_projection_l2_squared(),
                stream_counter: counter,
            },
            ProjectApproximateRangePayload {
                seed: sampler_seed,
                domain_tag: DEFAULT_ABDLOP_DOMAIN_TAG,
                projection_matrix: &ro1.projection_matrix,
                witness_vector: s1,
                mask_ye: ye_slice,
            },
        ) {
            Ok(ok) => {
                projected = Some(ok.projected_response);
                break;
            }
            Err(AbdlopCommitmentError::RejectionSampleAborted { .. }) => {}
            Err(error) => return Err(op_failed(check, abdlop, sample_index, error)),
        }
    }
    let Some(projected_response) = projected else {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
        });
    };

    capability
        .verify_approximate_range_bound(
            VerifyApproximateRangeBoundParams {
                degree,
                projection_rows: abdlop.projection_rows(),
                max_projection_l2_squared: abdlop.max_projection_l2_squared(),
            },
            VerifyApproximateRangeBoundPayload {
                projected_response: &projected_response,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;

    let lambda = abdlop.garbage_boost_lambda();
    let mut g_coeffs = vec![1_i64; d];
    g_coeffs[0] = 0;
    g_coeffs[d / 2] = 0;
    let g_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(g_coeffs),
    });
    let mut a_coeffs = vec![0_i64; d];
    a_coeffs[1] = 2;
    let a_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(a_coeffs),
    });
    let g_el = embed_signed_in_ring(ring, &g_poly);
    let a_el = embed_signed_in_ring(ring, &a_poly);
    let masks_vec = vec![g_el; lambda / 2];
    let pairs_vec = vec![a_el; lambda];

    let packed = capability
        .pack_trace_garbage_evaluations(
            PackTraceGarbageEvaluationsParams {
                modulus_ring: ring.clone(),
                garbage_boost_lambda: lambda,
            },
            PackTraceGarbageEvaluationsPayload {
                garbage_masks: &masks_vec,
                aggregated_pairs: &pairs_vec,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?
        .packed_evaluations;
    let verified = capability
        .verify_trace_garbage_vanishing(
            VerifyTraceGarbageVanishingParams {
                modulus_ring: ring.clone(),
                garbage_boost_lambda: lambda,
            },
            VerifyTraceGarbageVanishingPayload {
                packed_evaluations: &packed,
            },
        )
        .map_err(|e| op_failed(check, abdlop, sample_index, e))?;
    if verified.verified_pair_count != lambda / 2 {
        return Err(AbdlopCommitmentConformanceError::LawViolated {
            check,
            regime: abdlop.regime(),
            modulus_ring: ring.clone(),
            sample_index,
        });
    }
    Ok(())
}
