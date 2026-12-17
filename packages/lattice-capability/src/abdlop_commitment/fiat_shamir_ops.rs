//! `E84` `512`-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir engine (`CR-11`, `X31`) and exact multi-limb
//! Lemma 2.15 `σ_{-1}`-symmetric challenge validation on [`super::AbdlopCommitmentEngine`].

use canonical_codec::field_frame::MAX_FIELD_FRAME_BYTES;
use tiny_keccak::{CShake, Hasher, Xof};

use crate::discrete_gaussian::{IDiscreteGaussianCapability, MAX_DOMAIN_TAG_BYTE_LENGTH};
use crate::ntt_ring::{
    ILatticeRingCapability, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::big_uint_ct::satisfies_challenge_operator_norm_eta64;
use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentError, AbdlopModulusRingSource, AbdlopProjectionMatrix,
    AbdlopProjectionMatrixConstructorParams, AbdlopSymmetricChallenge, CSHAKE256_512_DIGEST_BYTES,
    FiatShamirStage, MAX_BATCHED_QUADRATIC_RELATIONS, MAX_CHALLENGE_ETA, MAX_CHALLENGE_KAPPA,
    MAX_CHALLENGE_SAMPLE_TRIALS, MAX_EVALUATION_RELATIONS, MAX_GARBAGE_BOOST_LAMBDA,
    MAX_PROJECTED_COLUMNS, MAX_PROJECTION_ROWS, MIN_GARBAGE_BOOST_LAMBDA, QromChainingDigest,
    SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::{
    DeriveAggregationStageChallengeParams, DeriveAggregationStageChallengePayload,
    DeriveAggregationStageChallengeReturn, DeriveAggregationStageChallengeSuccessReturn,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveBatchingStageChallengeReturn, DeriveBatchingStageChallengeSuccessReturn,
    DeriveChallengeStageSymmetricParams, DeriveChallengeStageSymmetricPayload,
    DeriveChallengeStageSymmetricReturn, DeriveChallengeStageSymmetricSuccessReturn,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    DeriveProjectionStageChallengeReturn, DeriveProjectionStageChallengeSuccessReturn,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, ValidateSymmetricChallengeSuccessReturn,
};
use super::ring_helpers::{
    embed_signed_element, squeeze_ring_element, squeeze_unbiased_mod_u64, squeeze_zq_scalar_u128,
};

fn validate_transcript_slice(slice: &[u8]) -> Result<(), AbdlopCommitmentError> {
    if slice.is_empty() || slice.len() > MAX_FIELD_FRAME_BYTES {
        return Err(AbdlopCommitmentError::TranscriptBytesOutOfBounds {
            min_bytes: 1,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: slice.len(),
        });
    }
    Ok(())
}

fn check_challenge_bounds(
    challenge_kappa: u64,
    challenge_eta: u64,
    smallest_prime_factor: u64,
) -> Result<(), AbdlopCommitmentError> {
    let two_kappa = challenge_kappa.checked_mul(2);
    if challenge_kappa == 0
        || challenge_kappa > MAX_CHALLENGE_KAPPA
        || two_kappa.is_none_or(|tk| tk >= smallest_prime_factor)
    {
        return Err(AbdlopCommitmentError::ChallengeKappaOutOfBounds {
            min_kappa: 1,
            max_kappa: MAX_CHALLENGE_KAPPA,
            smallest_prime_factor,
            actual_kappa: challenge_kappa,
        });
    }
    if challenge_eta == 0 || challenge_eta > MAX_CHALLENGE_ETA {
        return Err(AbdlopCommitmentError::ChallengeEtaOutOfBounds {
            min_eta: 1,
            max_eta: MAX_CHALLENGE_ETA,
            actual_eta: challenge_eta,
        });
    }
    Ok(())
}

fn compute_chained_stage_digest(
    target_stage: FiatShamirStage,
    previous_digest: &[u8; CSHAKE256_512_DIGEST_BYTES],
    stage_message_bytes: &[u8],
) -> QromChainingDigest {
    let mut cshake = CShake::v256(b"", b"CT-E84-QROM-FS-CHAIN-V1");
    cshake.update(&[target_stage.round_prefix()]);
    cshake.update(previous_digest);
    let msg_len = u32::try_from(stage_message_bytes.len()).unwrap_or(0);
    cshake.update(&msg_len.to_be_bytes());
    cshake.update(stage_message_bytes);
    let mut bytes = [0_u8; CSHAKE256_512_DIGEST_BYTES];
    cshake.squeeze(&mut bytes);
    QromChainingDigest {
        stage: target_stage,
        bytes,
    }
}

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Derives `E84` Stage-1 `h_1` and `RO1` `Bin_1` `AbdlopProjectionMatrix` (`execution_count == 1`).
    pub(super) fn derive_projection_stage_challenge_impl(
        &self,
        params: DeriveProjectionStageChallengeParams,
        payload: DeriveProjectionStageChallengePayload<'_>,
    ) -> DeriveProjectionStageChallengeReturn {
        if params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT {
            return Err(AbdlopCommitmentError::ParallelRepetitionForbidden {
                requested_executions: params.execution_count,
            });
        }
        if payload.context_tag.is_empty() {
            return Err(AbdlopCommitmentError::EmptyDomainTag);
        }
        if payload.context_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
            return Err(AbdlopCommitmentError::DomainTagExceedsMaximum {
                max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
                actual_byte_length: payload.context_tag.len(),
            });
        }
        validate_transcript_slice(payload.statement_bytes)?;
        validate_transcript_slice(payload.stage_message_bytes)?;

        let d = params.degree.degree();
        if params.projection_rows < d
            || params.projection_rows > MAX_PROJECTION_ROWS
            || params.projection_rows.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectionRowsInvalid {
                degree: params.degree,
                max_rows: MAX_PROJECTION_ROWS,
                actual_rows: params.projection_rows,
            });
        }
        if params.projected_columns < d
            || params.projected_columns > MAX_PROJECTED_COLUMNS
            || params.projected_columns.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectedColumnsInvalid {
                degree: params.degree,
                max_columns: MAX_PROJECTED_COLUMNS,
                actual_columns: params.projected_columns,
            });
        }

        let mut chain = CShake::v256(b"", b"CT-E84-QROM-FS-CHAIN-V1");
        chain.update(&[FiatShamirStage::ProjectionStage.round_prefix()]);
        chain.update(
            &u32::try_from(payload.context_tag.len())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        chain.update(payload.context_tag);
        chain.update(
            &u32::try_from(payload.statement_bytes.len())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        chain.update(payload.statement_bytes);
        chain.update(
            &u32::try_from(payload.stage_message_bytes.len())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        chain.update(payload.stage_message_bytes);
        let mut h1_bytes = [0_u8; CSHAKE256_512_DIGEST_BYTES];
        chain.squeeze(&mut h1_bytes);
        let chaining_digest = QromChainingDigest {
            stage: FiatShamirStage::ProjectionStage,
            bytes: h1_bytes,
        };

        let mut ro1 = CShake::v256(b"", b"CT-E84-QROM-RO1-V1");
        ro1.update(&h1_bytes);
        ro1.update(
            &u32::try_from(params.projection_rows)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        ro1.update(
            &u32::try_from(params.projected_columns)
                .unwrap_or(0)
                .to_be_bytes(),
        );

        let total_entries = params
            .projection_rows
            .saturating_mul(params.projected_columns);
        let mut entries = Vec::with_capacity(total_entries);
        let mut byte_buf = [0_u8; 64];
        while entries.len() < total_entries {
            ro1.squeeze(&mut byte_buf);
            for &byte in &byte_buf {
                for pair_idx in 0..4_u32 {
                    if entries.len() == total_entries {
                        break;
                    }
                    let shift0 = pair_idx.wrapping_mul(2);
                    let shift1 = shift0.wrapping_add(1);
                    let b0 = i8::try_from((byte.wrapping_shr(shift0)) & 1).unwrap_or(0);
                    let b1 = i8::try_from((byte.wrapping_shr(shift1)) & 1).unwrap_or(0);
                    entries.push(b0.wrapping_sub(b1));
                }
                if entries.len() == total_entries {
                    break;
                }
            }
        }

        let projection_matrix =
            AbdlopProjectionMatrix::try_new(AbdlopProjectionMatrixConstructorParams {
                degree: params.degree,
                projection_rows: params.projection_rows,
                projected_columns: params.projected_columns,
                entries,
            })?;

        Ok(DeriveProjectionStageChallengeSuccessReturn {
            chaining_digest,
            projection_matrix,
        })
    }

    /// Derives `E84` Stage-2 `h_2` (`ProjectionStage → AggregationStage`) and `RO2` `Γ ∈ Z_q^{λ × evaluation_count}`.
    pub(super) fn derive_aggregation_stage_challenge_impl(
        &self,
        params: DeriveAggregationStageChallengeParams,
        payload: DeriveAggregationStageChallengePayload<'_>,
    ) -> DeriveAggregationStageChallengeReturn {
        if payload.previous_digest.stage() != FiatShamirStage::ProjectionStage {
            return Err(AbdlopCommitmentError::InvalidStageTransition {
                expected_previous_stage: FiatShamirStage::ProjectionStage,
                actual_previous_stage: payload.previous_digest.stage(),
                target_stage: FiatShamirStage::AggregationStage,
            });
        }
        validate_transcript_slice(payload.stage_message_bytes)?;

        let lambda = params.garbage_boost_lambda;
        if !(MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA).contains(&lambda)
            || lambda.checked_rem(2) != Some(0)
        {
            return Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
                min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
                max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
                actual_lambda: lambda,
            });
        }
        if params.evaluation_count == 0 || params.evaluation_count > MAX_EVALUATION_RELATIONS {
            return Err(AbdlopCommitmentError::EvaluationCountOutOfBounds {
                min_evaluations: 1,
                max_evaluations: MAX_EVALUATION_RELATIONS,
                actual_evaluations: params.evaluation_count,
            });
        }

        let chaining_digest = compute_chained_stage_digest(
            FiatShamirStage::AggregationStage,
            payload.previous_digest.bytes(),
            payload.stage_message_bytes,
        );

        let mut ro2 = CShake::v256(b"", b"CT-E84-QROM-RO2-V1");
        ro2.update(chaining_digest.bytes());
        ro2.update(&u32::try_from(lambda).unwrap_or(0).to_be_bytes());
        ro2.update(
            &u32::try_from(params.evaluation_count)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        match params.modulus_ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => {
                ro2.update(&[0_u8]);
                ro2.update(&r.modulus().to_be_bytes());
            }
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                ro2.update(&[1_u8]);
                ro2.update(&crt.primary_ring().modulus().to_be_bytes());
                ro2.update(&crt.auxiliary_ring().modulus().to_be_bytes());
            }
        }

        let mut aggregation_scalars = Vec::with_capacity(lambda);
        for _ in 0..lambda {
            let mut row = Vec::with_capacity(params.evaluation_count);
            for _ in 0..params.evaluation_count {
                row.push(squeeze_zq_scalar_u128(&mut ro2, &params.modulus_ring));
            }
            aggregation_scalars.push(row);
        }

        Ok(DeriveAggregationStageChallengeSuccessReturn {
            chaining_digest,
            aggregation_scalars,
        })
    }

    /// Derives `E84` Stage-3 `h_3` (`AggregationStage → BatchingStage`) and `RO3` `μ_1..μ_K ∈ R_q`.
    pub(super) fn derive_batching_stage_challenge_impl(
        &self,
        params: DeriveBatchingStageChallengeParams,
        payload: DeriveBatchingStageChallengePayload<'_>,
    ) -> DeriveBatchingStageChallengeReturn {
        if payload.previous_digest.stage() != FiatShamirStage::AggregationStage {
            return Err(AbdlopCommitmentError::InvalidStageTransition {
                expected_previous_stage: FiatShamirStage::AggregationStage,
                actual_previous_stage: payload.previous_digest.stage(),
                target_stage: FiatShamirStage::BatchingStage,
            });
        }
        validate_transcript_slice(payload.stage_message_bytes)?;
        if params.quadratic_count == 0 || params.quadratic_count > MAX_BATCHED_QUADRATIC_RELATIONS {
            return Err(AbdlopCommitmentError::QuadraticBatchCountOutOfBounds {
                min_relations: 1,
                max_relations: MAX_BATCHED_QUADRATIC_RELATIONS,
                actual_relations: params.quadratic_count,
            });
        }

        let chaining_digest = compute_chained_stage_digest(
            FiatShamirStage::BatchingStage,
            payload.previous_digest.bytes(),
            payload.stage_message_bytes,
        );

        let mut ro3 = CShake::v256(b"", b"CT-E84-QROM-RO3-V1");
        ro3.update(chaining_digest.bytes());
        ro3.update(
            &u32::try_from(params.quadratic_count)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        let mut batching_weights = Vec::with_capacity(params.quadratic_count);
        for _ in 0..params.quadratic_count {
            batching_weights.push(squeeze_ring_element(&mut ro3, &params.modulus_ring)?);
        }

        Ok(DeriveBatchingStageChallengeSuccessReturn {
            chaining_digest,
            batching_weights,
        })
    }

    /// Derives `E84` Stage-4 `h_4` (`BatchingStage → ChallengeStage`) and `RO4` `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub(super) fn derive_challenge_stage_symmetric_impl(
        &self,
        params: DeriveChallengeStageSymmetricParams,
        payload: DeriveChallengeStageSymmetricPayload<'_>,
    ) -> DeriveChallengeStageSymmetricReturn {
        if payload.previous_digest.stage() != FiatShamirStage::BatchingStage {
            return Err(AbdlopCommitmentError::InvalidStageTransition {
                expected_previous_stage: FiatShamirStage::BatchingStage,
                actual_previous_stage: payload.previous_digest.stage(),
                target_stage: FiatShamirStage::ChallengeStage,
            });
        }
        validate_transcript_slice(payload.stage_message_bytes)?;
        check_challenge_bounds(
            params.challenge_kappa,
            params.challenge_eta,
            params.modulus_ring.smallest_prime_factor(),
        )?;

        let chaining_digest = compute_chained_stage_digest(
            FiatShamirStage::ChallengeStage,
            payload.previous_digest.bytes(),
            payload.stage_message_bytes,
        );

        let degree = params.modulus_ring.degree();
        let d = degree.degree();
        let half_d = d.checked_div(2).unwrap_or(64);
        let span = params.challenge_kappa.saturating_mul(2).saturating_add(1);
        let kappa_i64 = i64::try_from(params.challenge_kappa).unwrap_or(1);

        let mut ro4 = CShake::v256(b"", b"CT-E84-QROM-RO4-V1");
        ro4.update(chaining_digest.bytes());
        ro4.update(&u32::try_from(d).unwrap_or(256).to_be_bytes());
        ro4.update(&params.challenge_kappa.to_be_bytes());
        ro4.update(&params.challenge_eta.to_be_bytes());

        for _ in 0..MAX_CHALLENGE_SAMPLE_TRIALS {
            let mut coeffs = vec![0_i64; d];
            let c0_u64 = squeeze_unbiased_mod_u64(&mut ro4, span);
            let c0_i64 = i64::try_from(c0_u64).unwrap_or(0).saturating_sub(kappa_i64);
            coeffs[0] = c0_i64;

            for j in 1..half_d {
                let cj_u64 = squeeze_unbiased_mod_u64(&mut ro4, span);
                let cj_i64 = i64::try_from(cj_u64).unwrap_or(0).saturating_sub(kappa_i64);
                coeffs[j] = cj_i64;
                coeffs[d.saturating_sub(j)] = cj_i64.saturating_neg();
            }
            coeffs[half_d] = 0;

            if satisfies_challenge_operator_norm_eta64(&coeffs, params.challenge_eta) {
                let polynomial = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                    degree,
                    coefficients: coeffs,
                })
                .map_err(AbdlopCommitmentError::LatticeRing)?;
                let ring_element =
                    embed_signed_element(&self.ring_capability, &params.modulus_ring, &polynomial)?;
                return Ok(DeriveChallengeStageSymmetricSuccessReturn {
                    chaining_digest,
                    challenge: AbdlopSymmetricChallenge {
                        polynomial,
                        ring_element,
                    },
                });
            }
        }

        Err(
            AbdlopCommitmentError::ChallengeOperatorNormBudgetExhausted {
                max_trials: MAX_CHALLENGE_SAMPLE_TRIALS,
                max_eta: params.challenge_eta,
            },
        )
    }

    /// Validates `payload.candidate` degree, `[-κ_c, κ_c]` amplitude, `σ_{-1}(c) == c` symmetry, and Lemma 2.15 norm.
    pub(super) fn validate_symmetric_challenge_impl(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn {
        let degree = params.modulus_ring.degree();
        if payload.candidate.degree() != degree {
            return Err(AbdlopCommitmentError::DegreeMismatch {
                expected_degree: degree,
                actual_degree: payload.candidate.degree(),
            });
        }
        check_challenge_bounds(
            params.challenge_kappa,
            params.challenge_eta,
            params.modulus_ring.smallest_prime_factor(),
        )?;

        let coeffs = payload.candidate.coefficients();
        for (index, &c_val) in coeffs.iter().enumerate() {
            if c_val.unsigned_abs() > params.challenge_kappa {
                return Err(AbdlopCommitmentError::ChallengeCoefficientOutOfBounds {
                    index,
                    max_abs_kappa: params.challenge_kappa,
                    actual_coefficient: c_val,
                });
            }
        }

        let d = degree.degree();
        let half_d = d.checked_div(2).unwrap_or(64);
        for index in 1..=half_d {
            let lhs = coeffs.get(index).copied().unwrap_or(0);
            let rhs = coeffs.get(d.saturating_sub(index)).copied().unwrap_or(0);
            if lhs.checked_add(rhs) != Some(0) {
                return Err(AbdlopCommitmentError::ChallengeNotConjugateSymmetric { index });
            }
        }

        if !satisfies_challenge_operator_norm_eta64(coeffs, params.challenge_eta) {
            return Err(AbdlopCommitmentError::ChallengeOperatorNormExceeded {
                max_eta: params.challenge_eta,
            });
        }

        let ring_element = embed_signed_element(
            &self.ring_capability,
            &params.modulus_ring,
            payload.candidate,
        )?;
        Ok(ValidateSymmetricChallengeSuccessReturn {
            challenge: AbdlopSymmetricChallenge {
                polynomial: payload.candidate.clone(),
                ring_element,
            },
        })
    }
}
