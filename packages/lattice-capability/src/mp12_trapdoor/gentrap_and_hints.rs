//! HNF parity-matrix expansion (`expand_a_bar_prime`), `[MP12]` `GenTrap`, `R_Z`-erased and Planted-Bézout `(1 + f g, f)`
//! 2-column hint generation, and algebraic trapdoor/hint relation verification for [`super::Mp12TrapdoorEngine`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH, SampleCbd2VectorParams,
    SampleCbd2VectorPayload, SampleGaussianVectorParams, SampleGaussianVectorPayload,
    SampleUniformTernaryVectorParams, SampleUniformTernaryVectorPayload,
};
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, NttForwardParams,
    NttForwardPayload, NttInnerProductParams, NttInnerProductPayload, NttInverseParams,
    NttInversePayload, NttPolynomial, PrimeRingDescriptor, RingAddModParams, RingAddModPayload,
    RingPolynomial, RingPolynomialConstructorParams, RingSubModParams, RingSubModPayload,
    SignedPolynomial,
};

use super::interface::{
    InternalTrapdoorVectorSampleParams, MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptor,
    Mp12PublicParityMatrix, Mp12PublicParityMatrixConstructorParams, Mp12TrapdoorDistribution,
    Mp12TrapdoorError, Mp12TrapdoorSecret, Mp12TrapdoorSecretConstructorParams,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::interface_ops::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, ExpandABarPrimeReturn,
    ExpandABarPrimeSuccessReturn, GenTrapParams, GenTrapPayload, GenTrapReturn,
    GenTrapSuccessReturn, Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams,
};

pub(super) fn validate_transcript_context(
    transcript_context: &[u8],
) -> Result<(), Mp12TrapdoorError> {
    let actual_byte_length = transcript_context.len();
    if actual_byte_length > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH {
        return Err(Mp12TrapdoorError::TranscriptContextExceedsMaximum {
            max_byte_length: MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
            actual_byte_length,
        });
    }
    Ok(())
}

pub(super) fn validate_domain_tag_and_context(
    domain_tag: &[u8],
    transcript_context: &[u8],
) -> Result<(), Mp12TrapdoorError> {
    if domain_tag.is_empty() {
        return Err(Mp12TrapdoorError::EmptyDomainTag);
    }
    if domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH {
        return Err(Mp12TrapdoorError::DomainTagExceedsMaximum {
            max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH,
            actual_byte_length: domain_tag.len(),
        });
    }
    validate_transcript_context(transcript_context)
}

pub(super) fn validate_seed_tag_context(
    seed: &SecretWrapper,
    domain_tag: &[u8],
    transcript_context: &[u8],
) -> Result<(), Mp12TrapdoorError> {
    let actual_byte_length = seed.form_descriptor().declared_byte_length();
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&actual_byte_length)
    {
        return Err(Mp12TrapdoorError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length,
        });
    }
    validate_domain_tag_and_context(domain_tag, transcript_context)
}

pub(super) fn absorb_descriptor_and_context(
    shake: &mut Shake,
    descriptor: &Mp12GadgetDescriptor,
    transcript_context: &[u8],
) {
    let d_u64 = u64::try_from(descriptor.degree().degree()).unwrap_or(0);
    let rank_u64 = u64::try_from(descriptor.module_rank()).unwrap_or(0);
    let ctx_len_u64 = u64::try_from(transcript_context.len()).unwrap_or(0);
    shake.update(&d_u64.to_le_bytes());
    shake.update(&descriptor.ring().modulus().to_le_bytes());
    shake.update(&rank_u64.to_le_bytes());
    shake.update(&descriptor.gadget_base().to_le_bytes());
    shake.update(&ctx_len_u64.to_le_bytes());
    shake.update(transcript_context);
}

pub(super) fn sample_uniform_ring_polynomial_from_shake(
    shake: &mut Shake,
    ring: &PrimeRingDescriptor,
) -> Result<RingPolynomial, Mp12TrapdoorError> {
    let modulus = ring.modulus();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };
    let degree_len = ring.degree().degree();
    let mut coefficients = Vec::with_capacity(degree_len);
    let mut word_bytes = [0_u8; 8];
    while coefficients.len() < degree_len {
        shake.squeeze(&mut word_bytes);
        let candidate = u64::from_le_bytes(word_bytes) & mask;
        if candidate < modulus {
            coefficients.push(candidate);
        }
    }
    word_bytes.zeroize();
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(Mp12TrapdoorError::LatticeRing)
}

pub(super) fn constant_ring_polynomial(
    ring: &PrimeRingDescriptor,
    constant_term: u64,
) -> Result<RingPolynomial, Mp12TrapdoorError> {
    let mut coefficients = vec![0_u64; ring.degree().degree()];
    if let Some(first) = coefficients.first_mut() {
        *first = constant_term;
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(Mp12TrapdoorError::LatticeRing)
}

pub(super) fn descriptor_mismatch_err(
    expected: &Mp12GadgetDescriptor,
    actual: &Mp12GadgetDescriptor,
) -> Mp12TrapdoorError {
    Mp12TrapdoorError::GadgetDescriptorMismatch {
        expected_degree: expected.degree(),
        expected_modulus: expected.ring().modulus(),
        expected_rank: expected.module_rank(),
        expected_base: expected.gadget_base(),
        actual_degree: actual.degree(),
        actual_modulus: actual.ring().modulus(),
        actual_rank: actual.module_rank(),
        actual_base: actual.gadget_base(),
    }
}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    /// Constructs a deterministic [`Mp12TrapdoorEngine`] over injected `ring_capability` and `gaussian_capability`.
    #[must_use]
    pub fn new(params: Mp12TrapdoorEngineConstructorParams<R, G>) -> Self {
        Self {
            ring_capability: params.ring_capability,
            gaussian_capability: params.gaussian_capability,
        }
    }

    pub(super) fn sample_trapdoor_vector_by_distribution(
        &self,
        params: InternalTrapdoorVectorSampleParams,
        payload: SampleGaussianVectorPayload<'_>,
    ) -> Result<Vec<SignedPolynomial>, Mp12TrapdoorError> {
        match params.distribution {
            Mp12TrapdoorDistribution::ZeroCenteredGaussian { width } => self
                .gaussian_capability
                .sample_gaussian_vector(
                    SampleGaussianVectorParams {
                        degree: params.degree,
                        width,
                        polynomial_count: params.polynomial_count,
                        stream_counter: params.stream_counter,
                    },
                    payload,
                )
                .map(|r| r.polynomials)
                .map_err(Mp12TrapdoorError::DiscreteGaussian),
            Mp12TrapdoorDistribution::CenteredBinomialEta2 => self
                .gaussian_capability
                .sample_cbd2_vector(
                    SampleCbd2VectorParams {
                        degree: params.degree,
                        polynomial_count: params.polynomial_count,
                        stream_counter: params.stream_counter,
                    },
                    SampleCbd2VectorPayload {
                        seed: payload.seed,
                        domain_tag: payload.domain_tag,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map(|r| r.polynomials)
                .map_err(Mp12TrapdoorError::DiscreteGaussian),
            Mp12TrapdoorDistribution::UniformTernary => self
                .gaussian_capability
                .sample_uniform_ternary_vector(
                    SampleUniformTernaryVectorParams {
                        degree: params.degree,
                        polynomial_count: params.polynomial_count,
                        stream_counter: params.stream_counter,
                    },
                    SampleUniformTernaryVectorPayload {
                        seed: payload.seed,
                        domain_tag: payload.domain_tag,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map(|r| r.polynomials)
                .map_err(Mp12TrapdoorError::DiscreteGaussian),
        }
    }

    pub(super) fn expand_a_bar_prime_impl(
        &self,
        params: ExpandABarPrimeParams,
        payload: ExpandABarPrimePayload<'_>,
    ) -> ExpandABarPrimeReturn {
        validate_transcript_context(payload.transcript_context)?;
        let mut shake = Shake::v256();
        shake.update(b"CT-MP12-ABAR-V1");
        absorb_descriptor_and_context(&mut shake, &params.descriptor, payload.transcript_context);
        shake.update(payload.seed_a_bar);

        let nu = params.descriptor.module_rank();
        let ring = params.descriptor.ring();
        let mut a_bar_prime_rows = Vec::with_capacity(nu);
        for _ in 0..nu {
            let mut row = Vec::with_capacity(nu);
            for _ in 0..nu {
                row.push(sample_uniform_ring_polynomial_from_shake(&mut shake, ring)?);
            }
            a_bar_prime_rows.push(row);
        }
        Ok(ExpandABarPrimeSuccessReturn { a_bar_prime_rows })
    }

    /// Evaluates `A_0 * vec_signed mod p ∈ R_p^ν` in the NTT domain for any `vec_signed` of length `μ_0`.
    pub(super) fn eval_a0_times_signed_vector_ntt(
        &self,
        parity_matrix: &Mp12PublicParityMatrix,
        vec_signed: &[SignedPolynomial],
    ) -> Result<Vec<RingPolynomial>, Mp12TrapdoorError> {
        let descriptor = parity_matrix.descriptor();
        let ring = descriptor.ring().clone();
        let nu = descriptor.module_rank();
        let mu0 = descriptor.base_columns();
        let rest_count = mu0.saturating_sub(nu);

        let mut head_ring = Vec::with_capacity(nu);
        for poly in vec_signed.iter().take(nu) {
            let emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            head_ring.push(emb);
        }

        let mut rest_ntt: Vec<NttPolynomial> = Vec::with_capacity(rest_count);
        for poly in vec_signed.iter().skip(nu) {
            let emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let ntt = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: &emb },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .ntt_polynomial;
            rest_ntt.push(ntt);
        }

        let mut out = Vec::with_capacity(nu);
        for row_idx in 0..nu {
            let abar_row = parity_matrix.a_bar_prime_row(row_idx).unwrap_or(&[]);
            let agad_row = parity_matrix.a_gadget_row(row_idx).unwrap_or(&[]);
            let mut row_ntt: Vec<NttPolynomial> = Vec::with_capacity(rest_count);
            for entry in abar_row.iter().chain(agad_row.iter()) {
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: entry },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .ntt_polynomial;
                row_ntt.push(ntt);
            }
            let inner_ntt = self
                .ring_capability
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: &row_ntt,
                        rhs: &rest_ntt,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .inner_product;
            let rest_prod = self
                .ring_capability
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &inner_ntt,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let head_i =
                head_ring
                    .get(row_idx)
                    .ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
                        expected_rows: nu,
                        actual_rows: head_ring.len(),
                    })?;
            let sum = self
                .ring_capability
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: head_i,
                        rhs: &rest_prod,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .sum;
            out.push(sum);
        }
        Ok(out)
    }

    pub(super) fn gen_trap_impl(
        &self,
        params: GenTrapParams,
        payload: GenTrapPayload<'_>,
    ) -> GenTrapReturn {
        let actual_abs_bound = params.distribution.coefficient_tail_bound();
        if actual_abs_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
            return Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound,
            });
        }
        validate_seed_tag_context(payload.seed, payload.domain_tag, payload.transcript_context)?;

        let mut shake = Shake::v256();
        shake.update(b"CT-MP12-GENTRAP-ABAR-V1");
        absorb_descriptor_and_context(&mut shake, &params.descriptor, payload.transcript_context);
        let tag_len_u64 = u64::try_from(payload.domain_tag.len()).unwrap_or(0);
        shake.update(&tag_len_u64.to_le_bytes());
        shake.update(payload.domain_tag);
        let seed_bytes = payload.seed.expose_secret_bytes();
        let seed_len_u64 = u64::try_from(seed_bytes.len()).unwrap_or(0);
        shake.update(&seed_len_u64.to_le_bytes());
        shake.update(seed_bytes);
        let mut seed_a_bar = [0_u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH];
        shake.squeeze(&mut seed_a_bar);

        let a_bar_prime_rows = self
            .expand_a_bar_prime_impl(
                ExpandABarPrimeParams {
                    descriptor: params.descriptor.clone(),
                },
                ExpandABarPrimePayload {
                    seed_a_bar: &seed_a_bar,
                    transcript_context: payload.transcript_context,
                },
            )?
            .a_bar_prime_rows;

        let nu = params.descriptor.module_rank();
        let two_nu = params.descriptor.semi_random_columns();
        let tau = params.descriptor.gadget_digits();
        let w = params.descriptor.gadget_columns();
        let degree = params.descriptor.degree();
        let ring = params.descriptor.ring().clone();

        let mut r0_rows = Vec::with_capacity(two_nu);
        for row_idx in 0..two_nu {
            let counter = u64::try_from(row_idx).unwrap_or(0);
            match self.sample_trapdoor_vector_by_distribution(
                InternalTrapdoorVectorSampleParams {
                    degree,
                    distribution: params.distribution,
                    polynomial_count: w,
                    stream_counter: counter,
                },
                SampleGaussianVectorPayload {
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                },
            ) {
                Ok(row) => r0_rows.push(row),
                Err(err) => {
                    r0_rows.clear();
                    seed_a_bar.zeroize();
                    return Err(err);
                }
            }
        }

        let build_gadget_rows = || -> Result<Vec<Vec<RingPolynomial>>, Mp12TrapdoorError> {
            let mut abar_ntt: Vec<Vec<NttPolynomial>> = Vec::with_capacity(nu);
            for row in &a_bar_prime_rows {
                let mut ntt_row = Vec::with_capacity(nu);
                for entry in row {
                    let ntt = self
                        .ring_capability
                        .ntt_forward(
                            NttForwardParams { ring: ring.clone() },
                            NttForwardPayload { polynomial: entry },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .ntt_polynomial;
                    ntt_row.push(ntt);
                }
                abar_ntt.push(ntt_row);
            }

            let mut r0_bot_col_ntt: Vec<Vec<NttPolynomial>> = Vec::with_capacity(w);
            for col_idx in 0..w {
                let mut col_ntt = Vec::with_capacity(nu);
                for bot_idx in 0..nu {
                    let row_pos = nu.saturating_add(bot_idx);
                    let r0_poly = r0_rows.get(row_pos).and_then(|r| r.get(col_idx)).ok_or(
                        Mp12TrapdoorError::MatrixColumnCountMismatch {
                            row_index: row_pos,
                            expected_columns: w,
                            actual_columns: 0,
                        },
                    )?;
                    let emb = self
                        .ring_capability
                        .embed_signed(
                            EmbedSignedParams { ring: ring.clone() },
                            EmbedSignedPayload {
                                polynomial: r0_poly,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .polynomial;
                    let ntt = self
                        .ring_capability
                        .ntt_forward(
                            NttForwardParams { ring: ring.clone() },
                            NttForwardPayload { polynomial: &emb },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .ntt_polynomial;
                    col_ntt.push(ntt);
                }
                r0_bot_col_ntt.push(col_ntt);
            }

            let zero_poly = constant_ring_polynomial(&ring, 0)?;
            let mut a_gadget_rows = Vec::with_capacity(nu);
            for row_idx in 0..nu {
                let mut gad_row = Vec::with_capacity(w);
                let abar_row_ntt = abar_ntt.get(row_idx).map_or(&[][..], Vec::as_slice);
                for col_idx in 0..w {
                    let bot_col_ntt = r0_bot_col_ntt.get(col_idx).map_or(&[][..], Vec::as_slice);
                    let inner_ntt = self
                        .ring_capability
                        .ntt_inner_product(
                            NttInnerProductParams { ring: ring.clone() },
                            NttInnerProductPayload {
                                lhs: abar_row_ntt,
                                rhs: bot_col_ntt,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .inner_product;
                    let prod_bot = self
                        .ring_capability
                        .ntt_inverse(
                            NttInverseParams { ring: ring.clone() },
                            NttInversePayload {
                                ntt_polynomial: &inner_ntt,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .polynomial;
                    let top_signed = r0_rows.get(row_idx).and_then(|r| r.get(col_idx)).ok_or(
                        Mp12TrapdoorError::MatrixColumnCountMismatch {
                            row_index: row_idx,
                            expected_columns: w,
                            actual_columns: 0,
                        },
                    )?;
                    let top_ring = self
                        .ring_capability
                        .embed_signed(
                            EmbedSignedParams { ring: ring.clone() },
                            EmbedSignedPayload {
                                polynomial: top_signed,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .polynomial;
                    let masked = self
                        .ring_capability
                        .add_mod(
                            RingAddModParams { ring: ring.clone() },
                            RingAddModPayload {
                                lhs: &top_ring,
                                rhs: &prod_bot,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .sum;
                    let block_idx = col_idx.checked_div(tau).unwrap_or(0);
                    let digit_idx = col_idx.checked_rem(tau).unwrap_or(0);
                    let g_entry = if block_idx == row_idx {
                        let pow_val = params
                            .descriptor
                            .gadget_powers()
                            .get(digit_idx)
                            .copied()
                            .unwrap_or(0);
                        constant_ring_polynomial(&ring, pow_val)?
                    } else {
                        zero_poly.clone()
                    };
                    let gad_entry = self
                        .ring_capability
                        .sub_mod(
                            RingSubModParams { ring: ring.clone() },
                            RingSubModPayload {
                                lhs: &g_entry,
                                rhs: &masked,
                            },
                        )
                        .map_err(Mp12TrapdoorError::LatticeRing)?
                        .difference;
                    gad_row.push(gad_entry);
                }
                a_gadget_rows.push(gad_row);
            }
            Ok(a_gadget_rows)
        };

        let a_gadget_rows = match build_gadget_rows() {
            Ok(rows) => rows,
            Err(err) => {
                r0_rows.clear();
                seed_a_bar.zeroize();
                return Err(err);
            }
        };

        let parity_matrix =
            Mp12PublicParityMatrix::try_new(Mp12PublicParityMatrixConstructorParams {
                descriptor: params.descriptor.clone(),
                seed_a_bar,
                a_bar_prime_rows,
                a_gadget_rows,
            })?;
        let trapdoor = Mp12TrapdoorSecret::try_new(Mp12TrapdoorSecretConstructorParams {
            descriptor: params.descriptor,
            distribution: params.distribution,
            seed_a_bar,
            r0_rows,
        })?;
        Ok(GenTrapSuccessReturn {
            parity_matrix,
            trapdoor,
        })
    }
}
