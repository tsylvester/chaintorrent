//! `R_Z`-erased linear (`CR-07`, `E93`) and Planted-Bézout `(1 + f g, f)` (`E94`) 2-column homogeneous kernel-hint
//! generation and verification for [`super::Mp12TrapdoorEngine`].

use tiny_keccak::{Hasher, Shake};

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, SampleFixedWeightTernaryVectorParams,
    SampleFixedWeightTernaryVectorPayload, SampleGaussianVectorPayload,
};
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, RingMultiplyParams,
    RingMultiplyPayload, RingNegModParams, RingNegModPayload, RingPolynomial, RingSubModParams,
    RingSubModPayload, SignedAddParams, SignedAddPayload, SignedConjugateParams,
    SignedConjugatePayload, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::cyclotomic_q30::eval_self_adjoint_gram_bounds_q30;
use super::descriptors::check_signed_degree_match;
use super::gentrap_and_hints::{
    absorb_descriptor_and_context, sample_uniform_ring_polynomial_from_shake,
    validate_seed_tag_context,
};
use super::interface::{
    InternalTrapdoorVectorSampleParams, MAX_BEZOUT_SPECTRAL_TRIALS, MAX_TRAPDOOR_COEFF_ABS_BOUND,
    Mp12ErasedRzHintBundle, Mp12ErasedRzHintBundleConstructorParams, Mp12PlantedBezoutHintBundle,
    Mp12PlantedBezoutHintBundleConstructorParams, Mp12TrapdoorError,
};
use super::interface_ops::{
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload,
    GenerateErasedRzHintColumnsReturn, GenerateErasedRzHintColumnsSuccessReturn,
    Mp12TrapdoorEngine, PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload,
    PlantBezoutHintColumnsReturn, PlantBezoutHintColumnsSuccessReturn,
};

fn constant_signed_polynomial(
    degree: crate::ntt_ring::CyclotomicDegree,
    constant_term: i64,
) -> Result<SignedPolynomial, Mp12TrapdoorError> {
    let mut coefficients = vec![0_i64; degree.degree()];
    if let Some(first) = coefficients.first_mut() {
        *first = constant_term;
    }
    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree,
        coefficients,
    })
    .map_err(Mp12TrapdoorError::LatticeRing)
}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    pub(super) fn generate_erased_rz_hint_columns_impl(
        &self,
        params: GenerateErasedRzHintColumnsParams,
        payload: GenerateErasedRzHintColumnsPayload<'_>,
    ) -> GenerateErasedRzHintColumnsReturn {
        let actual_abs_bound = params.rz_distribution.coefficient_tail_bound();
        if actual_abs_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
            return Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound,
            });
        }
        let descriptor = payload.parity_matrix.descriptor();
        let degree = descriptor.degree();
        check_signed_degree_match(degree, payload.m2)?;
        validate_seed_tag_context(
            payload.rz_seed,
            payload.domain_tag,
            payload.transcript_context,
        )?;

        let mu0 = descriptor.base_columns();
        let ring = descriptor.ring().clone();

        let framing_payload = SampleGaussianVectorPayload {
            seed: payload.rz_seed,
            domain_tag: payload.domain_tag,
            transcript_context: payload.transcript_context,
        };
        let mut rz_col0 = self.sample_trapdoor_vector_by_distribution(
            InternalTrapdoorVectorSampleParams {
                degree,
                distribution: params.rz_distribution,
                polynomial_count: mu0,
                stream_counter: 0,
            },
            framing_payload,
        )?;
        let mut rz_col1 = match self.sample_trapdoor_vector_by_distribution(
            InternalTrapdoorVectorSampleParams {
                degree,
                distribution: params.rz_distribution,
                polynomial_count: mu0,
                stream_counter: 1,
            },
            framing_payload,
        ) {
            Ok(col) => col,
            Err(err) => {
                rz_col0.clear();
                return Err(err);
            }
        };

        let a0_rz0 = match self.eval_a0_times_signed_vector_ntt(payload.parity_matrix, &rz_col0) {
            Ok(v) => v,
            Err(err) => {
                rz_col0.clear();
                rz_col1.clear();
                return Err(err);
            }
        };
        let a0_rz1 = match self.eval_a0_times_signed_vector_ntt(payload.parity_matrix, &rz_col1) {
            Ok(v) => v,
            Err(err) => {
                rz_col0.clear();
                rz_col1.clear();
                return Err(err);
            }
        };

        let mut a1_col0 = Vec::with_capacity(descriptor.module_rank());
        for entry in &a0_rz0 {
            match self.ring_capability.neg_mod(
                RingNegModParams { ring: ring.clone() },
                RingNegModPayload { polynomial: entry },
            ) {
                Ok(neg) => a1_col0.push(neg.negated),
                Err(err) => {
                    rz_col0.clear();
                    rz_col1.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            }
        }
        let mut a1_col1 = Vec::with_capacity(descriptor.module_rank());
        for entry in &a0_rz1 {
            match self.ring_capability.neg_mod(
                RingNegModParams { ring: ring.clone() },
                RingNegModPayload { polynomial: entry },
            ) {
                Ok(neg) => a1_col1.push(neg.negated),
                Err(err) => {
                    rz_col0.clear();
                    rz_col1.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            }
        }

        let mut z_top = Vec::with_capacity(mu0);
        for k in 0..mu0 {
            let Some(r0_k) = rz_col0.get(k) else {
                rz_col0.clear();
                rz_col1.clear();
                return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                    expected_rows: mu0,
                    actual_rows: k,
                });
            };
            let Some(r1_k) = rz_col1.get(k) else {
                rz_col0.clear();
                rz_col1.clear();
                return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                    expected_rows: mu0,
                    actual_rows: k,
                });
            };
            let two_r0 = match self.ring_capability.signed_add(
                SignedAddParams { degree },
                SignedAddPayload {
                    lhs: r0_k,
                    rhs: r0_k,
                },
            ) {
                Ok(res) => res.sum,
                Err(err) => {
                    rz_col0.clear();
                    rz_col1.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            };
            let r1_m2 = match self.ring_capability.signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: r1_k,
                    rhs: payload.m2,
                },
            ) {
                Ok(res) => res.product,
                Err(err) => {
                    rz_col0.clear();
                    rz_col1.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            };
            match self.ring_capability.signed_add(
                SignedAddParams { degree },
                SignedAddPayload {
                    lhs: &two_r0,
                    rhs: &r1_m2,
                },
            ) {
                Ok(res) => z_top.push(res.sum),
                Err(err) => {
                    rz_col0.clear();
                    rz_col1.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            }
        }

        // Immediately scrub and drop R_Z columns so zero R_Z material survives.
        rz_col0.clear();
        rz_col1.clear();

        let hint_bundle =
            Mp12ErasedRzHintBundle::try_new(Mp12ErasedRzHintBundleConstructorParams {
                descriptor: descriptor.clone(),
                a1_columns: vec![a1_col0, a1_col1],
                z_top,
                m2: payload.m2.clone(),
            })?;
        Ok(GenerateErasedRzHintColumnsSuccessReturn { hint_bundle })
    }

    fn accumulate_self_adjoint_gram_term(
        &self,
        degree: crate::ntt_ring::CyclotomicDegree,
        acc: &SignedPolynomial,
        term: &SignedPolynomial,
    ) -> Result<SignedPolynomial, Mp12TrapdoorError> {
        let conj = self
            .ring_capability
            .signed_conjugate(
                SignedConjugateParams { degree },
                SignedConjugatePayload { polynomial: term },
            )
            .map_err(Mp12TrapdoorError::LatticeRing)?
            .conjugated;
        let sq = self
            .ring_capability
            .signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: &conj,
                    rhs: term,
                },
            )
            .map_err(Mp12TrapdoorError::LatticeRing)?
            .product;
        self.ring_capability
            .signed_add(
                SignedAddParams { degree },
                SignedAddPayload { lhs: acc, rhs: &sq },
            )
            .map(|r| r.sum)
            .map_err(Mp12TrapdoorError::LatticeRing)
    }

    pub(super) fn plant_bezout_hint_columns_impl(
        &self,
        params: PlantBezoutHintColumnsParams,
        payload: PlantBezoutHintColumnsPayload<'_>,
    ) -> PlantBezoutHintColumnsReturn {
        let descriptor = payload.parity_matrix.descriptor();
        let degree = descriptor.degree();
        let max_weight = degree.degree();
        if params.d_tilde_ternary_weight == 0 || params.d_tilde_ternary_weight > max_weight {
            return Err(Mp12TrapdoorError::BezoutWeightOutOfBounds {
                min_weight: 1,
                max_weight,
                actual_weight: params.d_tilde_ternary_weight,
            });
        }
        if params.fg_ternary_weight == 0 || params.fg_ternary_weight > max_weight {
            return Err(Mp12TrapdoorError::BezoutWeightOutOfBounds {
                min_weight: 1,
                max_weight,
                actual_weight: params.fg_ternary_weight,
            });
        }
        if params.max_trials == 0 || params.max_trials > MAX_BEZOUT_SPECTRAL_TRIALS {
            return Err(Mp12TrapdoorError::BezoutTrialBudgetOutOfBounds {
                min_trials: 1,
                max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
                actual_trials: params.max_trials,
            });
        }
        validate_seed_tag_context(payload.seed, payload.domain_tag, payload.transcript_context)?;

        let mu0 = descriptor.base_columns();
        let nu = descriptor.module_rank();
        let ring = descriptor.ring().clone();
        let one_signed = constant_signed_polynomial(degree, 1)?;
        let zero_signed = constant_signed_polynomial(degree, 0)?;

        for trial_idx in 0..params.max_trials {
            let stream_base = u64::from(trial_idx).saturating_mul(2);
            let mut d_tilde = self
                .gaussian_capability
                .sample_fixed_weight_ternary_vector(
                    SampleFixedWeightTernaryVectorParams {
                        degree,
                        ternary_weight: params.d_tilde_ternary_weight,
                        polynomial_count: mu0,
                        stream_counter: stream_base,
                    },
                    SampleFixedWeightTernaryVectorPayload {
                        seed: payload.seed,
                        domain_tag: payload.domain_tag,
                        transcript_context: payload.transcript_context,
                    },
                )
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?
                .polynomials;

            let mut fg_vec = match self.gaussian_capability.sample_fixed_weight_ternary_vector(
                SampleFixedWeightTernaryVectorParams {
                    degree,
                    ternary_weight: params.fg_ternary_weight,
                    polynomial_count: 2,
                    stream_counter: stream_base.saturating_add(1),
                },
                SampleFixedWeightTernaryVectorPayload {
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                },
            ) {
                Ok(res) => res.polynomials,
                Err(err) => {
                    d_tilde.clear();
                    return Err(Mp12TrapdoorError::DiscreteGaussian(err));
                }
            };

            let g_poly = fg_vec.pop().unwrap_or_else(|| zero_signed.clone());
            let f_poly = fg_vec.pop().unwrap_or_else(|| zero_signed.clone());
            let fg_prod = self
                .ring_capability
                .signed_negacyclic_mul(
                    SignedNegacyclicMulParams { degree },
                    SignedNegacyclicMulPayload {
                        lhs: &f_poly,
                        rhs: &g_poly,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .product;
            let one_plus_fg = self
                .ring_capability
                .signed_add(
                    SignedAddParams { degree },
                    SignedAddPayload {
                        lhs: &one_signed,
                        rhs: &fg_prod,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .sum;

            let mut gram = zero_signed.clone();
            for poly in &d_tilde {
                gram = self.accumulate_self_adjoint_gram_term(degree, &gram, poly)?;
            }
            gram = self.accumulate_self_adjoint_gram_term(degree, &gram, &one_plus_fg)?;
            gram = self.accumulate_self_adjoint_gram_term(degree, &gram, &f_poly)?;

            let spectrum = eval_self_adjoint_gram_bounds_q30(&gram);
            let ratio_ok = if spectrum.min_q30 <= 0 {
                false
            } else if let Some(bound) = params.spectral_ratio_bound {
                let lhs = spectrum
                    .max_q30
                    .checked_mul(i128::from(bound.denominator()));
                let rhs = spectrum.min_q30.checked_mul(i128::from(bound.numerator()));
                matches!((lhs, rhs), (Some(l), Some(r)) if l <= r)
            } else {
                true
            };

            if !ratio_ok {
                d_tilde.clear();
                drop(f_poly);
                drop(g_poly);
                drop(one_plus_fg);
                drop(gram);
                continue;
            }

            // Candidate accepted: form A_1 = [(-A_0 d_tilde + f z_rand) mod p, (g A_0 d_tilde - (1 + f g) z_rand) mod p].
            let u_tilde = self.eval_a0_times_signed_vector_ntt(payload.parity_matrix, &d_tilde)?;
            let f_mod = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &f_poly,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let g_mod = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &g_poly,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            // Drop secret g immediately once g_mod is formed.
            drop(g_poly);

            let one_plus_fg_mod = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &one_plus_fg,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;

            let mut shake = Shake::v256();
            shake.update(b"CT-MP12-BEZOUT-ZRAND-V1");
            absorb_descriptor_and_context(&mut shake, descriptor, payload.transcript_context);
            let tag_len_u64 = u64::try_from(payload.domain_tag.len()).unwrap_or(0);
            shake.update(&tag_len_u64.to_le_bytes());
            shake.update(payload.domain_tag);
            shake.update(&u64::from(trial_idx).to_le_bytes());
            let seed_bytes = payload.seed.expose_secret_bytes();
            let seed_len_u64 = u64::try_from(seed_bytes.len()).unwrap_or(0);
            shake.update(&seed_len_u64.to_le_bytes());
            shake.update(seed_bytes);

            let mut z_rand: Vec<RingPolynomial> = Vec::with_capacity(nu);
            for _ in 0..nu {
                z_rand.push(sample_uniform_ring_polynomial_from_shake(
                    &mut shake, &ring,
                )?);
            }

            let mut col0 = Vec::with_capacity(nu);
            let mut col1 = Vec::with_capacity(nu);
            for row_idx in 0..nu {
                let Some(u_row) = u_tilde.get(row_idx) else {
                    z_rand.clear();
                    return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                        expected_rows: nu,
                        actual_rows: row_idx,
                    });
                };
                let Some(z_row) = z_rand.get(row_idx) else {
                    z_rand.clear();
                    return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                        expected_rows: nu,
                        actual_rows: row_idx,
                    });
                };
                let f_z = self
                    .ring_capability
                    .multiply_polynomials(
                        RingMultiplyParams { ring: ring.clone() },
                        RingMultiplyPayload {
                            lhs: &f_mod,
                            rhs: z_row,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                let a_col0_row = self
                    .ring_capability
                    .sub_mod(
                        RingSubModParams { ring: ring.clone() },
                        RingSubModPayload {
                            lhs: &f_z,
                            rhs: u_row,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .difference;

                let g_u = self
                    .ring_capability
                    .multiply_polynomials(
                        RingMultiplyParams { ring: ring.clone() },
                        RingMultiplyPayload {
                            lhs: &g_mod,
                            rhs: u_row,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                let opfg_z = self
                    .ring_capability
                    .multiply_polynomials(
                        RingMultiplyParams { ring: ring.clone() },
                        RingMultiplyPayload {
                            lhs: &one_plus_fg_mod,
                            rhs: z_row,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .product;
                let a_col1_row = self
                    .ring_capability
                    .sub_mod(
                        RingSubModParams { ring: ring.clone() },
                        RingSubModPayload {
                            lhs: &g_u,
                            rhs: &opfg_z,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .difference;

                col0.push(a_col0_row);
                col1.push(a_col1_row);
            }

            // Scrub and drop transient z_rand and g_mod immediately.
            z_rand.clear();
            drop(g_mod);

            let hint_bundle = Mp12PlantedBezoutHintBundle::try_new(
                Mp12PlantedBezoutHintBundleConstructorParams {
                    descriptor: descriptor.clone(),
                    a1_columns: vec![col0, col1],
                    d_tilde,
                    bezout_one_plus_fg: one_plus_fg,
                    bezout_f: f_poly,
                    gram_polynomial: gram,
                },
            )?;
            return Ok(PlantBezoutHintColumnsSuccessReturn {
                hint_bundle,
                trials_used: trial_idx.saturating_add(1),
            });
        }

        Err(Mp12TrapdoorError::SpectralFlatnessTrialBudgetExhausted {
            trials_attempted: params.max_trials,
        })
    }
}
