//! [`super::DiscreteGaussianEngine`] constructor, constant-time `CBD_2` and uniform / fixed-weight ternary
//! polynomial samplers, and [`super::IDiscreteGaussianCapability`] implementation.

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use tiny_keccak::Xof;
use zeroize::Zeroize;

use crate::ntt_ring::{
    CyclotomicDegree, MAX_MODULE_DIMENSION, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::fixed_point_ct::{ct_lemire_cdf_target, parse_u256_le};
use super::gaussian_samplers::{
    GaussianSamplerPlan, ZeroCenteredDrawContext, sample_coset_batch_impl,
    sample_zero_centered_polynomial_with_plan,
};
use super::interface::{
    CosetScalarSample, CosetScalarSampleConstructorParams, DiscreteDistributionKind,
    DiscreteGaussianError,
};
use super::interface_ops::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, IDiscreteGaussianCapability,
    SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload, SampleCbd2PolynomialReturn,
    SampleCbd2PolynomialSuccessReturn, SampleCbd2VectorParams, SampleCbd2VectorPayload,
    SampleCbd2VectorReturn, SampleCbd2VectorSuccessReturn, SampleCosetPolynomialParams,
    SampleCosetPolynomialPayload, SampleCosetPolynomialReturn, SampleCosetPolynomialSuccessReturn,
    SampleCosetScalarParams, SampleCosetScalarPayload, SampleCosetScalarReturn,
    SampleCosetScalarSuccessReturn, SampleCosetScalarsParams, SampleCosetScalarsPayload,
    SampleCosetScalarsReturn, SampleCosetScalarsSuccessReturn,
    SampleFixedWeightTernaryPolynomialParams, SampleFixedWeightTernaryPolynomialPayload,
    SampleFixedWeightTernaryPolynomialReturn, SampleFixedWeightTernaryPolynomialSuccessReturn,
    SampleFixedWeightTernaryVectorParams, SampleFixedWeightTernaryVectorPayload,
    SampleFixedWeightTernaryVectorReturn, SampleFixedWeightTernaryVectorSuccessReturn,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
    SampleGaussianPolynomialReturn, SampleGaussianPolynomialSuccessReturn,
    SampleGaussianVectorParams, SampleGaussianVectorPayload, SampleGaussianVectorReturn,
    SampleGaussianVectorSuccessReturn, SampleUniformTernaryPolynomialParams,
    SampleUniformTernaryPolynomialPayload, SampleUniformTernaryPolynomialReturn,
    SampleUniformTernaryPolynomialSuccessReturn, SampleUniformTernaryVectorParams,
    SampleUniformTernaryVectorPayload, SampleUniformTernaryVectorReturn,
    SampleUniformTernaryVectorSuccessReturn,
};
use super::transcript_framing::{
    FramingMetadata, VectorFramingSlot, init_shake256_sampler, validate_framing_inputs,
};

const TERNARY_THRESHOLD_ONE_THIRD: [u64; 4] = [0x5555_5555_5555_5555_u64; 4];
const TERNARY_THRESHOLD_TWO_THIRDS: [u64; 4] = [0xAAAA_AAAA_AAAA_AAAA_u64; 4];

impl DiscreteGaussianEngine {
    /// Constructs the stateless deterministic constant-time [`IDiscreteGaussianCapability`] implementation.
    #[must_use]
    pub const fn new(_params: DiscreteGaussianEngineConstructorParams) -> Self {
        Self { _private: () }
    }
}

fn check_module_dimension(polynomial_count: usize) -> Result<(), DiscreteGaussianError> {
    if polynomial_count == 0 || polynomial_count > MAX_MODULE_DIMENSION {
        return Err(DiscreteGaussianError::ModuleDimensionOutOfBounds {
            min_dimension: 1,
            max_dimension: MAX_MODULE_DIMENSION,
            actual_dimension: polynomial_count,
        });
    }
    Ok(())
}

#[inline]
fn eval_cbd2_nibble(nibble: u8) -> i64 {
    let a0 = i64::from(nibble & 1);
    let a1 = i64::from(nibble.wrapping_shr(1) & 1);
    let b0 = i64::from(nibble.wrapping_shr(2) & 1);
    let b1 = i64::from(nibble.wrapping_shr(3) & 1);
    a0.wrapping_add(a1).wrapping_sub(b0.wrapping_add(b1))
}

#[inline]
fn ct_lt_u256(lhs: &[u64; 4], rhs: &[u64; 4]) -> Choice {
    let mut borrow: u128 = 0;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        let diff = u128::from(a)
            .wrapping_sub(u128::from(b))
            .wrapping_sub(borrow);
        borrow = diff.wrapping_shr(127) & 1;
    }
    Choice::from(u8::try_from(borrow).unwrap_or(0))
}

struct SimplePolyDrawContext<'a> {
    degree: CyclotomicDegree,
    vector_slot: VectorFramingSlot,
    stream_counter: u64,
    seed: &'a SecretWrapper,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
}

fn sample_cbd2_in_slot(
    ctx: &SimplePolyDrawContext<'_>,
) -> Result<SignedPolynomial, DiscreteGaussianError> {
    let deg_u32 = u32::try_from(ctx.degree.degree()).unwrap_or(0);
    let param_bytes = deg_u32.to_le_bytes();
    let mut shake = init_shake256_sampler(&FramingMetadata {
        kind: DiscreteDistributionKind::CenteredBinomialEta2,
        parameter_bytes: &param_bytes,
        vector_slot: ctx.vector_slot,
        stream_counter: ctx.stream_counter,
        seed: ctx.seed,
        domain_tag: ctx.domain_tag,
        transcript_context: ctx.transcript_context,
    });

    let d = ctx.degree.degree();
    let half_d = d.wrapping_shr(1);
    let mut xof_bytes = vec![0_u8; half_d];
    shake.squeeze(&mut xof_bytes);

    let mut coefficients = Vec::with_capacity(d);
    for &byte in &xof_bytes {
        coefficients.push(eval_cbd2_nibble(byte & 0x0F));
        coefficients.push(eval_cbd2_nibble(byte.wrapping_shr(4) & 0x0F));
    }
    xof_bytes.as_mut_slice().zeroize();
    xof_bytes.zeroize();

    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: ctx.degree,
        coefficients,
    })
    .map_err(DiscreteGaussianError::LatticeRing)
}

fn sample_uniform_ternary_in_slot(
    ctx: &SimplePolyDrawContext<'_>,
) -> Result<SignedPolynomial, DiscreteGaussianError> {
    let deg_u32 = u32::try_from(ctx.degree.degree()).unwrap_or(0);
    let param_bytes = deg_u32.to_le_bytes();
    let mut shake = init_shake256_sampler(&FramingMetadata {
        kind: DiscreteDistributionKind::UniformTernary,
        parameter_bytes: &param_bytes,
        vector_slot: ctx.vector_slot,
        stream_counter: ctx.stream_counter,
        seed: ctx.seed,
        domain_tag: ctx.domain_tag,
        transcript_context: ctx.transcript_context,
    });

    let d = ctx.degree.degree();
    let mut coefficients = Vec::with_capacity(d);
    let mut draw_bytes = [0_u8; 32];
    for _ in 0..d {
        shake.squeeze(&mut draw_bytes);
        let mut word = parse_u256_le(&draw_bytes);
        let lt_t1 = ct_lt_u256(&word, &TERNARY_THRESHOLD_ONE_THIRD);
        let lt_t2 = ct_lt_u256(&word, &TERNARY_THRESHOLD_TWO_THIRDS);
        let mut val: i64 = 1;
        val = i64::conditional_select(&val, &0_i64, lt_t2);
        val = i64::conditional_select(&val, &(-1_i64), lt_t1);
        coefficients.push(val);
        word.zeroize();
    }
    draw_bytes.zeroize();

    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: ctx.degree,
        coefficients,
    })
    .map_err(DiscreteGaussianError::LatticeRing)
}

fn sample_fixed_weight_ternary_in_slot(
    ctx: &SimplePolyDrawContext<'_>,
    ternary_weight: usize,
) -> Result<SignedPolynomial, DiscreteGaussianError> {
    let d = ctx.degree.degree();
    let mut param_bytes = [0_u8; 8];
    param_bytes[0..4].copy_from_slice(&u32::try_from(d).unwrap_or(0).to_le_bytes());
    param_bytes[4..8].copy_from_slice(&u32::try_from(ternary_weight).unwrap_or(0).to_le_bytes());

    let mut shake = init_shake256_sampler(&FramingMetadata {
        kind: DiscreteDistributionKind::FixedWeightTernary,
        parameter_bytes: &param_bytes,
        vector_slot: ctx.vector_slot,
        stream_counter: ctx.stream_counter,
        seed: ctx.seed,
        domain_tag: ctx.domain_tag,
        transcript_context: ctx.transcript_context,
    });

    let mut sign_bytes = [0_u8; 32];
    shake.squeeze(&mut sign_bytes);
    let mut coefficients = vec![0_i64; d];
    for (idx, slot) in coefficients.iter_mut().enumerate() {
        let byte_idx = idx.wrapping_shr(3);
        let bit_idx = u32::try_from(idx & 7).unwrap_or(0);
        let sign_bit = sign_bytes
            .get(byte_idx)
            .copied()
            .unwrap_or(0)
            .wrapping_shr(bit_idx)
            & 1;
        let sign_val = i64::conditional_select(&(-1_i64), &1_i64, Choice::from(sign_bit));
        if idx < ternary_weight {
            *slot = sign_val;
        }
    }
    sign_bytes.zeroize();

    let mut index_bytes = [0_u8; 32];
    for step in 1..d {
        let i = d.saturating_sub(step);
        shake.squeeze(&mut index_bytes);
        let bound_u128 = u128::from(u64::try_from(i.saturating_add(1)).unwrap_or(1));
        let mut target_j = ct_lemire_cdf_target(&index_bytes, bound_u128);
        let mut j_u64 = u64::try_from(target_j).unwrap_or(0);

        let mut slot_i = coefficients.get(i).copied().unwrap_or(0);
        for (k, coeff_k) in coefficients.iter_mut().take(i).enumerate() {
            let k_u64 = u64::try_from(k).unwrap_or(0);
            let match_k = k_u64.ct_eq(&j_u64);
            i64::conditional_swap(&mut slot_i, coeff_k, match_k);
        }
        if let Some(dest) = coefficients.get_mut(i) {
            *dest = slot_i;
        }
        target_j.zeroize();
        j_u64.zeroize();
        slot_i.zeroize();
    }
    index_bytes.zeroize();

    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: ctx.degree,
        coefficients,
    })
    .map_err(DiscreteGaussianError::LatticeRing)
}

impl IDiscreteGaussianCapability for DiscreteGaussianEngine {
    fn sample_gaussian_polynomial(
        &self,
        params: SampleGaussianPolynomialParams,
        payload: SampleGaussianPolynomialPayload<'_>,
    ) -> SampleGaussianPolynomialReturn {
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let plan = GaussianSamplerPlan::for_width(params.width, true);
        let polynomial = sample_zero_centered_polynomial_with_plan(
            &ZeroCenteredDrawContext {
                degree: params.degree,
                width: params.width,
                vector_slot: VectorFramingSlot::Single,
                stream_counter: params.stream_counter,
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            },
            &plan,
        )?;
        Ok(SampleGaussianPolynomialSuccessReturn { polynomial })
    }

    fn sample_gaussian_vector(
        &self,
        params: SampleGaussianVectorParams,
        payload: SampleGaussianVectorPayload<'_>,
    ) -> SampleGaussianVectorReturn {
        check_module_dimension(params.polynomial_count)?;
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let plan = GaussianSamplerPlan::for_width(params.width, true);
        let mut polynomials = Vec::with_capacity(params.polynomial_count);
        for index in 0..params.polynomial_count {
            let poly = sample_zero_centered_polynomial_with_plan(
                &ZeroCenteredDrawContext {
                    degree: params.degree,
                    width: params.width,
                    vector_slot: VectorFramingSlot::Vector {
                        count: params.polynomial_count,
                        index,
                    },
                    stream_counter: params.stream_counter,
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                },
                &plan,
            )?;
            polynomials.push(poly);
        }
        Ok(SampleGaussianVectorSuccessReturn { polynomials })
    }

    fn sample_coset_scalar(
        &self,
        params: SampleCosetScalarParams,
        payload: SampleCosetScalarPayload<'_>,
    ) -> SampleCosetScalarReturn {
        let batch = self
            .sample_coset_scalars(
                SampleCosetScalarsParams {
                    width: params.width,
                    stream_counter: params.stream_counter,
                },
                SampleCosetScalarsPayload {
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                    coset_centers: std::slice::from_ref(payload.coset_center),
                },
            )?
            .samples;
        let mut raw_val = batch.samples().first().copied().unwrap_or(0);
        let sample =
            CosetScalarSample::try_new(CosetScalarSampleConstructorParams { value: raw_val })?;
        raw_val.zeroize();
        Ok(SampleCosetScalarSuccessReturn { sample })
    }

    fn sample_coset_scalars(
        &self,
        params: SampleCosetScalarsParams,
        payload: SampleCosetScalarsPayload<'_>,
    ) -> SampleCosetScalarsReturn {
        let samples = sample_coset_batch_impl(
            params.width,
            params.stream_counter,
            payload.seed,
            payload.domain_tag,
            payload.transcript_context,
            payload.coset_centers,
        )?;
        Ok(SampleCosetScalarsSuccessReturn { samples })
    }

    fn sample_coset_polynomial(
        &self,
        params: SampleCosetPolynomialParams,
        payload: SampleCosetPolynomialPayload<'_>,
    ) -> SampleCosetPolynomialReturn {
        let expected_count = params.degree.degree();
        let actual_count = payload.coset_centers.len();
        if actual_count != expected_count {
            return Err(DiscreteGaussianError::CosetCenterCountMismatch {
                expected_count,
                actual_count,
            });
        }
        let batch = self
            .sample_coset_scalars(
                SampleCosetScalarsParams {
                    width: params.width,
                    stream_counter: params.stream_counter,
                },
                SampleCosetScalarsPayload {
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                    coset_centers: payload.coset_centers,
                },
            )?
            .samples;
        let coefficients = batch.samples().to_vec();
        let polynomial = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })
        .map_err(DiscreteGaussianError::LatticeRing)?;
        Ok(SampleCosetPolynomialSuccessReturn { polynomial })
    }

    fn sample_cbd2_polynomial(
        &self,
        params: SampleCbd2PolynomialParams,
        payload: SampleCbd2PolynomialPayload<'_>,
    ) -> SampleCbd2PolynomialReturn {
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let polynomial = sample_cbd2_in_slot(&SimplePolyDrawContext {
            degree: params.degree,
            vector_slot: VectorFramingSlot::Single,
            stream_counter: params.stream_counter,
            seed: payload.seed,
            domain_tag: payload.domain_tag,
            transcript_context: payload.transcript_context,
        })?;
        Ok(SampleCbd2PolynomialSuccessReturn { polynomial })
    }

    fn sample_cbd2_vector(
        &self,
        params: SampleCbd2VectorParams,
        payload: SampleCbd2VectorPayload<'_>,
    ) -> SampleCbd2VectorReturn {
        check_module_dimension(params.polynomial_count)?;
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let mut polynomials = Vec::with_capacity(params.polynomial_count);
        for index in 0..params.polynomial_count {
            let poly = sample_cbd2_in_slot(&SimplePolyDrawContext {
                degree: params.degree,
                vector_slot: VectorFramingSlot::Vector {
                    count: params.polynomial_count,
                    index,
                },
                stream_counter: params.stream_counter,
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            })?;
            polynomials.push(poly);
        }
        Ok(SampleCbd2VectorSuccessReturn { polynomials })
    }

    fn sample_uniform_ternary_polynomial(
        &self,
        params: SampleUniformTernaryPolynomialParams,
        payload: SampleUniformTernaryPolynomialPayload<'_>,
    ) -> SampleUniformTernaryPolynomialReturn {
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let polynomial = sample_uniform_ternary_in_slot(&SimplePolyDrawContext {
            degree: params.degree,
            vector_slot: VectorFramingSlot::Single,
            stream_counter: params.stream_counter,
            seed: payload.seed,
            domain_tag: payload.domain_tag,
            transcript_context: payload.transcript_context,
        })?;
        Ok(SampleUniformTernaryPolynomialSuccessReturn { polynomial })
    }

    fn sample_uniform_ternary_vector(
        &self,
        params: SampleUniformTernaryVectorParams,
        payload: SampleUniformTernaryVectorPayload<'_>,
    ) -> SampleUniformTernaryVectorReturn {
        check_module_dimension(params.polynomial_count)?;
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let mut polynomials = Vec::with_capacity(params.polynomial_count);
        for index in 0..params.polynomial_count {
            let poly = sample_uniform_ternary_in_slot(&SimplePolyDrawContext {
                degree: params.degree,
                vector_slot: VectorFramingSlot::Vector {
                    count: params.polynomial_count,
                    index,
                },
                stream_counter: params.stream_counter,
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            })?;
            polynomials.push(poly);
        }
        Ok(SampleUniformTernaryVectorSuccessReturn { polynomials })
    }

    fn sample_fixed_weight_ternary_polynomial(
        &self,
        params: SampleFixedWeightTernaryPolynomialParams,
        payload: SampleFixedWeightTernaryPolynomialPayload<'_>,
    ) -> SampleFixedWeightTernaryPolynomialReturn {
        if params.ternary_weight > params.degree.degree() {
            return Err(DiscreteGaussianError::TernaryWeightExceedsDegree {
                degree: params.degree,
                max_weight: params.degree.degree(),
                actual_weight: params.ternary_weight,
            });
        }
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let polynomial = sample_fixed_weight_ternary_in_slot(
            &SimplePolyDrawContext {
                degree: params.degree,
                vector_slot: VectorFramingSlot::Single,
                stream_counter: params.stream_counter,
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            },
            params.ternary_weight,
        )?;
        Ok(SampleFixedWeightTernaryPolynomialSuccessReturn { polynomial })
    }

    fn sample_fixed_weight_ternary_vector(
        &self,
        params: SampleFixedWeightTernaryVectorParams,
        payload: SampleFixedWeightTernaryVectorPayload<'_>,
    ) -> SampleFixedWeightTernaryVectorReturn {
        check_module_dimension(params.polynomial_count)?;
        if params.ternary_weight > params.degree.degree() {
            return Err(DiscreteGaussianError::TernaryWeightExceedsDegree {
                degree: params.degree,
                max_weight: params.degree.degree(),
                actual_weight: params.ternary_weight,
            });
        }
        validate_framing_inputs(payload.seed, payload.domain_tag, payload.transcript_context)?;
        let mut polynomials = Vec::with_capacity(params.polynomial_count);
        for index in 0..params.polynomial_count {
            let poly = sample_fixed_weight_ternary_in_slot(
                &SimplePolyDrawContext {
                    degree: params.degree,
                    vector_slot: VectorFramingSlot::Vector {
                        count: params.polynomial_count,
                        index,
                    },
                    stream_counter: params.stream_counter,
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                },
                params.ternary_weight,
            )?;
            polynomials.push(poly);
        }
        Ok(SampleFixedWeightTernaryVectorSuccessReturn { polynomials })
    }
}
