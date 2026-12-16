//! Constant-time direct-CDF (`σ <= 8`) and `320`-bucket wide-rejection (`8 < σ <= 2^{45}`) Gaussian and 1D integer
//! coset samplers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::{Choice, ConditionallySelectable};
use tiny_keccak::{Shake, Xof};
use zeroize::Zeroize;

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParams};

use super::fixed_point_ct::{
    U384, ct_euclidean_div_i128, ct_exp_neg_q118, ct_exp_neg_q127, ct_ge_u128,
    ct_lemire_cdf_target, ct_lt_u128, ct_rational_delta_q127, mul_u128_u128, mul_u256_u128,
    sub_u256,
};
use super::interface::{
    CosetScalarSamples, CosetScalarSamplesConstructorParams, DiscreteDistributionKind,
    DiscreteGaussianError, GaussianWidth, RationalCosetCenter, WIDE_REJECTION_TRIAL_BUDGET,
};
use super::transcript_framing::{
    FramingMetadata, VectorFramingSlot, init_shake256_sampler, validate_framing_inputs,
};

const WIDE_BUCKET_HALF_COUNT: i64 = 160;
const WIDE_BUCKET_COUNT: usize = 320;

#[inline]
fn ct_abs_i128_to_u128(val: i128) -> u128 {
    let bytes = val.to_le_bytes();
    let is_neg = Choice::from(bytes[15].wrapping_shr(7) & 1);
    let neg_val = val.wrapping_neg();
    let abs_i128 = i128::conditional_select(&val, &neg_val, is_neg);
    u128::from_le_bytes(abs_i128.to_le_bytes())
}

#[inline]
fn build_sigma_denom(w_num: u64, c_den: u64) -> U384 {
    let wc = u128::from(w_num).wrapping_mul(u128::from(c_den));
    let wc_sq = mul_u128_u128(wc, wc);
    mul_u256_u128(&wc_sq, 2_u128)
}

#[inline]
fn build_shifted_delta_num(
    y: i64,
    c_den: u64,
    frac_num: u64,
    d_sq_sub: &[u64; 4],
    w_den_sq: u128,
) -> U384 {
    let diff = i128::from(y)
        .wrapping_mul(i128::from(c_den))
        .wrapping_sub(i128::from(frac_num));
    let abs_diff = ct_abs_i128_to_u128(diff);
    let diff_sq = mul_u128_u128(abs_diff, abs_diff);
    let delta_sq = sub_u256(&diff_sq, d_sq_sub);
    mul_u256_u128(&delta_sq, w_den_sq)
}

#[derive(Clone, Copy)]
pub(super) struct WideBucketEntry {
    y_base: i64,
    d_min: u64,
    weight: u128,
}

pub(super) enum GaussianSamplerPlan {
    DirectCdf {
        min_y: i64,
        tailcut: i64,
        zero_centered_weights: Vec<u128>,
        zero_centered_total: u128,
    },
    WideRejection {
        step_mask: u64,
        buckets: Vec<WideBucketEntry>,
        total_bucket_weight: u128,
    },
}

impl GaussianSamplerPlan {
    pub(super) fn for_width(width: GaussianWidth, include_zero_centered_cdf: bool) -> Self {
        let w_num = width.numerator();
        let w_den = width.denominator();
        let w_den_sq = u128::from(w_den).wrapping_mul(u128::from(w_den));

        if width.uses_direct_cdf() {
            let tailcut = i64::try_from(width.tailcut_abs_bound()).unwrap_or(160);
            let min_y = tailcut.wrapping_neg();
            if !include_zero_centered_cdf {
                return Self::DirectCdf {
                    min_y,
                    tailcut,
                    zero_centered_weights: Vec::new(),
                    zero_centered_total: 0,
                };
            }
            let sigma_den = build_sigma_denom(w_num, 1);
            let zero_sub = [0_u64; 4];
            let point_count =
                usize::try_from(tailcut.saturating_mul(2).saturating_add(1)).unwrap_or(321);
            let mut weights = Vec::with_capacity(point_count);
            let mut total: u128 = 0;
            let mut y = min_y;
            while y <= tailcut {
                let num = build_shifted_delta_num(y, 1, 0, &zero_sub, w_den_sq);
                let delta = ct_rational_delta_q127(&num, &sigma_den);
                let w = ct_exp_neg_q118(delta.int_part, delta.frac_q127);
                weights.push(w);
                total = total.wrapping_add(w);
                y = y.wrapping_add(1);
            }
            Self::DirectCdf {
                min_y,
                tailcut,
                zero_centered_weights: weights,
                zero_centered_total: total,
            }
        } else {
            let w_num_128 = u128::from(w_num);
            let w_den_128 = u128::from(w_den);
            let mut chosen_k: u32 = 1;
            for cand in 1..=42_u32 {
                let low_bound = w_den_128.wrapping_shl(cand.wrapping_add(2));
                let high_bound = w_den_128.wrapping_shl(cand.wrapping_add(3));
                if w_num_128 > low_bound && w_num_128 <= high_bound {
                    chosen_k = cand;
                    break;
                }
            }
            let step_val = 1_u64.wrapping_shl(chosen_k);
            let step_mask = step_val.wrapping_sub(1);
            let step_i64 = i64::try_from(step_val).unwrap_or(2);
            let sigma_den = build_sigma_denom(w_num, 1);
            let zero_sub = [0_u64; 4];

            let mut buckets = Vec::with_capacity(WIDE_BUCKET_COUNT);
            let mut total_bucket_weight: u128 = 0;

            for idx in 0..WIDE_BUCKET_COUNT {
                let idx_i64 = i64::try_from(idx).unwrap_or(0);
                let q = idx_i64.wrapping_sub(WIDE_BUCKET_HALF_COUNT);
                let y_base = q.wrapping_mul(step_i64);
                let d_min = if q == 0 {
                    0_u64
                } else if q > 0 {
                    u64::try_from(q)
                        .unwrap_or(1)
                        .wrapping_mul(step_val)
                        .saturating_sub(1)
                } else {
                    u64::try_from(q.wrapping_neg().saturating_sub(1))
                        .unwrap_or(0)
                        .wrapping_mul(step_val)
                        .wrapping_add(1)
                };
                let d_min_i64 = i64::try_from(d_min).unwrap_or(0);
                let num = build_shifted_delta_num(d_min_i64, 1, 0, &zero_sub, w_den_sq);
                let delta = ct_rational_delta_q127(&num, &sigma_den);
                let weight = ct_exp_neg_q118(delta.int_part, delta.frac_q127);

                buckets.push(WideBucketEntry {
                    y_base,
                    d_min,
                    weight,
                });
                total_bucket_weight = total_bucket_weight.wrapping_add(weight);
            }

            Self::WideRejection {
                step_mask,
                buckets,
                total_bucket_weight,
            }
        }
    }
}

fn draw_direct_cdf_from_weights(
    shake: &mut Shake,
    min_y: i64,
    weights: &[u128],
    total_weight: u128,
) -> i64 {
    let mut draw_bytes = [0_u8; 32];
    shake.squeeze(&mut draw_bytes);
    let mut target = ct_lemire_cdf_target(&draw_bytes, total_weight);
    draw_bytes.zeroize();

    let mut chosen = min_y;
    let mut running_cdf: u128 = 0;
    for (idx, &w) in weights.iter().enumerate() {
        let idx_i64 = i64::try_from(idx).unwrap_or(0);
        let y = min_y.wrapping_add(idx_i64);
        let take = ct_ge_u128(target, running_cdf);
        chosen = i64::conditional_select(&chosen, &y, take);
        running_cdf = running_cdf.wrapping_add(w);
    }
    target.zeroize();
    running_cdf.zeroize();
    chosen
}

fn draw_coset_direct_cdf_offset(
    shake: &mut Shake,
    width: GaussianWidth,
    min_y: i64,
    tailcut: i64,
    c_den: u64,
    frac_num: u64,
) -> i64 {
    let w_num = width.numerator();
    let w_den = width.denominator();
    let w_den_sq = u128::from(w_den).wrapping_mul(u128::from(w_den));
    let mut sigma_den = build_sigma_denom(w_num, c_den);

    let f_128 = u128::from(frac_num);
    let comp_128 = u128::from(c_den.wrapping_sub(frac_num));
    let sq_a = f_128.wrapping_mul(f_128);
    let sq_b = comp_128.wrapping_mul(comp_128);
    let a_lt_b = ct_lt_u128(sq_a, sq_b);
    let mut d_sq_min = u128::conditional_select(&sq_b, &sq_a, a_lt_b);
    let mut d_sq_sub = [
        super::fixed_point_ct::low_u64(d_sq_min),
        super::fixed_point_ct::high_u64(d_sq_min),
        0_u64,
        0_u64,
    ];

    let max_y = tailcut.wrapping_add(1);
    let point_count = usize::try_from(max_y.wrapping_sub(min_y).wrapping_add(1)).unwrap_or(322);
    let mut weights = vec![0_u128; point_count];
    let mut total_weight: u128 = 0;

    for (idx, slot) in weights.iter_mut().enumerate() {
        let idx_i64 = i64::try_from(idx).unwrap_or(0);
        let y = min_y.wrapping_add(idx_i64);
        let mut num = build_shifted_delta_num(y, c_den, frac_num, &d_sq_sub, w_den_sq);
        let mut delta = ct_rational_delta_q127(&num, &sigma_den);
        let w = ct_exp_neg_q118(delta.int_part, delta.frac_q127);
        *slot = w;
        total_weight = total_weight.wrapping_add(w);
        num.zeroize();
        delta.zeroize();
    }

    let chosen = draw_direct_cdf_from_weights(shake, min_y, &weights, total_weight);
    weights.as_mut_slice().zeroize();
    total_weight.zeroize();
    d_sq_min.zeroize();
    d_sq_sub.zeroize();
    sigma_den.zeroize();
    chosen
}

struct WideRejectionView<'a> {
    step_mask: u64,
    buckets: &'a [WideBucketEntry],
    total_bucket_weight: u128,
}

fn draw_wide_rejection_offset(
    shake: &mut Shake,
    width: GaussianWidth,
    table: &WideRejectionView<'_>,
    c_den: u64,
    frac_num: u64,
) -> i64 {
    let w_num = width.numerator();
    let w_den = width.denominator();
    let w_den_sq = u128::from(w_den).wrapping_mul(u128::from(w_den));
    let mut sigma_den = build_sigma_denom(w_num, c_den);
    let q127_mask = (1_u128 << 127).wrapping_sub(1);

    let mut have_accepted = Choice::from(0_u8);
    let mut selected_offset: i64 = 0;
    let mut trial_bytes = [0_u8; 56];
    let mut cdf_bytes = [0_u8; 32];
    let mut r_bytes = [0_u8; 8];
    let mut acc_bytes = [0_u8; 16];

    let first_entry = table.buckets.first().copied().unwrap_or(WideBucketEntry {
        y_base: 0,
        d_min: 0,
        weight: 0,
    });

    for _ in 0..WIDE_REJECTION_TRIAL_BUDGET {
        shake.squeeze(&mut trial_bytes);
        cdf_bytes.copy_from_slice(&trial_bytes[0..32]);
        r_bytes.copy_from_slice(&trial_bytes[32..40]);
        acc_bytes.copy_from_slice(&trial_bytes[40..56]);

        let mut bucket_target = ct_lemire_cdf_target(&cdf_bytes, table.total_bucket_weight);
        let mut chosen_y_base: i64 = first_entry.y_base;
        let mut chosen_d_min: u64 = first_entry.d_min;
        let mut running_cdf: u128 = 0;

        for entry in table.buckets {
            let take = ct_ge_u128(bucket_target, running_cdf);
            chosen_y_base = i64::conditional_select(&chosen_y_base, &entry.y_base, take);
            chosen_d_min = u64::conditional_select(&chosen_d_min, &entry.d_min, take);
            running_cdf = running_cdf.wrapping_add(entry.weight);
        }

        let r_u64 = u64::from_le_bytes(r_bytes) & table.step_mask;
        let r_i64 = i64::try_from(r_u64).unwrap_or(0);
        let mut y = chosen_y_base.wrapping_add(r_i64);

        let env_scaled = u128::from(chosen_d_min).wrapping_mul(u128::from(c_den));
        let mut env_sq = mul_u128_u128(env_scaled, env_scaled);
        let mut num = build_shifted_delta_num(y, c_den, frac_num, &env_sq, w_den_sq);
        let mut delta = ct_rational_delta_q127(&num, &sigma_den);
        let mut threshold = ct_exp_neg_q127(delta.int_part, delta.frac_q127);

        let mut u_acc = u128::from_le_bytes(acc_bytes) & q127_mask;
        let trial_accepts = ct_lt_u128(u_acc, threshold);
        let take_this = trial_accepts & !have_accepted;
        selected_offset = i64::conditional_select(&selected_offset, &y, take_this);
        have_accepted |= trial_accepts;

        bucket_target.zeroize();
        running_cdf.zeroize();
        y.zeroize();
        env_sq.zeroize();
        num.zeroize();
        delta.zeroize();
        threshold.zeroize();
        u_acc.zeroize();
    }

    trial_bytes.zeroize();
    cdf_bytes.zeroize();
    r_bytes.zeroize();
    acc_bytes.zeroize();
    sigma_den.zeroize();
    selected_offset
}

pub(super) struct ZeroCenteredDrawContext<'a> {
    pub(super) degree: CyclotomicDegree,
    pub(super) width: GaussianWidth,
    pub(super) vector_slot: VectorFramingSlot,
    pub(super) stream_counter: u64,
    pub(super) seed: &'a SecretWrapper,
    pub(super) domain_tag: &'a [u8],
    pub(super) transcript_context: &'a [u8],
}

pub(super) fn sample_zero_centered_polynomial_with_plan(
    ctx: &ZeroCenteredDrawContext<'_>,
    plan: &GaussianSamplerPlan,
) -> Result<SignedPolynomial, DiscreteGaussianError> {
    let mut param_bytes = [0_u8; 20];
    param_bytes[0..8].copy_from_slice(&ctx.width.numerator().to_le_bytes());
    param_bytes[8..16].copy_from_slice(&ctx.width.denominator().to_le_bytes());
    let deg_u32 = u32::try_from(ctx.degree.degree()).unwrap_or(0);
    param_bytes[16..20].copy_from_slice(&deg_u32.to_le_bytes());

    let mut shake = init_shake256_sampler(&FramingMetadata {
        kind: DiscreteDistributionKind::ZeroCenteredGaussian,
        parameter_bytes: &param_bytes,
        vector_slot: ctx.vector_slot,
        stream_counter: ctx.stream_counter,
        seed: ctx.seed,
        domain_tag: ctx.domain_tag,
        transcript_context: ctx.transcript_context,
    });

    let d = ctx.degree.degree();
    let mut coefficients = Vec::with_capacity(d);
    match plan {
        GaussianSamplerPlan::DirectCdf {
            min_y,
            zero_centered_weights,
            zero_centered_total,
            ..
        } => {
            for _ in 0..d {
                coefficients.push(draw_direct_cdf_from_weights(
                    &mut shake,
                    *min_y,
                    zero_centered_weights,
                    *zero_centered_total,
                ));
            }
        }
        GaussianSamplerPlan::WideRejection {
            step_mask,
            buckets,
            total_bucket_weight,
        } => {
            let view = WideRejectionView {
                step_mask: *step_mask,
                buckets,
                total_bucket_weight: *total_bucket_weight,
            };
            for _ in 0..d {
                coefficients.push(draw_wide_rejection_offset(
                    &mut shake, ctx.width, &view, 1, 0,
                ));
            }
        }
    }

    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: ctx.degree,
        coefficients,
    })
    .map_err(DiscreteGaussianError::LatticeRing)
}

#[inline]
fn ct_non_negative_i128(val: i128) -> Choice {
    let sign_bit = val.to_le_bytes()[15].wrapping_shr(7) & 1;
    Choice::from(1_u8.wrapping_sub(sign_bit))
}

#[inline]
fn ct_clamp_floor_center(floor_center: i128) -> i128 {
    const CLAMP_MAG: i128 = 1_i128 << 100;
    const NEG_CLAMP_MAG: i128 = -(1_i128 << 100);

    // Select CLAMP_MAG when floor_center > CLAMP_MAG, and NEG_CLAMP_MAG when floor_center < NEG_CLAMP_MAG.
    let fc_bytes = floor_center.to_le_bytes();
    let fc_neg = Choice::from(fc_bytes[15].wrapping_shr(7) & 1);
    let abs_fc = u128::from_le_bytes(
        i128::conditional_select(&floor_center, &floor_center.wrapping_neg(), fc_neg).to_le_bytes(),
    );
    let exceeds_clamp = ct_lt_u128(1_u128 << 100, abs_fc);
    let saturated = i128::conditional_select(&CLAMP_MAG, &NEG_CLAMP_MAG, fc_neg);
    i128::conditional_select(&floor_center, &saturated, exceeds_clamp)
}

pub(super) fn sample_coset_batch_impl(
    width: GaussianWidth,
    stream_counter: u64,
    seed: &SecretWrapper,
    domain_tag: &[u8],
    transcript_context: &[u8],
    coset_centers: &[RationalCosetCenter],
) -> Result<CosetScalarSamples, DiscreteGaussianError> {
    let actual_count = coset_centers.len();
    if actual_count == 0 || actual_count > super::interface::MAX_BATCH_SCALAR_COUNT {
        return Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds {
            min_count: 1,
            max_count: super::interface::MAX_BATCH_SCALAR_COUNT,
            actual_count,
        });
    }
    validate_framing_inputs(seed, domain_tag, transcript_context)?;

    let plan = GaussianSamplerPlan::for_width(width, false);
    let mut param_bytes = [0_u8; 20];
    param_bytes[0..8].copy_from_slice(&width.numerator().to_le_bytes());
    param_bytes[8..16].copy_from_slice(&width.denominator().to_le_bytes());
    let count_u32 = u32::try_from(actual_count).unwrap_or(0);
    param_bytes[16..20].copy_from_slice(&count_u32.to_le_bytes());

    let mut shake = init_shake256_sampler(&FramingMetadata {
        kind: DiscreteDistributionKind::IntegerCosetGaussian,
        parameter_bytes: &param_bytes,
        vector_slot: VectorFramingSlot::Single,
        stream_counter,
        seed,
        domain_tag,
        transcript_context,
    });

    let mut samples = Vec::with_capacity(actual_count);
    let mut any_overflow = Choice::from(0_u8);
    let mut first_overflow_idx: u64 = 0;
    let i64_max_128 = i128::from(i64::MAX);
    let neg_i64_max_128 = i64_max_128.wrapping_neg();

    for (idx, center) in coset_centers.iter().enumerate() {
        let c_den = center.denominator();
        let mut div = ct_euclidean_div_i128(center.numerator(), c_den);
        let mut floor_center = div.floor_center;
        let mut frac_num = div.frac_num;
        div.zeroize();
        let mut offset = match &plan {
            GaussianSamplerPlan::DirectCdf { min_y, tailcut, .. } => {
                draw_coset_direct_cdf_offset(&mut shake, width, *min_y, *tailcut, c_den, frac_num)
            }
            GaussianSamplerPlan::WideRejection {
                step_mask,
                buckets,
                total_bucket_weight,
            } => {
                let view = WideRejectionView {
                    step_mask: *step_mask,
                    buckets,
                    total_bucket_weight: *total_bucket_weight,
                };
                draw_wide_rejection_offset(&mut shake, width, &view, c_den, frac_num)
            }
        };

        let mut clamped_fc = ct_clamp_floor_center(floor_center);
        let mut shifted = clamped_fc.wrapping_add(i128::from(offset));
        let ge_min = ct_non_negative_i128(shifted.wrapping_sub(neg_i64_max_128));
        let le_max = ct_non_negative_i128(i64_max_128.wrapping_sub(shifted));
        let is_overflow = !(ge_min & le_max);

        let record_here = is_overflow & !any_overflow;
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        first_overflow_idx = u64::conditional_select(&first_overflow_idx, &idx_u64, record_here);
        any_overflow |= is_overflow;

        let mut safe_shifted = i128::conditional_select(&shifted, &0_i128, is_overflow);
        let sample_i64 = i64::try_from(safe_shifted).unwrap_or(0);
        samples.push(sample_i64);

        floor_center.zeroize();
        frac_num.zeroize();
        offset.zeroize();
        clamped_fc.zeroize();
        shifted.zeroize();
        safe_shifted.zeroize();
    }

    if bool::from(any_overflow) {
        samples.as_mut_slice().zeroize();
        samples.zeroize();
        let index = usize::try_from(first_overflow_idx).unwrap_or(0);
        return Err(DiscreteGaussianError::CosetSampleOverflow { index });
    }

    CosetScalarSamples::try_new(CosetScalarSamplesConstructorParams { samples })
}
