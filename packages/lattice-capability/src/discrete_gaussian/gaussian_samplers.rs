//! Constant-time direct-CDF (`σ <= 8`) and `320`-bucket wide-rejection (`8 < σ <= 2^{45}`) Gaussian and 1D integer
//! coset samplers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::{Choice, ConditionallySelectable};
use tiny_keccak::{Shake, Xof};
use zeroize::Zeroize;

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParams};

use super::fixed_point_ct::{
    PrecomputedSigmaDenom, U384, ct_euclidean_div_i128, ct_exp_neg_q118, ct_exp_neg_q127,
    ct_lemire_cdf_target, ct_lemire_cdf_target_split, ct_lt_u128, mul_u128_u64_to_u384,
    mul_u128_u128, mul_u256_u64, sub_u256,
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
const WIDE_BUCKET_BLOCK_COUNT: usize = 40;
const WIDE_TRIAL_BYTES: usize = 56;
const WIDE_COEFF_BYTES: usize = WIDE_TRIAL_BYTES * WIDE_REJECTION_TRIAL_BUDGET;
const DIRECT_CDF_MAX_POINTS: usize = 322;
const MASK_LO64: u128 = 0xFFFF_FFFF_FFFF_FFFF_u128;

#[inline]
fn ct_abs_i128_to_u128(val: i128) -> u128 {
    let neg_mask = val.wrapping_shr(127);
    let abs_i128 = (val ^ neg_mask).wrapping_sub(neg_mask);
    u128::try_from(abs_i128).unwrap_or(0)
}

#[inline]
fn wide_bucket_d_min(idx: u64, step_shift: u32) -> u64 {
    let gt_mask = 0_u64.wrapping_sub(160_u64.wrapping_sub(idx).wrapping_shr(63));
    let lt_mask = 0_u64.wrapping_sub(idx.wrapping_sub(160_u64).wrapping_shr(63));
    let d_gt = idx
        .wrapping_sub(160)
        .wrapping_shl(step_shift)
        .wrapping_sub(1);
    let d_lt = 159_u64
        .wrapping_sub(idx)
        .wrapping_shl(step_shift)
        .wrapping_add(1);
    (d_gt & gt_mask) | (d_lt & lt_mask)
}

#[inline]
fn build_shifted_delta_num(
    y: i64,
    c_den: u64,
    frac_num: u64,
    d_sq_sub: &[u64; 4],
    w_den_sq: u64,
) -> U384 {
    let diff = i128::from(y)
        .wrapping_mul(i128::from(c_den))
        .wrapping_sub(i128::from(frac_num));
    let abs_diff = ct_abs_i128_to_u128(diff);
    let diff_sq = mul_u128_u128(abs_diff, abs_diff);
    let delta_sq = sub_u256(&diff_sq, d_sq_sub);
    mul_u256_u64(&delta_sq, w_den_sq)
}

pub(super) struct WideRejectionTable {
    step_shift: u32,
    step_mask: u64,
    cdf_start_blocks: [[u128; 8]; WIDE_BUCKET_BLOCK_COUNT],
    tw_lo: u128,
    tw_hi: u128,
    zero_centered_sigma_den: PrecomputedSigmaDenom,
}

pub(super) enum GaussianSamplerPlan {
    DirectCdf {
        min_y: i64,
        tailcut: i64,
        zero_centered_weights: Vec<u128>,
        zero_centered_total: u128,
    },
    WideRejection(Box<WideRejectionTable>),
}

impl GaussianSamplerPlan {
    pub(super) fn for_width(width: GaussianWidth, include_zero_centered_cdf: bool) -> Self {
        let w_num = width.numerator();
        let w_den = width.denominator();
        let w_den_sq = w_den.wrapping_mul(w_den);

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
            let sigma_den = PrecomputedSigmaDenom::from_sigma_denom(w_num, 1);
            let point_count =
                usize::try_from(tailcut.saturating_mul(2).saturating_add(1)).unwrap_or(321);
            let mut weights = Vec::with_capacity(point_count);
            let mut total: u128 = 0;
            let mut y = min_y;
            while y <= tailcut {
                let abs_y = u128::from(y.unsigned_abs());
                let num = mul_u128_u64_to_u384(abs_y.wrapping_mul(abs_y), w_den_sq);
                let delta = sigma_den.delta_q127_from_u384(&num);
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
            let sigma_den = PrecomputedSigmaDenom::from_sigma_denom(w_num, 1);

            let mut cdf_start_blocks = [[0_u128; 8]; WIDE_BUCKET_BLOCK_COUNT];
            let mut total_bucket_weight: u128 = 0;

            for idx in 0..WIDE_BUCKET_COUNT {
                cdf_start_blocks[idx.wrapping_shr(3)][idx & 7] = total_bucket_weight;
                let d_min_128 =
                    u128::from(wide_bucket_d_min(u64::try_from(idx).unwrap_or(0), chosen_k));
                let num = mul_u128_u64_to_u384(d_min_128.wrapping_mul(d_min_128), w_den_sq);
                let delta = sigma_den.delta_q127_from_u384(&num);
                let weight = ct_exp_neg_q118(delta.int_part, delta.frac_q127);
                total_bucket_weight = total_bucket_weight.wrapping_add(weight);
            }

            Self::WideRejection(Box::new(WideRejectionTable {
                step_shift: chosen_k,
                step_mask,
                cdf_start_blocks,
                tw_lo: total_bucket_weight & MASK_LO64,
                tw_hi: total_bucket_weight.wrapping_shr(64),
                zero_centered_sigma_den: sigma_den,
            }))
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

    // Every direct-CDF weight <= 2^{118} and point count <= 322, so target and running_cdf < 2^{127}.
    let mut lt_count: u128 = 0;
    let mut running_cdf: u128 = 0;
    for &w in weights {
        lt_count = lt_count.wrapping_add(target.wrapping_sub(running_cdf).wrapping_shr(127));
        running_cdf = running_cdf.wrapping_add(w);
    }
    let chosen_idx = weights
        .len()
        .saturating_sub(1)
        .saturating_sub(usize::try_from(lt_count).unwrap_or(0));
    let chosen = min_y.wrapping_add(i64::try_from(chosen_idx).unwrap_or(0));
    target.zeroize();
    running_cdf.zeroize();
    lt_count.zeroize();
    chosen
}

fn draw_coset_direct_cdf_offset(
    shake: &mut Shake,
    width: GaussianWidth,
    min_y: i64,
    tailcut: i64,
    c_den: u64,
    frac_num: u64,
    sigma_den: &PrecomputedSigmaDenom,
) -> i64 {
    let w_den = width.denominator();
    let w_den_sq = w_den.wrapping_mul(w_den);

    let f_128 = u128::from(frac_num);
    let comp_128 = u128::from(c_den.wrapping_sub(frac_num));
    let sq_a = f_128.wrapping_mul(f_128);
    let sq_b = comp_128.wrapping_mul(comp_128);
    let a_lt_b = ct_lt_u128(sq_a, sq_b);
    let mut d_sq_min = u128::conditional_select(&sq_b, &sq_a, a_lt_b);
    let mut d_sq_sub = [
        u64::try_from(d_sq_min & MASK_LO64).unwrap_or(0),
        u64::try_from(d_sq_min.wrapping_shr(64)).unwrap_or(0),
        0_u64,
        0_u64,
    ];

    let max_y = tailcut.wrapping_add(1);
    let point_count =
        usize::try_from(max_y.wrapping_sub(min_y).wrapping_add(1)).unwrap_or(DIRECT_CDF_MAX_POINTS);
    let mut weights_buf = [0_u128; DIRECT_CDF_MAX_POINTS];
    let weights = &mut weights_buf[..point_count];
    let (mut total_weight, mut idx) = (0_u128, 0_usize);
    while idx < point_count {
        let y = min_y.wrapping_add(i64::try_from(idx).unwrap_or(0));
        let mut num = build_shifted_delta_num(y, c_den, frac_num, &d_sq_sub, w_den_sq);
        let mut delta = sigma_den.delta_q127_from_u384(&num);
        let w = ct_exp_neg_q118(delta.int_part, delta.frac_q127);
        weights[idx] = w;
        total_weight = total_weight.wrapping_add(w);
        num.zeroize();
        delta.zeroize();
        idx = idx.wrapping_add(1);
    }

    let chosen = draw_direct_cdf_from_weights(shake, min_y, weights, total_weight);
    weights_buf.zeroize();
    total_weight.zeroize();
    d_sq_min.zeroize();
    d_sq_sub.zeroize();
    chosen
}

struct WideRejectionDrawSpec<'a> {
    width: GaussianWidth,
    table: &'a WideRejectionTable,
    sigma_den: &'a PrecomputedSigmaDenom,
    c_den: u64,
    frac_num: u64,
    is_zero_centered: bool,
}

#[inline]
fn delta_from_u128_sq(
    sigma_den: &PrecomputedSigmaDenom,
    delta_sq: u128,
    w_den_sq: u64,
    w_den_is_one: bool,
    den_fits_u128: bool,
) -> super::interface::RationalDeltaQ127 {
    if w_den_is_one && den_fits_u128 {
        sigma_den.delta_q127_from_u128(delta_sq)
    } else {
        let mut num = mul_u128_u64_to_u384(delta_sq, w_den_sq);
        let d = sigma_den.delta_q127_from_u384(&num);
        num.zeroize();
        d
    }
}

fn make_width_param_bytes(width: GaussianWidth, count: usize) -> [u8; 20] {
    let mut param_bytes = [0_u8; 20];
    param_bytes[0..8].copy_from_slice(&width.numerator().to_le_bytes());
    param_bytes[8..16].copy_from_slice(&width.denominator().to_le_bytes());
    param_bytes[16..20].copy_from_slice(&u32::try_from(count).unwrap_or(0).to_le_bytes());
    param_bytes
}

fn draw_wide_rejection_offset(
    shake: &mut Shake,
    spec: &WideRejectionDrawSpec<'_>,
    trial_buf: &mut [u8; WIDE_COEFF_BYTES],
) -> i64 {
    let table = spec.table;
    let w_den = spec.width.denominator();
    let w_den_sq = w_den.wrapping_mul(w_den);
    let w_den_is_one = w_den == 1;
    let q127_mask = (1_u128 << 127).wrapping_sub(1);
    let den_fits_u128 = spec.sigma_den.fits_u128();
    let coset_diff_fits_u64 = 160_u128
        .wrapping_shl(table.step_shift)
        .wrapping_add(1)
        .wrapping_mul(u128::from(spec.c_den))
        < (1_u128 << 64);

    shake.squeeze(trial_buf);

    let (mut have_accepted, mut selected_offset) = (Choice::from(0_u8), 0_i64);
    let (mut bucket_target, mut lt_count, mut y, mut threshold, mut u_acc) =
        (0_u128, 0_u128, 0_i64, 0_u128, 0_u128);

    let mut trial_idx: usize = 0;
    while trial_idx < WIDE_REJECTION_TRIAL_BUDGET {
        let base = trial_idx.wrapping_mul(WIDE_TRIAL_BYTES);
        let t = &trial_buf[base..base.wrapping_add(WIDE_TRIAL_BYTES)];
        bucket_target = ct_lemire_cdf_target_split(t, table.tw_lo, table.tw_hi);

        // Linear data-oblivious scan across all 320 monotonically ordered bucket CDF starts (all values < 2^{127}).
        lt_count = 0;
        for b in &table.cdf_start_blocks {
            lt_count = lt_count
                .wrapping_add(bucket_target.wrapping_sub(b[0]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[1]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[2]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[3]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[4]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[5]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[6]).wrapping_shr(127))
                .wrapping_add(bucket_target.wrapping_sub(b[7]).wrapping_shr(127));
        }

        let chosen_idx_u64 = 319_u64.wrapping_sub(u64::try_from(lt_count).unwrap_or(0));
        let chosen_y_base = i64::try_from(chosen_idx_u64)
            .unwrap_or(0)
            .wrapping_sub(WIDE_BUCKET_HALF_COUNT)
            .wrapping_shl(table.step_shift);
        let chosen_d_min = wide_bucket_d_min(chosen_idx_u64, table.step_shift);

        let r_u64 = u64::from_le_bytes([t[32], t[33], t[34], t[35], t[36], t[37], t[38], t[39]])
            & table.step_mask;
        y = chosen_y_base.wrapping_add(i64::try_from(r_u64).unwrap_or(0));

        let mut delta = if spec.is_zero_centered {
            let y_mask = y.wrapping_shr(63);
            let abs_y = u128::try_from((y ^ y_mask).wrapping_sub(y_mask)).unwrap_or(0);
            let d_min_128 = u128::from(chosen_d_min);
            let delta_sq = abs_y
                .wrapping_mul(abs_y)
                .wrapping_sub(d_min_128.wrapping_mul(d_min_128));
            delta_from_u128_sq(
                spec.sigma_den,
                delta_sq,
                w_den_sq,
                w_den_is_one,
                den_fits_u128,
            )
        } else if coset_diff_fits_u64 {
            let diff = i128::from(y)
                .wrapping_mul(i128::from(spec.c_den))
                .wrapping_sub(i128::from(spec.frac_num));
            let abs_diff = ct_abs_i128_to_u128(diff);
            let env_scaled = u128::from(chosen_d_min).wrapping_mul(u128::from(spec.c_den));
            let delta_sq = abs_diff
                .wrapping_mul(abs_diff)
                .wrapping_sub(env_scaled.wrapping_mul(env_scaled));
            delta_from_u128_sq(
                spec.sigma_den,
                delta_sq,
                w_den_sq,
                w_den_is_one,
                den_fits_u128,
            )
        } else {
            let env_scaled = u128::from(chosen_d_min).wrapping_mul(u128::from(spec.c_den));
            let mut env_sq = mul_u128_u128(env_scaled, env_scaled);
            let mut num = build_shifted_delta_num(y, spec.c_den, spec.frac_num, &env_sq, w_den_sq);
            let d = spec.sigma_den.delta_q127_from_u384(&num);
            env_sq.zeroize();
            num.zeroize();
            d
        };

        threshold = ct_exp_neg_q127(delta.int_part, delta.frac_q127);
        delta.zeroize();

        u_acc = u128::from_le_bytes([
            t[40], t[41], t[42], t[43], t[44], t[45], t[46], t[47], t[48], t[49], t[50], t[51],
            t[52], t[53], t[54], t[55],
        ]) & q127_mask;
        // u_acc < 2^{127} and threshold <= 2^{127}, so bit 127 of ((u_acc - threshold) | threshold) is 1 iff u_acc < threshold.
        let accept_bit =
            u8::try_from((u_acc.wrapping_sub(threshold) | threshold).wrapping_shr(127))
                .unwrap_or(0);
        let trial_accepts = Choice::from(accept_bit);
        selected_offset =
            i64::conditional_select(&selected_offset, &y, trial_accepts & !have_accepted);
        have_accepted |= trial_accepts;
        trial_idx = trial_idx.wrapping_add(1);
    }

    bucket_target.zeroize();
    lt_count.zeroize();
    y.zeroize();
    threshold.zeroize();
    u_acc.zeroize();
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
    let param_bytes = make_width_param_bytes(ctx.width, ctx.degree.degree());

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
        GaussianSamplerPlan::WideRejection(table) => {
            let spec = WideRejectionDrawSpec {
                width: ctx.width,
                table,
                sigma_den: &table.zero_centered_sigma_den,
                c_den: 1,
                frac_num: 0,
                is_zero_centered: true,
            };
            let mut trial_buf = [0_u8; WIDE_COEFF_BYTES];
            for _ in 0..d {
                coefficients.push(draw_wide_rejection_offset(
                    &mut shake,
                    &spec,
                    &mut trial_buf,
                ));
            }
            trial_buf.zeroize();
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
    let sign_bit = u8::try_from(val.wrapping_shr(127) & 1).unwrap_or(0);
    Choice::from(1_u8.wrapping_sub(sign_bit))
}

#[inline]
fn ct_clamp_floor_center(floor_center: i128) -> i128 {
    const CLAMP_MAG: i128 = 1_i128 << 100;
    const NEG_CLAMP_MAG: i128 = -(1_i128 << 100);

    // Select CLAMP_MAG when floor_center > CLAMP_MAG, and NEG_CLAMP_MAG when floor_center < NEG_CLAMP_MAG.
    let fc_neg = Choice::from(u8::try_from(floor_center.wrapping_shr(127) & 1).unwrap_or(0));
    let exceeds_clamp = ct_lt_u128(1_u128 << 100, ct_abs_i128_to_u128(floor_center));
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
    let param_bytes = make_width_param_bytes(width, actual_count);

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
    let (mut any_overflow, mut first_overflow_idx) = (Choice::from(0_u8), 0_u64);
    let (i64_max_128, neg_i64_max_128) =
        (i128::from(i64::MAX), i128::from(i64::MAX).wrapping_neg());
    let w_num = width.numerator();
    let mut cached_sigma_den: Option<(u64, PrecomputedSigmaDenom)> = None;
    let mut trial_buf = [0_u8; WIDE_COEFF_BYTES];

    for (idx, center) in coset_centers.iter().enumerate() {
        let c_den = center.denominator();
        let sigma_den = match cached_sigma_den {
            Some((cached_den, pre)) if cached_den == c_den => pre,
            _ => {
                let pre = PrecomputedSigmaDenom::from_sigma_denom(w_num, c_den);
                cached_sigma_den = Some((c_den, pre));
                pre
            }
        };

        let mut div = ct_euclidean_div_i128(center.numerator(), c_den);
        let (mut floor_center, mut frac_num) = (div.floor_center, div.frac_num);
        div.zeroize();
        let mut offset = match &plan {
            GaussianSamplerPlan::DirectCdf { min_y, tailcut, .. } => draw_coset_direct_cdf_offset(
                &mut shake, width, *min_y, *tailcut, c_den, frac_num, &sigma_den,
            ),
            GaussianSamplerPlan::WideRejection(table) => {
                let spec = WideRejectionDrawSpec {
                    width,
                    table,
                    sigma_den: &sigma_den,
                    c_den,
                    frac_num,
                    is_zero_centered: false,
                };
                draw_wide_rejection_offset(&mut shake, &spec, &mut trial_buf)
            }
        };

        let mut clamped_fc = ct_clamp_floor_center(floor_center);
        let mut shifted = clamped_fc.wrapping_add(i128::from(offset));
        let is_overflow = !(ct_non_negative_i128(shifted.wrapping_sub(neg_i64_max_128))
            & ct_non_negative_i128(i64_max_128.wrapping_sub(shifted)));
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        first_overflow_idx =
            u64::conditional_select(&first_overflow_idx, &idx_u64, is_overflow & !any_overflow);
        any_overflow |= is_overflow;
        let mut safe_shifted = i128::conditional_select(&shifted, &0_i128, is_overflow);
        samples.push(i64::try_from(safe_shifted).unwrap_or(0));

        floor_center.zeroize();
        frac_num.zeroize();
        offset.zeroize();
        clamped_fc.zeroize();
        shifted.zeroize();
        safe_shifted.zeroize();
    }

    trial_buf.zeroize();
    if let Some((_, ref mut pre)) = cached_sigma_den {
        pre.zeroize();
    }

    if bool::from(any_overflow) {
        samples.as_mut_slice().zeroize();
        samples.zeroize();
        let index = usize::try_from(first_overflow_idx).unwrap_or(0);
        return Err(DiscreteGaussianError::CosetSampleOverflow { index });
    }

    CosetScalarSamples::try_new(CosetScalarSamplesConstructorParams { samples })
}
