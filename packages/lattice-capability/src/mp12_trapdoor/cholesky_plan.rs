//! Slot-wise `(2ν) × (2ν)` Hermitian `Q30` Schur-complement Cholesky factorization and single-use sampling coin
//! sub-seed derivation helpers for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUsePayloadKind, SingleUseWrapper, SingleUseWrapperError,
};
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::discrete_gaussian::{
    GaussianWidth, MAX_SAMPLER_SEED_BYTE_LENGTH, MIN_SAMPLER_SEED_BYTE_LENGTH,
};

use super::cyclotomic_q30::{eval_negacyclic_int_to_q30, round_shift_right_30};
use super::gentrap_and_hints::absorb_descriptor_and_context;
use super::interface::{
    ComplexQ30, Mp12GadgetDescriptor, Mp12TrapdoorError, Mp12TrapdoorSecret,
    PERTURBATION_FINE_GRID_SHIFT, PERTURBATION_ROUNDING_STD_DENOMINATOR,
    PERTURBATION_ROUNDING_STD_NUMERATOR, SchurCholeskyPlanQ30, U256,
};
use super::uint256_widths::{check_gadget_width_smoothing, check_target_width_above_rounding};

const Q30_ONE: i128 = 1_i128 << PERTURBATION_FINE_GRID_SHIFT;
const Q60_ONE_U128: u128 = 1_u128 << 60;

pub(super) fn validate_single_use_sampling_coin(
    coin: &SingleUseWrapper,
) -> Result<(), Mp12TrapdoorError> {
    let form = coin.form_descriptor();
    let actual_kind = form.payload_kind();
    if actual_kind != SingleUsePayloadKind::Secret {
        return Err(Mp12TrapdoorError::SingleUseWrapper(
            SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Secret,
                actual_kind,
            },
        ));
    }
    let actual_byte_length = form.declared_byte_length();
    if !(MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH).contains(&actual_byte_length)
    {
        return Err(Mp12TrapdoorError::SeedByteLengthOutOfBounds {
            min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
            actual_byte_length,
        });
    }
    Ok(())
}

pub(super) fn derive_subseed_wrapper(
    coin_bytes: &[u8],
    sub_label: &[u8],
    descriptor: &Mp12GadgetDescriptor,
    domain_tag: &[u8],
    transcript_context: &[u8],
) -> Result<SecretWrapper, Mp12TrapdoorError> {
    let mut shake = Shake::v256();
    shake.update(sub_label);
    absorb_descriptor_and_context(&mut shake, descriptor, transcript_context);
    let tag_len_u64 = u64::try_from(domain_tag.len()).unwrap_or(0);
    shake.update(&tag_len_u64.to_le_bytes());
    shake.update(domain_tag);
    let coin_len_u64 = u64::try_from(coin_bytes.len()).unwrap_or(0);
    shake.update(&coin_len_u64.to_le_bytes());
    shake.update(coin_bytes);
    let mut derived = vec![0_u8; MIN_SAMPLER_SEED_BYTE_LENGTH];
    shake.squeeze(&mut derived);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        },
        secret_bytes: derived,
    })
    .map_err(Mp12TrapdoorError::SecretWrapper)
}

fn isqrt_u256_to_i128(val: U256) -> i128 {
    let bits = val.bit_length();
    if bits <= 128 {
        let u = val.to_u128_saturating().isqrt();
        return i128::try_from(u).unwrap_or(i128::MAX);
    }
    let raw_shift = bits.saturating_sub(126);
    let even_shift = if raw_shift.checked_rem(2) == Some(1) {
        raw_shift.saturating_add(1)
    } else {
        raw_shift
    };
    let half_shift = even_shift.checked_div(2).unwrap_or(0);
    let reduced = val.shr_bits(even_shift).to_u128_saturating().isqrt();
    let restored = reduced.wrapping_shl(half_shift);
    i128::try_from(restored).unwrap_or(i128::MAX)
}

/// Computes `alpha_q30`, `s_prime_q30`, `scale_y2_q30`, and all `d / 2` `(2ν) × (2ν)` Hermitian Cholesky factors
/// `L̃(ζ_k)` of `C(ζ_k) = I_{2ν} - α * R_0(ζ_k) R_0(ζ_k)^*`.
pub(super) fn build_schur_cholesky_plan_q30(
    trapdoor: &Mp12TrapdoorSecret,
    gadget_width: GaussianWidth,
    target_width: GaussianWidth,
) -> Result<SchurCholeskyPlanQ30, Mp12TrapdoorError> {
    check_gadget_width_smoothing(trapdoor.descriptor().gadget_base(), gadget_width)?;
    check_target_width_above_rounding(gadget_width, target_width)?;

    let ns = u128::from(target_width.numerator());
    let ds = u128::from(target_width.denominator());
    let ng = u128::from(gadget_width.numerator());
    let dg = u128::from(gadget_width.denominator());
    let rn = u128::from(PERTURBATION_ROUNDING_STD_NUMERATOR);
    let rd = u128::from(PERTURBATION_ROUNDING_STD_DENOMINATOR);

    let d_root = ds.saturating_mul(dg).saturating_mul(rd).max(1);
    let s_root = ns.saturating_mul(dg).saturating_mul(rd);
    let r_root = rn.saturating_mul(ds).saturating_mul(dg);
    let g_root = ng.saturating_mul(ds).saturating_mul(rd);

    let s_sq = U256::mul_u128_u128(s_root, s_root);
    let r_sq = U256::mul_u128_u128(r_root, r_root);
    let g_sq = U256::mul_u128_u128(g_root, g_root);
    let s_prime_sq = s_sq.sub_assuming_ge(r_sq);
    let diff_sq = s_prime_sq.sub_assuming_ge(g_sq);

    let d_sq = U256::mul_u128_u128(d_root, d_root);
    let max_bits = s_prime_sq.bit_length().max(d_sq.bit_length());
    let shift = max_bits.saturating_sub(62);
    let sp_128 = s_prime_sq.shr_bits(shift).to_u128_saturating().max(1);
    let g_128 = g_sq.shr_bits(shift).to_u128_saturating().max(1);
    let diff_128 = diff_sq.shr_bits(shift).to_u128_saturating();
    let dsq_128 = d_sq.shr_bits(shift).to_u128_saturating().max(1);

    if diff_128 == 0 {
        return Err(Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
            target_numerator: target_width.numerator(),
            target_denominator: target_width.denominator(),
            gadget_numerator: gadget_width.numerator(),
            gadget_denominator: gadget_width.denominator(),
            slot_index: Some(0),
            pivot_row: Some(0),
        });
    }

    let alpha_u128 = U256::mul_u128_u128(g_128, u128::try_from(Q30_ONE).unwrap_or(1))
        .div_u128(diff_128)
        .to_u128_saturating();
    let alpha_q30 = i128::try_from(alpha_u128).unwrap_or(i128::MAX);

    let s_prime_sq_q60 = U256::mul_u128_u128(sp_128, Q60_ONE_U128).div_u128(dsq_128);
    let s_prime_q30 = isqrt_u256_to_i128(s_prime_sq_q60);

    let y2_sq_q60 = U256::mul_u128_u128(diff_128, Q60_ONE_U128).div_u128(dsq_128);
    let scale_y2_q30 = isqrt_u256_to_i128(y2_sq_q60);

    let two_nu = trapdoor.descriptor().semi_random_columns();
    let w = trapdoor.descriptor().gadget_columns();
    let slots = trapdoor.descriptor().degree().quadratic_slots();

    let mut r0_evals: Vec<Vec<Vec<ComplexQ30>>> = Vec::with_capacity(two_nu);
    for row in trapdoor.r0_rows() {
        let mut eval_row = Vec::with_capacity(w);
        for poly in row {
            eval_row.push(eval_negacyclic_int_to_q30(poly));
        }
        r0_evals.push(eval_row);
    }

    let matrix_entries = two_nu.saturating_mul(two_nu);
    let mut slot_factors: Vec<Vec<ComplexQ30>> = Vec::with_capacity(slots);

    for slot_index in 0..slots {
        let mut c_mat = vec![ComplexQ30::default(); matrix_entries];
        for r in 0..two_nu {
            for c in 0..=r {
                let mut re_q60: i128 = 0;
                let mut im_q60: i128 = 0;
                for col in 0..w {
                    let a = r0_evals
                        .get(r)
                        .and_then(|rv| rv.get(col))
                        .and_then(|sv| sv.get(slot_index))
                        .copied()
                        .unwrap_or_default();
                    let b = r0_evals
                        .get(c)
                        .and_then(|rv| rv.get(col))
                        .and_then(|sv| sv.get(slot_index))
                        .copied()
                        .unwrap_or_default();
                    let prod_re =
                        a.re.saturating_mul(b.re)
                            .saturating_add(a.im.saturating_mul(b.im));
                    let prod_im =
                        a.im.saturating_mul(b.re)
                            .saturating_sub(a.re.saturating_mul(b.im));
                    re_q60 = re_q60.saturating_add(prod_re);
                    im_q60 = im_q60.saturating_add(prod_im);
                }
                let m_re_q30 = round_shift_right_30(re_q60);
                let m_im_q30 = if r == c {
                    0_i128
                } else {
                    round_shift_right_30(im_q60)
                };
                let scaled_re = round_shift_right_30(m_re_q30.saturating_mul(alpha_q30));
                let scaled_im = round_shift_right_30(m_im_q30.saturating_mul(alpha_q30));
                let diag_base = if r == c { Q30_ONE } else { 0_i128 };
                let entry = ComplexQ30 {
                    re: diag_base.saturating_sub(scaled_re),
                    im: scaled_im.saturating_neg(),
                };
                if let Some(dst) = c_mat.get_mut(r.saturating_mul(two_nu).saturating_add(c)) {
                    *dst = entry;
                }
            }
        }

        let mut l_mat = vec![ComplexQ30::default(); matrix_entries];
        for pivot_row in 0..two_nu {
            let mut sum_diag_q60: i128 = 0;
            for m in 0..pivot_row {
                let l_pm = l_mat
                    .get(pivot_row.saturating_mul(two_nu).saturating_add(m))
                    .copied()
                    .unwrap_or_default();
                let norm_sq = l_pm
                    .re
                    .saturating_mul(l_pm.re)
                    .saturating_add(l_pm.im.saturating_mul(l_pm.im));
                sum_diag_q60 = sum_diag_q60.saturating_add(norm_sq);
            }
            let c_pp_re = c_mat
                .get(pivot_row.saturating_mul(two_nu).saturating_add(pivot_row))
                .copied()
                .unwrap_or_default()
                .re;
            let rem_diag_q30 = c_pp_re.saturating_sub(round_shift_right_30(sum_diag_q60));
            if rem_diag_q30 <= 0 {
                c_mat.zeroize();
                l_mat.zeroize();
                slot_factors.zeroize();
                r0_evals.zeroize();
                return Err(Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
                    target_numerator: target_width.numerator(),
                    target_denominator: target_width.denominator(),
                    gadget_numerator: gadget_width.numerator(),
                    gadget_denominator: gadget_width.denominator(),
                    slot_index: Some(slot_index),
                    pivot_row: Some(pivot_row),
                });
            }
            let rem_u128 = u128::try_from(rem_diag_q30).unwrap_or(0);
            let l_pp_q30 = i128::try_from(
                rem_u128
                    .saturating_mul(u128::try_from(Q30_ONE).unwrap_or(1))
                    .isqrt(),
            )
            .unwrap_or(0);
            if l_pp_q30 <= 0 {
                c_mat.zeroize();
                l_mat.zeroize();
                slot_factors.zeroize();
                r0_evals.zeroize();
                return Err(Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
                    target_numerator: target_width.numerator(),
                    target_denominator: target_width.denominator(),
                    gadget_numerator: gadget_width.numerator(),
                    gadget_denominator: gadget_width.denominator(),
                    slot_index: Some(slot_index),
                    pivot_row: Some(pivot_row),
                });
            }
            if let Some(dst_pp) =
                l_mat.get_mut(pivot_row.saturating_mul(two_nu).saturating_add(pivot_row))
            {
                *dst_pp = ComplexQ30 {
                    re: l_pp_q30,
                    im: 0,
                };
            }

            for r in pivot_row.saturating_add(1)..two_nu {
                let mut sum_re_q60: i128 = 0;
                let mut sum_im_q60: i128 = 0;
                for m in 0..pivot_row {
                    let l_rm = l_mat
                        .get(r.saturating_mul(two_nu).saturating_add(m))
                        .copied()
                        .unwrap_or_default();
                    let l_pm = l_mat
                        .get(pivot_row.saturating_mul(two_nu).saturating_add(m))
                        .copied()
                        .unwrap_or_default();
                    sum_re_q60 = sum_re_q60.saturating_add(
                        l_rm.re
                            .saturating_mul(l_pm.re)
                            .saturating_add(l_rm.im.saturating_mul(l_pm.im)),
                    );
                    sum_im_q60 = sum_im_q60.saturating_add(
                        l_rm.im
                            .saturating_mul(l_pm.re)
                            .saturating_sub(l_rm.re.saturating_mul(l_pm.im)),
                    );
                }
                let c_rp = c_mat
                    .get(r.saturating_mul(two_nu).saturating_add(pivot_row))
                    .copied()
                    .unwrap_or_default();
                let num_re_q30 = c_rp.re.saturating_sub(round_shift_right_30(sum_re_q60));
                let num_im_q30 = c_rp.im.saturating_sub(round_shift_right_30(sum_im_q60));
                let l_rp_re = num_re_q30
                    .saturating_mul(Q30_ONE)
                    .checked_div(l_pp_q30)
                    .unwrap_or(0);
                let l_rp_im = num_im_q30
                    .saturating_mul(Q30_ONE)
                    .checked_div(l_pp_q30)
                    .unwrap_or(0);
                if let Some(dst_rp) =
                    l_mat.get_mut(r.saturating_mul(two_nu).saturating_add(pivot_row))
                {
                    *dst_rp = ComplexQ30 {
                        re: l_rp_re,
                        im: l_rp_im,
                    };
                }
            }
        }
        c_mat.zeroize();
        slot_factors.push(l_mat);
    }

    Ok(SchurCholeskyPlanQ30 {
        alpha_q30,
        s_prime_q30,
        scale_y2_q30,
        slot_factors,
        r0_evals,
    })
}

impl Drop for SchurCholeskyPlanQ30 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SchurCholeskyPlanQ30 {}
