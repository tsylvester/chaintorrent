//! Pure-integer `[MP12]` `SampleG` backward nearest-plane gadget preimage sampler over `S_τ` for
//! [`super::Mp12TrapdoorEngine`].

use zeroize::Zeroize;

use crate::discrete_gaussian::{
    GaussianWidth, GaussianWidthConstructorParams, IDiscreteGaussianCapability,
    MAX_COSET_CENTER_DENOMINATOR, RationalCosetCenter, RationalCosetCenterConstructorParams,
    SampleCosetScalarsParams, SampleCosetScalarsPayload,
};
use crate::ntt_ring::{
    ILatticeRingCapability, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::descriptors::check_poly_ring_match;
use super::gentrap_and_hints::validate_seed_tag_context;
use super::interface::{I256, Mp12GadgetDescriptor, Mp12TrapdoorError, SAMPLE_G_WIDTH_SCALE, U256};
use super::interface_ops::{
    Mp12TrapdoorEngine, SampleGParams, SampleGPayload, SampleGReturn, SampleGSuccessReturn,
};
use super::uint256_widths::check_gadget_width_smoothing;

fn compute_sample_g_step_widths(
    descriptor: &Mp12GadgetDescriptor,
    gadget_width: GaussianWidth,
    d_norms: &[u128],
) -> Result<Vec<GaussianWidth>, Mp12TrapdoorError> {
    let tau = descriptor.gadget_digits();
    let b = u128::from(descriptor.gadget_base());
    let p = u128::from(descriptor.ring().modulus());
    let scale = u128::from(SAMPLE_G_WIDTH_SCALE);
    let scale_sq = scale.saturating_mul(scale);
    let b_sq_scaled = scale_sq.saturating_mul(b.saturating_mul(b));

    let num_g = u128::from(gadget_width.numerator());
    let den_g = u128::from(gadget_width.denominator());
    let num_g_scaled_sq = U256::from_u128(num_g).mul_u128(scale_sq);

    let mut step_widths = Vec::with_capacity(tau);
    for j in 0..tau {
        let norm_sq_scaled = if j.saturating_add(1) < tau {
            let dj = d_norms.get(j).copied().unwrap_or(1).max(1);
            let frac = scale_sq.checked_div(dj).unwrap_or(0);
            b_sq_scaled.saturating_add(frac)
        } else {
            let d_last = d_norms.get(j).copied().unwrap_or(1).max(1);
            let sp = scale.saturating_mul(p);
            let sp_sq = U256::mul_u128_u128(sp, sp);
            sp_sq.div_u128(d_last).to_u128_saturating()
        };
        let norm_scaled = norm_sq_scaled.isqrt().max(1);
        let den_combined = den_g.saturating_mul(norm_scaled).max(1);
        let quot_128 = num_g_scaled_sq.div_u128(den_combined).to_u128_saturating();
        let (step_num, step_den) = if let Ok(num_u64) = u64::try_from(quot_128) {
            (num_u64.max(1), SAMPLE_G_WIDTH_SCALE)
        } else {
            let unscaled = quot_128.checked_div(scale).unwrap_or(1);
            let clamped = u64::try_from(unscaled).unwrap_or(u64::MAX).max(1);
            (clamped, 1_u64)
        };
        let width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: step_num,
            denominator: step_den,
        })
        .map_err(Mp12TrapdoorError::DiscreteGaussian)?;
        step_widths.push(width);
    }
    Ok(step_widths)
}

fn build_shifted_coset_center(
    num_256: I256,
    den_128: u128,
) -> Result<RationalCosetCenter, Mp12TrapdoorError> {
    let max_den_bits =
        u128::BITS.saturating_sub(u128::from(MAX_COSET_CENTER_DENOMINATOR).leading_zeros());
    let den_bits = u128::BITS.saturating_sub(den_128.leading_zeros());
    let den_shift = den_bits.saturating_sub(max_den_bits);

    let mag_bits = num_256.magnitude.bit_length();
    let mag_shift = mag_bits.saturating_sub(126);
    let shift = den_shift.max(mag_shift);

    let shifted_den_128 = if shift == 0 {
        den_128
    } else {
        den_128.wrapping_shr(shift).max(1)
    };
    let denominator = u64::try_from(shifted_den_128)
        .unwrap_or(MAX_COSET_CENTER_DENOMINATOR)
        .clamp(1, MAX_COSET_CENTER_DENOMINATOR);

    let shifted_mag_128 = num_256.magnitude.shr_bits(shift).to_u128_saturating();
    let signed_mag = i128::try_from(shifted_mag_128).unwrap_or(i128::MAX);
    let numerator = if num_256.negative {
        signed_mag.saturating_neg()
    } else {
        signed_mag
    };

    RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
        numerator,
        denominator,
    })
    .map_err(Mp12TrapdoorError::DiscreteGaussian)
}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    pub(super) fn sample_g_impl(
        &self,
        params: SampleGParams,
        payload: SampleGPayload<'_>,
    ) -> SampleGReturn {
        let b = params.descriptor.gadget_base();
        check_gadget_width_smoothing(b, params.gadget_width)?;

        let nu = params.descriptor.module_rank();
        if payload.syndrome.len() != nu {
            return Err(Mp12TrapdoorError::SyndromeLengthMismatch {
                expected_rows: nu,
                actual_rows: payload.syndrome.len(),
            });
        }
        for poly in payload.syndrome {
            check_poly_ring_match(params.descriptor.ring(), poly)?;
        }
        validate_seed_tag_context(payload.seed, payload.domain_tag, payload.transcript_context)?;

        let tau = params.descriptor.gadget_digits();
        let degree = params.descriptor.degree();
        let d = degree.degree();
        let p = params.descriptor.ring().modulus();
        let b_128 = u128::from(b);
        let b_sq_128 = b_128.saturating_mul(b_128);

        // Precompute b_powers [1, b, ..., b^tau] and D_j = sum_{m=0}^j b^{2m}.
        let mut b_powers = Vec::with_capacity(tau.saturating_add(1));
        let mut d_norms = Vec::with_capacity(tau);
        let mut cur_b_pow: u128 = 1;
        let mut cur_d: u128 = 0;
        let mut cur_b2_pow: u128 = 1;
        for _ in 0..tau {
            b_powers.push(cur_b_pow);
            cur_d = cur_d.saturating_add(cur_b2_pow);
            d_norms.push(cur_d);
            cur_b_pow = cur_b_pow.saturating_mul(b_128);
            cur_b2_pow = cur_b2_pow.saturating_mul(b_sq_128);
        }
        b_powers.push(cur_b_pow);

        let step_widths =
            compute_sample_g_step_widths(&params.descriptor, params.gadget_width, &d_norms)?;

        // Decompose p in base b and precompute p_prefix[j] = sum_{m=0}^j p_m b^m.
        let mut p_digits = vec![0_u64; tau];
        let mut p_prefix = vec![0_u64; tau];
        let mut rem_p = p;
        let mut running_p: u64 = 0;
        for m in 0..tau {
            let digit = rem_p.checked_rem(b).unwrap_or(0);
            rem_p = rem_p.checked_div(b).unwrap_or(0);
            if let Some(slot) = p_digits.get_mut(m) {
                *slot = digit;
            }
            let pow_m = params
                .descriptor
                .gadget_powers()
                .get(m)
                .copied()
                .unwrap_or(0);
            running_p = running_p.saturating_add(digit.saturating_mul(pow_m));
            if let Some(pref) = p_prefix.get_mut(m) {
                *pref = running_p;
            }
        }

        // Decompose all M = nu * d residues u in base b.
        let total_coords = nu.saturating_mul(d);
        let mut u_flat = Vec::with_capacity(total_coords);
        let mut t_digits = vec![vec![0_u64; tau]; total_coords];
        let mut u_prefix = vec![vec![0_u64; tau]; total_coords];

        for (row_idx, poly) in payload.syndrome.iter().enumerate() {
            for (coeff_idx, &u_val) in poly.coefficients().iter().enumerate() {
                let coord = row_idx.saturating_mul(d).saturating_add(coeff_idx);
                u_flat.push(u_val);
                let mut rem_u = u_val;
                let mut running_u: u64 = 0;
                for m in 0..tau {
                    let digit = rem_u.checked_rem(b).unwrap_or(0);
                    rem_u = rem_u.checked_div(b).unwrap_or(0);
                    if let Some(t_slot) = t_digits.get_mut(coord).and_then(|v| v.get_mut(m)) {
                        *t_slot = digit;
                    }
                    let pow_m = params
                        .descriptor
                        .gadget_powers()
                        .get(m)
                        .copied()
                        .unwrap_or(0);
                    running_u = running_u.saturating_add(digit.saturating_mul(pow_m));
                    if let Some(u_pref) = u_prefix.get_mut(coord).and_then(|v| v.get_mut(m)) {
                        *u_pref = running_u;
                    }
                }
            }
        }

        let mut x_draws = vec![vec![0_i64; total_coords]; tau];
        let last_step = tau.saturating_sub(1);

        // Step j = tau - 1: center = -u / p.
        let mut centers = Vec::with_capacity(total_coords);
        for &u_val in &u_flat {
            let center = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                numerator: i128::from(u_val).saturating_neg(),
                denominator: p,
            })
            .map_err(Mp12TrapdoorError::DiscreteGaussian)?;
            centers.push(center);
        }
        let top_width = step_widths
            .get(last_step)
            .copied()
            .unwrap_or(params.gadget_width);
        let top_draw_res = self.gaussian_capability.sample_coset_scalars(
            SampleCosetScalarsParams {
                width: top_width,
                stream_counter: u64::try_from(last_step).unwrap_or(0),
            },
            SampleCosetScalarsPayload {
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
                coset_centers: &centers,
            },
        );
        centers.clear();
        let top_samples = match top_draw_res {
            Ok(res) => res.samples,
            Err(err) => {
                u_flat.zeroize();
                for row in &mut t_digits {
                    row.zeroize();
                }
                for row in &mut u_prefix {
                    row.zeroize();
                }
                return Err(Mp12TrapdoorError::DiscreteGaussian(err));
            }
        };
        if let Some(dst_last) = x_draws.get_mut(last_step) {
            dst_last.copy_from_slice(top_samples.samples());
        }

        let p_top_i128 = i128::from(p_digits.get(last_step).copied().unwrap_or(0));
        let mut c_next = vec![0_i128; total_coords];
        for coord in 0..total_coords {
            let t_last = i128::from(
                t_digits
                    .get(coord)
                    .and_then(|v| v.get(last_step))
                    .copied()
                    .unwrap_or(0),
            );
            let x_top = i128::from(
                x_draws
                    .get(last_step)
                    .and_then(|v| v.get(coord))
                    .copied()
                    .unwrap_or(0),
            );
            if let Some(c_slot) = c_next.get_mut(coord) {
                *c_slot = t_last
                    .saturating_neg()
                    .saturating_sub(x_top.saturating_mul(p_top_i128));
            }
        }

        // Steps j = tau - 2 down to 0.
        for j in (0..last_step).rev() {
            let b_j1 = b_powers.get(j.saturating_add(1)).copied().unwrap_or(1);
            let d_j = d_norms.get(j).copied().unwrap_or(1);
            let d_j1 = d_norms.get(j.saturating_add(1)).copied().unwrap_or(1);
            let p_pref_j = i128::from(p_prefix.get(j).copied().unwrap_or(0));
            let p_digit_j = i128::from(p_digits.get(j).copied().unwrap_or(0));

            centers.clear();
            for coord in 0..total_coords {
                let u_pref_j = i128::from(
                    u_prefix
                        .get(coord)
                        .and_then(|v| v.get(j))
                        .copied()
                        .unwrap_or(0),
                );
                let x_top = i128::from(
                    x_draws
                        .get(last_step)
                        .and_then(|v| v.get(coord))
                        .copied()
                        .unwrap_or(0),
                );
                let h_j = u_pref_j
                    .saturating_neg()
                    .saturating_sub(x_top.saturating_mul(p_pref_j));
                let c_j1 = c_next.get(coord).copied().unwrap_or(0);
                let num_256 = I256::mul_u128_i128(b_j1, h_j).sub(I256::mul_u128_i128(d_j, c_j1));
                let center = build_shifted_coset_center(num_256, d_j1)?;
                centers.push(center);
            }

            let step_w = step_widths.get(j).copied().unwrap_or(params.gadget_width);
            let step_res = self.gaussian_capability.sample_coset_scalars(
                SampleCosetScalarsParams {
                    width: step_w,
                    stream_counter: u64::try_from(j).unwrap_or(0),
                },
                SampleCosetScalarsPayload {
                    seed: payload.seed,
                    domain_tag: payload.domain_tag,
                    transcript_context: payload.transcript_context,
                    coset_centers: &centers,
                },
            );
            centers.clear();
            let step_samples = match step_res {
                Ok(res) => res.samples,
                Err(err) => {
                    u_flat.zeroize();
                    c_next.zeroize();
                    for row in &mut t_digits {
                        row.zeroize();
                    }
                    for row in &mut u_prefix {
                        row.zeroize();
                    }
                    for row in &mut x_draws {
                        row.zeroize();
                    }
                    return Err(Mp12TrapdoorError::DiscreteGaussian(err));
                }
            };
            if let Some(dst_j) = x_draws.get_mut(j) {
                dst_j.copy_from_slice(step_samples.samples());
            }

            let b_i128 = i128::from(b);
            for coord in 0..total_coords {
                let t_j = i128::from(
                    t_digits
                        .get(coord)
                        .and_then(|v| v.get(j))
                        .copied()
                        .unwrap_or(0),
                );
                let x_top = i128::from(
                    x_draws
                        .get(last_step)
                        .and_then(|v| v.get(coord))
                        .copied()
                        .unwrap_or(0),
                );
                let x_j = i128::from(
                    x_draws
                        .get(j)
                        .and_then(|v| v.get(coord))
                        .copied()
                        .unwrap_or(0),
                );
                if let Some(c_slot) = c_next.get_mut(coord) {
                    *c_slot = t_j
                        .saturating_neg()
                        .saturating_sub(x_top.saturating_mul(p_digit_j))
                        .saturating_sub(b_i128.saturating_mul(x_j));
                }
            }
        }

        // Assemble z = t + S_tau * x into w = nu * tau SignedPolynomials.
        let w = params.descriptor.gadget_columns();
        let mut gadget_preimage = Vec::with_capacity(w);
        let b_i128 = i128::from(b);

        for row_idx in 0..nu {
            let row_base = row_idx.saturating_mul(d);
            for m in 0..tau {
                let p_m = i128::from(p_digits.get(m).copied().unwrap_or(0));
                let mut coeffs = Vec::with_capacity(d);
                for coeff_idx in 0..d {
                    let coord = row_base.saturating_add(coeff_idx);
                    let t_m = i128::from(
                        t_digits
                            .get(coord)
                            .and_then(|v| v.get(m))
                            .copied()
                            .unwrap_or(0),
                    );
                    let x_top = i128::from(
                        x_draws
                            .get(last_step)
                            .and_then(|v| v.get(coord))
                            .copied()
                            .unwrap_or(0),
                    );
                    let b_xm = if m < last_step {
                        let xm = i128::from(
                            x_draws
                                .get(m)
                                .and_then(|v| v.get(coord))
                                .copied()
                                .unwrap_or(0),
                        );
                        b_i128.saturating_mul(xm)
                    } else {
                        0_i128
                    };
                    let prev_x = if m > 0 {
                        let prev_idx = m.saturating_sub(1);
                        i128::from(
                            x_draws
                                .get(prev_idx)
                                .and_then(|v| v.get(coord))
                                .copied()
                                .unwrap_or(0),
                        )
                    } else {
                        0_i128
                    };
                    let z_val_128 = t_m
                        .saturating_add(b_xm)
                        .saturating_sub(prev_x)
                        .saturating_add(p_m.saturating_mul(x_top));
                    let z_i64 = i64::try_from(z_val_128).unwrap_or(i64::MIN);
                    coeffs.push(z_i64);
                }
                let poly_res = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                    degree,
                    coefficients: coeffs,
                });
                match poly_res {
                    Ok(poly) => gadget_preimage.push(poly),
                    Err(err) => {
                        u_flat.zeroize();
                        c_next.zeroize();
                        for row in &mut t_digits {
                            row.zeroize();
                        }
                        for row in &mut u_prefix {
                            row.zeroize();
                        }
                        for row in &mut x_draws {
                            row.zeroize();
                        }
                        return Err(Mp12TrapdoorError::LatticeRing(err));
                    }
                }
            }
        }

        u_flat.zeroize();
        c_next.zeroize();
        for row in &mut t_digits {
            row.zeroize();
        }
        for row in &mut u_prefix {
            row.zeroize();
        }
        for row in &mut x_draws {
            row.zeroize();
        }

        Ok(SampleGSuccessReturn { gadget_preimage })
    }
}
