//! Deterministic per-trial BDLOP auxiliary mask sampling (`b^{(e)} ∈ {0, 1}`, `g_0..g_{λ/2-1}`, `q_{1, mask}`),
//! `B_1 · y_{2, 1}` evaluation, and `4`-equation `R_p`-linear mask evaluation `u_{mask}` for [`super`].

use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::abdlop_commitment::{AbdlopModulusRing, AbdlopPublicMatrix, AbdlopRingElement};
use crate::mlwe_envelope_pop::STREAM_PAYLOAD_SCALE;
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    PackU64LeCoeffsParams, PackU64LeCoeffsPayload, PrimeRingDescriptor, RING_DEGREE_PRIMARY,
    RingAddModParams, RingAddModPayload, RingPolynomial, RingPolynomialConstructorParams,
    RingScaleModParams, RingScaleModPayload, SignedPolynomial, SignedSubParams, SignedSubPayload,
};

use super::crt_algebra::{
    crt_embed_signed, crt_inner_product, crt_zero, extract_crt_ring, make_crt_element,
};
use super::interface::{
    LNP22_VE_PROVING_MASKS_DOMAIN_TAG, Lnp22VeExactNormClaimKind, Lnp22VeParameterSet,
    Lnp22VeProverError,
};
use super::interface_containers::{Lnp22VePreparedStatement, Lnp22VePublicParameters};
use super::norm_bounds::pack_base3_signed_polynomials;
use super::secret_containers::{scrub_signed_polynomial, scrub_signed_polynomial_vec};
use super::witness_ops::{
    EvaluatedActiveClaim, eval_rp_ntt_matrix_times_signed_vec, get_or_init_a_rest_ntt,
    get_or_init_statement_rp_ntt,
};

/// Per-trial BDLOP auxiliary masks sampled deterministically from `(proving_seed, transcript_context, statement, trial)`.
pub(super) struct TrialBdlopAuxiliaries {
    /// Bimodal bit `b^{(e)} ∈ {0, 1}` committed in `m`.
    pub(super) bimodal_bit: u8,
    /// Bimodal projection sign `2 * b^{(e)} - 1 ∈ {-1, 1}` passed to `project_approximate_range`.
    pub(super) bimodal_sign: i8,
    /// `λ / 2` uniform `R_q` trace-vanishing garbage masks `g_0..g_{λ/2 - 1}` (`g_j[0] == 0`, `g_j[128] == 0`).
    pub(super) garbage_masks: Vec<AbdlopRingElement>,
    /// Uniform `R_q` degree-1 quadratic mask `q_{1, mask}` committed in `m_{ℓ - 1}`.
    pub(super) q1_mask: AbdlopRingElement,
}

/// Unbiased `modulus_bits`-masked rejection sampling of one `R_r` polynomial from `shake`.
fn sample_prime_poly_from_shake(
    shake: &mut Shake,
    ring: &PrimeRingDescriptor,
    zero_trace_slots: bool,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    let modulus = ring.modulus();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };
    let mut coeffs = Vec::with_capacity(RING_DEGREE_PRIMARY);
    let mut word = [0_u8; 8];
    while coeffs.len() < RING_DEGREE_PRIMARY {
        shake.squeeze(&mut word);
        let candidate = u64::from_le_bytes(word) & mask;
        if candidate < modulus {
            coeffs.push(candidate);
        }
    }
    word.zeroize();
    if zero_trace_slots {
        if let Some(c0) = coeffs.get_mut(0) {
            *c0 = 0;
        }
        if let Some(c128) = coeffs.get_mut(RING_DEGREE_PRIMARY.wrapping_shr(1)) {
            *c128 = 0;
        }
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients: coeffs,
    })
    .map_err(Lnp22VeProverError::LatticeRing)
}

/// Samples per-trial `(b^{(e)}, g_0..g_{λ/2 - 1}, q_{1, mask})` deterministically under `LNP22_VE_PROVING_MASKS_DOMAIN_TAG`.
pub(super) fn sample_trial_bdlop_auxiliaries(
    parameter_set: &Lnp22VeParameterSet,
    seed_bytes: &[u8],
    transcript_context: &[u8],
    statement_bytes: &[u8],
    trial_counter: u64,
) -> Result<TrialBdlopAuxiliaries, Lnp22VeProverError> {
    let ab = parameter_set.abdlop();
    let modulus_ring = ab.modulus_ring();
    let crt = extract_crt_ring(modulus_ring)?;
    let half_lambda = ab
        .garbage_boost_lambda()
        .checked_div(2)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let seed_len_u32 = u32::try_from(seed_bytes.len())
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let ctx_len_u32 = u32::try_from(transcript_context.len())
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let stmt_len_u32 = u32::try_from(statement_bytes.len())
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let mut shake = Shake::v256();
    shake.update(LNP22_VE_PROVING_MASKS_DOMAIN_TAG);
    shake.update(&seed_len_u32.to_le_bytes());
    shake.update(seed_bytes);
    shake.update(&ctx_len_u32.to_le_bytes());
    shake.update(transcript_context);
    shake.update(&stmt_len_u32.to_le_bytes());
    shake.update(statement_bytes);
    shake.update(&trial_counter.to_le_bytes());

    let mut bit_byte = [0_u8; 1];
    shake.squeeze(&mut bit_byte);
    let bimodal_bit = bit_byte[0] & 1;
    bit_byte.zeroize();
    let bimodal_sign: i8 = if bimodal_bit == 1 { 1 } else { -1 };

    let mut garbage_masks = Vec::with_capacity(half_lambda);
    for _ in 0..half_lambda {
        let gp = sample_prime_poly_from_shake(&mut shake, crt.primary_ring(), true)?;
        let gq = sample_prime_poly_from_shake(&mut shake, crt.auxiliary_ring(), true)?;
        garbage_masks.push(make_crt_element(modulus_ring, crt, gp, gq)?);
    }

    let qp = sample_prime_poly_from_shake(&mut shake, crt.primary_ring(), false)?;
    let qq = sample_prime_poly_from_shake(&mut shake, crt.auxiliary_ring(), false)?;
    let q1_mask = make_crt_element(modulus_ring, crt, qp, qq)?;

    Ok(TrialBdlopAuxiliaries {
        bimodal_bit,
        bimodal_sign,
        garbage_masks,
        q1_mask,
    })
}

/// Evaluates `B_1 · y_{2, 1} mod q` across all `ℓ` BDLOP commitment rows.
pub(super) fn evaluate_b1_times_y21<R: ILatticeRingCapability>(
    ring_cap: &R,
    abdlop_matrix: &AbdlopPublicMatrix,
    modulus_ring: &AbdlopModulusRing,
    y2_head: &[SignedPolynomial],
) -> Result<Vec<AbdlopRingElement>, Lnp22VeProverError> {
    let mut y21_el = Vec::with_capacity(y2_head.len());
    for poly in y2_head {
        y21_el.push(crt_embed_signed(ring_cap, modulus_ring, poly)?);
    }
    let mut out = Vec::with_capacity(abdlop_matrix.b1_rows().len());
    for row in abdlop_matrix.b1_rows() {
        if row.is_empty() {
            out.push(crt_zero(modulus_ring)?);
        } else {
            out.push(crt_inner_product(ring_cap, modulus_ring, row, &y21_el)?);
        }
    }
    Ok(out)
}

/// Evaluates all `4` `1`-step unchained `R_p`-linear mask vectors `(u_{mask, head}, u_{mask, kem_u}, u_{mask, kem_v}, u_{mask, pay})`
/// from `y_1` and serializes them in canonical `u64le` order into `out`.
pub(super) fn append_rp_linear_masks_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &Lnp22VePublicParameters,
    prepared_statement: &Lnp22VePreparedStatement,
    mask_y1: &[SignedPolynomial],
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeProverError> {
    let a_rest_ntt = get_or_init_a_rest_ntt(ring_cap, public_parameters)?;
    let stmt_ntt = get_or_init_statement_rp_ntt(ring_cap, prepared_statement)?;
    let ps = public_parameters.parameter_set();
    let ring = ps.payload_ring();
    let degree = CyclotomicDegree::Primary256;
    let rank = ps.module_rank();
    let erest_len = ps.e_rest_len();
    let nu_env = ps.nu_env();

    let erest_end = rank.saturating_add(erest_len);
    let bpos_end = erest_end.saturating_add(nu_env);
    let bneg_end = bpos_end.saturating_add(nu_env);
    let rkem_end = bneg_end.saturating_add(nu_env);
    let ekem0_end = rkem_end.saturating_add(nu_env);
    let ekem1_idx = ekem0_end;
    let estr_start = ekem1_idx.saturating_add(1);
    let estr_end = estr_start.saturating_add(erest_len);

    let y_ahead = mask_y1
        .get(..rank)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_erest = mask_y1
        .get(rank..erest_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_bpos = mask_y1
        .get(erest_end..bpos_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_bneg = mask_y1
        .get(bpos_end..bneg_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_rkem0 = mask_y1
        .get(bneg_end..rkem_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_ekem0 = mask_y1
        .get(rkem_end..ekem0_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_ekem1 = mask_y1
        .get(ekem1_idx)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let y_estr = mask_y1
        .get(estr_start..estr_end)
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;

    let mut y_seph = Vec::with_capacity(nu_env);
    for (bp, bn) in y_bpos.iter().zip(y_bneg.iter()) {
        y_seph.push(
            ring_cap
                .signed_sub(
                    SignedSubParams { degree },
                    SignedSubPayload { lhs: bp, rhs: bn },
                )
                .map_err(Lnp22VeProverError::LatticeRing)?
                .difference,
        );
    }

    let push_rp = |poly: &RingPolynomial, buf: &mut Vec<u8>| -> Result<(), Lnp22VeProverError> {
        let le = ring_cap
            .pack_u64le_coeffs(
                PackU64LeCoeffsParams { ring: ring.clone() },
                PackU64LeCoeffsPayload { polynomial: poly },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .packed;
        buf.extend_from_slice(le.le_bytes());
        Ok(())
    };

    // 1. u_{mask, head} = y_{a_head} + A_{rest} * y_{e_rest} mod p
    let arest_y = eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, a_rest_ntt, y_erest)?;
    for (ya, ae) in y_ahead.iter().zip(arest_y.iter()) {
        let ya_mod = ring_cap
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: ya },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        let sum = ring_cap
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &ya_mod,
                    rhs: ae,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .sum;
        push_rp(&sum, out)?;
    }

    // 2. u_{mask, kem_u} = B_0 * y_{r_kem_0} + y_{e_kem_0} mod p
    let b0_yr = eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.b0_rows, y_rkem0)?;
    for (b0_row, yek0) in b0_yr.iter().zip(y_ekem0.iter()) {
        let yek0_mod = ring_cap
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: yek0 },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        let sum = ring_cap
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: b0_row,
                    rhs: &yek0_mod,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .sum;
        push_rp(&sum, out)?;
    }

    // 3. u_{mask, kem_v} = <t_B, y_{r_kem_0}> + y_{e_kem_1} + kem_message_scale * pack_base3(y_{s_eph}) mod p
    let tb_yr = eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.tb_rows, y_rkem0)?;
    let tb_ip = tb_yr
        .first()
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let yek1_mod = ring_cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload {
                polynomial: y_ekem1,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .polynomial;
    let mut ym_packed = pack_base3_signed_polynomials(&y_seph)?;
    let ym_mod = ring_cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload {
                polynomial: &ym_packed,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .polynomial;
    scrub_signed_polynomial(&mut ym_packed);
    let ym_scaled = ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: ring.clone(),
                scalar: ps.kem_message_scale(),
            },
            RingScaleModPayload {
                polynomial: &ym_mod,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .scaled;
    let vp1 = ring_cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: tb_ip,
                rhs: &yek1_mod,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .sum;
    let v_mask = ring_cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: &vp1,
                rhs: &ym_scaled,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .sum;
    push_rp(&v_mask, out)?;

    // 4. u_{mask, pay} = A_{str} * y_{s_eph} + y_{e_str} + 8 * y_{e_rest} mod p
    let astr_ys = eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.astr_rows, &y_seph);
    scrub_signed_polynomial_vec(&mut y_seph);
    let astr_ys = astr_ys?;
    for ((as_row, yestr), yerest) in astr_ys.iter().zip(y_estr.iter()).zip(y_erest.iter()) {
        let yestr_mod = ring_cap
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: yestr },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        let yerest_mod = ring_cap
            .embed_signed(
                EmbedSignedParams { ring: ring.clone() },
                EmbedSignedPayload { polynomial: yerest },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        let scaled_er = ring_cap
            .scale_mod(
                RingScaleModParams {
                    ring: ring.clone(),
                    scalar: STREAM_PAYLOAD_SCALE,
                },
                RingScaleModPayload {
                    polynomial: &yerest_mod,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .scaled;
        let p1 = ring_cap
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: as_row,
                    rhs: &yestr_mod,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .sum;
        let pay_mask = ring_cap
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload {
                    lhs: &p1,
                    rhs: &scaled_er,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .sum;
        push_rp(&pay_mask, out)?;
    }

    Ok(())
}

/// RAII guard scrubbing its secret `Vec<SignedPolynomial>` on drop.
pub(super) struct ScrubbingSignedVec(pub(super) Vec<SignedPolynomial>);

impl Drop for ScrubbingSignedVec {
    fn drop(&mut self) {
        scrub_signed_polynomial_vec(&mut self.0);
    }
}

/// Encodes `polys` as little-endian `i64` coefficients into `out` for Stage-2 transcript absorption.
pub(super) fn encode_signed_polys_i64le(polys: &[SignedPolynomial], out: &mut Vec<u8>) {
    for poly in polys {
        for &c in poly.coefficients() {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
}

/// Frames `(transcript_statement_bytes, transcript_context)` injectively for `ProjectionStage` (`RO1`).
pub(super) fn frame_statement_and_context(
    statement_bytes: &[u8],
    transcript_context: &[u8],
) -> Result<Vec<u8>, Lnp22VeProverError> {
    let stmt_len = u32::try_from(statement_bytes.len())
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let ctx_len = u32::try_from(transcript_context.len())
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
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

/// Assembled Ajtai witness vector `s_1` (signed guard + CRT elements) and active exact-norm claim count.
pub(super) struct BuiltAjtaiWitness {
    pub(super) s1_guard: ScrubbingSignedVec,
    pub(super) s1_elements: Vec<AbdlopRingElement>,
    pub(super) claim_count: usize,
}

/// Decomposes exact binary slack across all active claims and constructs [`BuiltAjtaiWitness`].
pub(super) fn build_ajtai_witness_and_verify_exact_claims<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    parameter_set: &Lnp22VeParameterSet,
    witness: &super::Lnp22VeDeliveryWitness,
    active_claims_raw: Vec<EvaluatedActiveClaim>,
) -> Result<BuiltAjtaiWitness, Lnp22VeProverError>
where
    R: ILatticeRingCapability,
    A: crate::abdlop_commitment::IAbdlopCommitmentCapability,
{
    let abdlop = parameter_set.abdlop();
    let modulus_ring = abdlop.modulus_ring().clone();
    let proj_l2_bound_sq = abdlop.max_projection_l2_squared();
    let mut claim_vec_guards: Vec<(super::Lnp22VeExactNormClaimKind, ScrubbingSignedVec)> =
        active_claims_raw
            .into_iter()
            .map(|entry| (entry.claim_kind, ScrubbingSignedVec(entry.witness_vector)))
            .collect();

    let mut s1_guard = ScrubbingSignedVec(Vec::with_capacity(abdlop.ajtai_cols_m1()));
    s1_guard.0.extend_from_slice(witness.a_head());
    s1_guard.0.extend_from_slice(witness.e_rest());
    s1_guard.0.extend_from_slice(witness.b_eph_pos());
    s1_guard.0.extend_from_slice(witness.b_eph_neg());
    s1_guard.0.extend_from_slice(witness.r_kem_0());
    s1_guard.0.extend_from_slice(witness.e_kem_0());
    s1_guard.0.push(witness.e_kem_1().clone());
    s1_guard.0.extend_from_slice(witness.e_str());

    let mut s1_elements = Vec::with_capacity(abdlop.ajtai_cols_m1());
    for poly in &s1_guard.0 {
        s1_elements.push(crt_embed_signed(ring_cap, &modulus_ring, poly)?);
    }

    let rank = parameter_set.module_rank();
    let mu = rank.saturating_add(parameter_set.e_rest_len());
    let mu0 = mu.saturating_sub(2);
    let nu_env = parameter_set.nu_env();
    let kem_start = mu.saturating_add(nu_env.saturating_mul(2));
    let estr_start = kem_start.saturating_add(nu_env.saturating_mul(2).saturating_add(1));
    let estr_end = estr_start.saturating_add(parameter_set.e_rest_len());

    let mut exact_claims_crt = Vec::with_capacity(claim_vec_guards.len());
    for (claim_kind, vec_guard) in &mut claim_vec_guards {
        let bound_squared = parameter_set
            .claim_bound_l2_squared(*claim_kind)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let gadget = abdlop_cap
            .decompose_exact_l2_norm_slack(
                crate::abdlop_commitment::DecomposeExactL2NormSlackParams {
                    modulus_ring: modulus_ring.clone(),
                    bound_squared,
                    projection_l2_bound_squared: proj_l2_bound_sq,
                },
                crate::abdlop_commitment::DecomposeExactL2NormSlackPayload {
                    witness_vector: &vec_guard.0,
                },
            )
            .map_err(Lnp22VeProverError::AbdlopCommitment)?
            .gadget;

        let w_crt = match *claim_kind {
            Lnp22VeExactNormClaimKind::HeadSyndromeAHead => s1_elements
                .get(..rank)
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?
                .to_vec(),
            Lnp22VeExactNormClaimKind::FullCredentialVector => s1_elements
                .get(..mu)
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?
                .to_vec(),
            Lnp22VeExactNormClaimKind::ScalarHintB1 => vec![
                s1_elements
                    .get(mu0)
                    .cloned()
                    .ok_or(Lnp22VeProverError::ParameterSetMismatch)?,
            ],
            Lnp22VeExactNormClaimKind::EnvelopeKemCoins => s1_elements
                .get(kem_start..estr_start)
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?
                .to_vec(),
            Lnp22VeExactNormClaimKind::StreamMaskNoise => s1_elements
                .get(estr_start..estr_end)
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?
                .to_vec(),
            Lnp22VeExactNormClaimKind::LinearInvariantPhi1
            | Lnp22VeExactNormClaimKind::LinearInvariantPhi2
            | Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp => {
                let mut embedded = Vec::with_capacity(vec_guard.0.len());
                for poly in &vec_guard.0 {
                    embedded.push(crt_embed_signed(ring_cap, &modulus_ring, poly)?);
                }
                embedded
            }
        };
        let slack_poly = gadget.slack_bits_poly().clone();
        let slack_crt = crt_embed_signed(ring_cap, &modulus_ring, &slack_poly)?;
        s1_guard.0.push(slack_poly);
        s1_elements.push(slack_crt.clone());
        exact_claims_crt.push(crate::abdlop_commitment::ExactNormClaim {
            witness_elements: w_crt,
            power_weights_element: gadget.power_weights_element().clone(),
            slack_bits_element: slack_crt,
            bound_squared,
        });
    }
    let claim_count = exact_claims_crt.len();
    claim_vec_guards.clear();

    let binary_start = parameter_set
        .module_rank()
        .saturating_add(parameter_set.e_rest_len());
    let binary_eph_end = binary_start.saturating_add(parameter_set.nu_env().saturating_mul(2));
    let slack_start = abdlop.ajtai_cols_m1().saturating_sub(claim_count);
    let mut binary_elements = Vec::with_capacity(
        parameter_set
            .nu_env()
            .saturating_mul(2)
            .saturating_add(claim_count),
    );
    if let Some(s) = s1_elements.get(binary_start..binary_eph_end) {
        binary_elements.extend_from_slice(s);
    }
    if let Some(s) = s1_elements.get(slack_start..) {
        binary_elements.extend_from_slice(s);
    }
    let _ = abdlop_cap
        .evaluate_exact_norm_residuals(
            crate::abdlop_commitment::EvaluateExactNormResidualsParams {
                modulus_ring,
                projection_l2_bound_squared: proj_l2_bound_sq,
            },
            crate::abdlop_commitment::EvaluateExactNormResidualsPayload {
                claims: &exact_claims_crt,
                binary_elements: &binary_elements,
            },
        )
        .map_err(Lnp22VeProverError::AbdlopCommitment)?;

    Ok(BuiltAjtaiWitness {
        s1_guard,
        s1_elements,
        claim_count,
    })
}
