//! Four-equation `1`-step unchained `R_p`-linear mask reconstruction (`u_{mask, head}`, `u_{mask, kem_u}`,
//! `u_{mask, kem_v}`, `u_{mask, pay}`) in [`super::Lnp22VeLinearRelationKind::ALL`] order (`CD-03`, `CR-09`).

use crate::abdlop_commitment::AbdlopSymmetricChallenge;
use crate::lnp22_ve_prover::{Lnp22VePreparedStatement, Lnp22VePublicParameters};
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    NttForwardParams, NttForwardPayload, NttInnerProductParams, NttInnerProductPayload,
    NttInverseParams, NttInversePayload, NttPolynomial, PackU64LeCoeffsParams,
    PackU64LeCoeffsPayload, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingAddModParams,
    RingAddModPayload, RingPolynomial, RingPolynomialConstructorParams, RingScaleModParams,
    RingScaleModPayload, RingSubModParams, RingSubModPayload, SignedPolynomial, SignedSubParams,
    SignedSubPayload,
};

use super::interface::{Lnp22VeLinearRelationKind, Lnp22VeVerifierError};

/// `E81` payload stream scaling constant (`8`).
const STREAM_PAYLOAD_SCALE_FACTOR: u64 = 8;
/// Base-`3` ternary KEM radix (`3`).
const TERNARY_RADIX_FACTOR: u64 = 3;

fn embed_signed_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &SignedPolynomial,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload { polynomial: poly },
        )
        .map(|ok| ok.polynomial)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn ntt_forward_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> Result<NttPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload { polynomial: poly },
        )
        .map(|ok| ok.ntt_polynomial)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn mul_rp_by_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
    rhs_ntt: &NttPolynomial,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    let lhs_ntt = ntt_forward_rp(ring_cap, ring, poly)?;
    let ip = ring_cap
        .ntt_inner_product(
            NttInnerProductParams { ring: ring.clone() },
            NttInnerProductPayload {
                lhs: std::slice::from_ref(&lhs_ntt),
                rhs: std::slice::from_ref(rhs_ntt),
            },
        )
        .map_err(Lnp22VeVerifierError::LatticeRing)?
        .inner_product;
    ring_cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &ip,
            },
        )
        .map(|ok| ok.polynomial)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn eval_rp_matrix_times_signed_vec<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    matrix_rows: &[Vec<RingPolynomial>],
    signed_vec: &[SignedPolynomial],
) -> Result<Vec<RingPolynomial>, Lnp22VeVerifierError> {
    let mut vec_ntt = Vec::with_capacity(signed_vec.len());
    for poly in signed_vec {
        let emb = embed_signed_rp(ring_cap, ring, poly)?;
        vec_ntt.push(ntt_forward_rp(ring_cap, ring, &emb)?);
    }
    let mut out = Vec::with_capacity(matrix_rows.len());
    for row in matrix_rows {
        let mut row_ntt = Vec::with_capacity(row.len());
        for entry in row {
            row_ntt.push(ntt_forward_rp(ring_cap, ring, entry)?);
        }
        let ip = ring_cap
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: &row_ntt,
                    rhs: &vec_ntt,
                },
            )
            .map_err(Lnp22VeVerifierError::LatticeRing)?
            .inner_product;
        let poly = ring_cap
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &ip,
                },
            )
            .map_err(Lnp22VeVerifierError::LatticeRing)?
            .polynomial;
        out.push(poly);
    }
    Ok(out)
}

fn add_mod_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs, rhs },
        )
        .map(|ok| ok.sum)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn sub_mod_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .sub_mod(
            RingSubModParams { ring: ring.clone() },
            RingSubModPayload { lhs, rhs },
        )
        .map(|ok| ok.difference)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn scale_mod_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    scalar: u64,
    poly: &RingPolynomial,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: ring.clone(),
                scalar,
            },
            RingScaleModPayload { polynomial: poly },
        )
        .map(|ok| ok.scaled)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn push_rp_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeVerifierError> {
    let packed = ring_cap
        .pack_u64le_coeffs(
            PackU64LeCoeffsParams { ring: ring.clone() },
            PackU64LeCoeffsPayload { polynomial: poly },
        )
        .map_err(Lnp22VeVerifierError::LatticeRing)?
        .packed;
    out.extend_from_slice(packed.le_bytes());
    Ok(())
}

/// Evaluates `∑_{j=0}^{ν_{env}-1} 3^j · z_{s_eph, j} mod p` directly in `R_p` with zero `i64` overflow risk.
fn pack_base3_mod_p<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    z_seph: &[SignedPolynomial],
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    let p = ring.modulus();
    let mut acc = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients: vec![0_u64; RING_DEGREE_PRIMARY],
    })
    .map_err(Lnp22VeVerifierError::LatticeRing)?;
    let mut power_3: u64 = 1;
    for poly in z_seph {
        let emb = embed_signed_rp(ring_cap, ring, poly)?;
        let term = scale_mod_rp(ring_cap, ring, power_3, &emb)?;
        acc = add_mod_rp(ring_cap, ring, &acc, &term)?;
        let next_pow = u128::from(power_3)
            .wrapping_mul(u128::from(TERNARY_RADIX_FACTOR))
            .checked_rem(u128::from(p))
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        power_3 =
            u64::try_from(next_pow).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    }
    Ok(acc)
}

/// Reconstructs all `4` `1`-step unchained `R_p`-linear mask vectors in [`Lnp22VeLinearRelationKind::ALL`] order
/// from `(z_1, c, A_{rest}, u, B_0, t_B, A_{str}, E_n)` and serializes them into `out` for Stage-4 `RO4` hashing.
pub(super) fn append_reconstructed_rp_linear_masks_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &Lnp22VePublicParameters,
    prepared_statement: &Lnp22VePreparedStatement,
    z1: &[SignedPolynomial],
    challenge: &AbdlopSymmetricChallenge,
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeVerifierError> {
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

    let z_ahead = z1
        .get(..rank)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_erest = z1
        .get(rank..erest_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_bpos = z1
        .get(erest_end..bpos_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_bneg = z1
        .get(bpos_end..bneg_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_rkem0 = z1
        .get(bneg_end..rkem_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_ekem0 = z1
        .get(rkem_end..ekem0_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_ekem1 = z1
        .get(ekem1_idx)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z_estr = z1
        .get(estr_start..estr_end)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

    let mut z_seph = Vec::with_capacity(nu_env);
    for (bp, bn) in z_bpos.iter().zip(z_bneg.iter()) {
        z_seph.push(
            ring_cap
                .signed_sub(
                    SignedSubParams { degree },
                    SignedSubPayload { lhs: bp, rhs: bn },
                )
                .map_err(Lnp22VeVerifierError::LatticeRing)?
                .difference,
        );
    }

    let c_p = embed_signed_rp(ring_cap, ring, challenge.polynomial())?;
    let c_p_ntt = ntt_forward_rp(ring_cap, ring, &c_p)?;

    for relation_kind in Lnp22VeLinearRelationKind::ALL {
        match relation_kind {
            Lnp22VeLinearRelationKind::HeadSyndromeReconstruction => {
                // u_{mask, head} = z_{a_head} + A_{rest} * z_{e_rest} - c * u mod p
                let arest_z = eval_rp_matrix_times_signed_vec(
                    ring_cap,
                    ring,
                    public_parameters.a_rest_rows(),
                    z_erest,
                )?;
                for ((za, ae), u_i) in z_ahead
                    .iter()
                    .zip(arest_z.iter())
                    .zip(public_parameters.target_syndrome_u().iter())
                {
                    let za_mod = embed_signed_rp(ring_cap, ring, za)?;
                    let sum = add_mod_rp(ring_cap, ring, &za_mod, ae)?;
                    let c_u = mul_rp_by_ntt(ring_cap, ring, u_i, &c_p_ntt)?;
                    let mask_i = sub_mod_rp(ring_cap, ring, &sum, &c_u)?;
                    push_rp_u64le(ring_cap, ring, &mask_i, out)?;
                }
            }
            Lnp22VeLinearRelationKind::KemFirstComponentU => {
                // u_{mask, kem_u} = B_0 * z_{r_kem_0} + z_{e_kem_0} - c * u_{kem} mod p
                let b0_zr = eval_rp_matrix_times_signed_vec(
                    ring_cap,
                    ring,
                    prepared_statement.matrix_b0_rows(),
                    z_rkem0,
                )?;
                for ((b0_row, zek0), uk_i) in b0_zr
                    .iter()
                    .zip(z_ekem0.iter())
                    .zip(prepared_statement.u_kem().iter())
                {
                    let zek0_mod = embed_signed_rp(ring_cap, ring, zek0)?;
                    let sum = add_mod_rp(ring_cap, ring, b0_row, &zek0_mod)?;
                    let c_uk = mul_rp_by_ntt(ring_cap, ring, uk_i, &c_p_ntt)?;
                    let mask_i = sub_mod_rp(ring_cap, ring, &sum, &c_uk)?;
                    push_rp_u64le(ring_cap, ring, &mask_i, out)?;
                }
            }
            Lnp22VeLinearRelationKind::KemSecondComponentV => {
                // u_{mask, kem_v} = <t_B, z_{r_kem_0}> + z_{e_kem_1} + kem_message_scale * pack_base3(z_{s_eph}) - c * v_{kem} mod p
                let tb_mat = vec![prepared_statement.public_vector_tb().to_vec()];
                let tb_zr = eval_rp_matrix_times_signed_vec(ring_cap, ring, &tb_mat, z_rkem0)?;
                let tb_ip = tb_zr
                    .first()
                    .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                let zek1_mod = embed_signed_rp(ring_cap, ring, z_ekem1)?;
                let zm_mod = pack_base3_mod_p(ring_cap, ring, &z_seph)?;
                let zm_scaled = scale_mod_rp(ring_cap, ring, ps.kem_message_scale(), &zm_mod)?;
                let vp1 = add_mod_rp(ring_cap, ring, tb_ip, &zek1_mod)?;
                let vp2 = add_mod_rp(ring_cap, ring, &vp1, &zm_scaled)?;
                let c_vk = mul_rp_by_ntt(ring_cap, ring, prepared_statement.v_kem(), &c_p_ntt)?;
                let v_mask = sub_mod_rp(ring_cap, ring, &vp2, &c_vk)?;
                push_rp_u64le(ring_cap, ring, &v_mask, out)?;
            }
            Lnp22VeLinearRelationKind::PayloadStreamCiphertext => {
                // u_{mask, pay} = A_{str} * z_{s_eph} + z_{e_str} + 8 * z_{e_rest} - c * ct_{pay} mod p
                let astr_zs = eval_rp_matrix_times_signed_vec(
                    ring_cap,
                    ring,
                    prepared_statement.stream_matrix_rows(),
                    &z_seph,
                )?;
                for (((as_row, zestr), zerest), ct_i) in astr_zs
                    .iter()
                    .zip(z_estr.iter())
                    .zip(z_erest.iter())
                    .zip(prepared_statement.ct_pay().iter())
                {
                    let zestr_mod = embed_signed_rp(ring_cap, ring, zestr)?;
                    let zerest_mod = embed_signed_rp(ring_cap, ring, zerest)?;
                    let scaled_er =
                        scale_mod_rp(ring_cap, ring, STREAM_PAYLOAD_SCALE_FACTOR, &zerest_mod)?;
                    let p1 = add_mod_rp(ring_cap, ring, as_row, &zestr_mod)?;
                    let p2 = add_mod_rp(ring_cap, ring, &p1, &scaled_er)?;
                    let c_ct = mul_rp_by_ntt(ring_cap, ring, ct_i, &c_p_ntt)?;
                    let pay_mask = sub_mod_rp(ring_cap, ring, &p2, &c_ct)?;
                    push_rp_u64le(ring_cap, ring, &pay_mask, out)?;
                }
            }
        }
    }

    Ok(())
}
