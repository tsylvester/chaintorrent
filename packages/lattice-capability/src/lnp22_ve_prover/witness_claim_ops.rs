//! `I_ν` `a_head` reconstruction, exact (`c_bar = 1, α_slack = 1`) `C12-MP` and `Module-LWE` claim evaluation,
//! and constant-time `E_n` ciphertext verification for [`super`].

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::mlwe_envelope_pop::STREAM_PAYLOAD_SCALE;
use crate::ntt_ring::{
    CenterLiftParams, CenterLiftPayload, CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, NttPolynomial,
    PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload, RingPolynomial,
    RingScaleModParams, RingScaleModPayload, RingSubModParams, RingSubModPayload, SignedAddParams,
    SignedAddPayload, SignedConjugateParams, SignedConjugatePayload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedPolynomial, SignedPolynomialConstructorParams,
    SignedSubParams, SignedSubPayload, VectorNormsParams, VectorNormsPayload,
};

use super::interface::{Lnp22VeExactNormClaimKind, Lnp22VeProverError};
use super::interface_containers::{
    CachedStatementRpNtt, Lnp22VeDeliveryWitness, Lnp22VePreparedStatement,
    Lnp22VePublicHintRelation, Lnp22VePublicParameters,
};
use super::norm_bounds::pack_base3_signed_polynomials;
use super::secret_containers::{
    ct_check_abs_bound, scrub_signed_polynomial, scrub_signed_polynomial_vec,
};

/// Evaluated active exact-norm claim vector paired with its closed [`Lnp22VeExactNormClaimKind`].
pub(super) struct EvaluatedActiveClaim {
    pub(super) claim_kind: Lnp22VeExactNormClaimKind,
    pub(super) witness_vector: Vec<SignedPolynomial>,
}

fn embed_signed_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &SignedPolynomial,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    ring_cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload { polynomial: poly },
        )
        .map(|ok| ok.polynomial)
        .map_err(Lnp22VeProverError::LatticeRing)
}

fn add_mod_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    ring_cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs, rhs },
        )
        .map(|ok| ok.sum)
        .map_err(Lnp22VeProverError::LatticeRing)
}

fn scale_mod_rp<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    scalar: u64,
    poly: &RingPolynomial,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: ring.clone(),
                scalar,
            },
            RingScaleModPayload { polynomial: poly },
        )
        .map(|ok| ok.scaled)
        .map_err(Lnp22VeProverError::LatticeRing)
}

fn signed_add_poly<R: ILatticeRingCapability>(
    ring_cap: &R,
    lhs: &SignedPolynomial,
    rhs: &SignedPolynomial,
) -> Result<SignedPolynomial, Lnp22VeProverError> {
    ring_cap
        .signed_add(
            SignedAddParams {
                degree: CyclotomicDegree::Primary256,
            },
            SignedAddPayload { lhs, rhs },
        )
        .map(|ok| ok.sum)
        .map_err(Lnp22VeProverError::LatticeRing)
}

fn signed_sub_poly<R: ILatticeRingCapability>(
    ring_cap: &R,
    lhs: &SignedPolynomial,
    rhs: &SignedPolynomial,
) -> Result<SignedPolynomial, Lnp22VeProverError> {
    ring_cap
        .signed_sub(
            SignedSubParams {
                degree: CyclotomicDegree::Primary256,
            },
            SignedSubPayload { lhs, rhs },
        )
        .map(|ok| ok.difference)
        .map_err(Lnp22VeProverError::LatticeRing)
}

/// Forward-NTTs a public `R_p` matrix once for repeated matrix-vector multiplications.
pub(super) fn precompute_rp_matrix_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    matrix_rows: &[Vec<RingPolynomial>],
) -> Result<Vec<Vec<NttPolynomial>>, Lnp22VeProverError> {
    matrix_rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|entry| {
                    ring_cap
                        .ntt_forward(
                            NttForwardParams { ring: ring.clone() },
                            NttForwardPayload { polynomial: entry },
                        )
                        .map(|ok| ok.ntt_polynomial)
                        .map_err(Lnp22VeProverError::LatticeRing)
                })
                .collect()
        })
        .collect()
}

/// Returns the lazily cached forward-NTT rows of `public_parameters.a_rest_rows()`.
pub(super) fn get_or_init_a_rest_ntt<'a, R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &'a Lnp22VePublicParameters,
) -> Result<&'a [Vec<NttPolynomial>], Lnp22VeProverError> {
    if let Some(cached) = public_parameters.a_rest_ntt_cache.get() {
        return Ok(cached.as_slice());
    }
    let computed = precompute_rp_matrix_ntt(
        ring_cap,
        public_parameters.parameter_set().payload_ring(),
        public_parameters.a_rest_rows(),
    )?;
    Ok(public_parameters
        .a_rest_ntt_cache
        .get_or_init(|| computed)
        .as_slice())
}

/// Returns the lazily cached forward-NTT rows of `(B_0, t_B, A_{str})` on `prepared_statement`.
pub(super) fn get_or_init_statement_rp_ntt<'a, R: ILatticeRingCapability>(
    ring_cap: &R,
    prepared_statement: &'a Lnp22VePreparedStatement,
) -> Result<&'a CachedStatementRpNtt, Lnp22VeProverError> {
    if let Some(cached) = prepared_statement.rp_ntt_cache.get() {
        return Ok(cached);
    }
    let ring = prepared_statement.parameter_set().payload_ring();
    let b0_rows = precompute_rp_matrix_ntt(ring_cap, ring, prepared_statement.matrix_b0_rows())?;
    let tb_mat = vec![prepared_statement.public_vector_tb().to_vec()];
    let tb_rows = precompute_rp_matrix_ntt(ring_cap, ring, &tb_mat)?;
    let astr_rows =
        precompute_rp_matrix_ntt(ring_cap, ring, prepared_statement.stream_matrix_rows())?;
    let computed = CachedStatementRpNtt {
        b0_rows,
        tb_rows,
        astr_rows,
    };
    Ok(prepared_statement.rp_ntt_cache.get_or_init(|| computed))
}

/// Evaluates `M · v mod p` over `R_p` using precomputed forward-NTT matrix rows.
pub(super) fn eval_rp_ntt_matrix_times_signed_vec<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    matrix_ntt_rows: &[Vec<NttPolynomial>],
    vec_signed: &[SignedPolynomial],
) -> Result<Vec<RingPolynomial>, Lnp22VeProverError> {
    let mut vec_ntt = Vec::with_capacity(vec_signed.len());
    for poly in vec_signed {
        let emb = embed_signed_rp(ring_cap, ring, poly)?;
        let ntt = ring_cap
            .ntt_forward(
                NttForwardParams { ring: ring.clone() },
                NttForwardPayload { polynomial: &emb },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .ntt_polynomial;
        vec_ntt.push(ntt);
    }

    let mut out = Vec::with_capacity(matrix_ntt_rows.len());
    for row_ntt in matrix_ntt_rows {
        let ip = ring_cap
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: row_ntt,
                    rhs: &vec_ntt,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .inner_product;
        let prod = ring_cap
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &ip,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        out.push(prod);
    }
    Ok(out)
}

/// Negacyclic product `public_poly * secret_poly mod (X^{256} + 1)` in exact checked `i64` arithmetic,
/// branching solely on the public sparsity of `public_poly` (constant-time in `secret_poly`).
fn signed_mul_public_by_secret<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_poly: &SignedPolynomial,
    secret_poly: &SignedPolynomial,
) -> Result<SignedPolynomial, Lnp22VeProverError> {
    let degree = CyclotomicDegree::Primary256;
    let mut nonzeros: Vec<(usize, i64)> = Vec::new();
    for (idx, &coeff) in public_poly.coefficients().iter().enumerate() {
        if coeff != 0 {
            nonzeros.push((idx, coeff));
        }
    }
    if nonzeros.is_empty() {
        return SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: vec![0_i64; RING_DEGREE_PRIMARY],
        })
        .map_err(Lnp22VeProverError::LatticeRing);
    }
    let fallback_mul = || {
        ring_cap
            .signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: public_poly,
                    rhs: secret_poly,
                },
            )
            .map(|ok| ok.product)
            .map_err(Lnp22VeProverError::LatticeRing)
    };
    if nonzeros.len() >= 128 {
        return fallback_mul();
    }

    let sec = secret_poly.coefficients();
    let mut acc = [0_i64; RING_DEGREE_PRIMARY];
    let mut overflowed = false;
    for &(i, a) in &nonzeros {
        for (j, &s_val) in sec.iter().enumerate() {
            let Some(prod) = a.checked_mul(s_val) else {
                overflowed = true;
                break;
            };
            let raw_idx = i.saturating_add(j);
            let next_val = if raw_idx < RING_DEGREE_PRIMARY {
                acc[raw_idx].checked_add(prod).map(|v| (raw_idx, v))
            } else {
                let dst = raw_idx.saturating_sub(RING_DEGREE_PRIMARY);
                acc[dst].checked_sub(prod).map(|v| (dst, v))
            };
            let Some((dst, updated)) = next_val else {
                overflowed = true;
                break;
            };
            acc[dst] = updated;
        }
        if overflowed {
            break;
        }
    }
    if overflowed {
        acc.zeroize();
        return fallback_mul();
    }
    let res = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree,
        coefficients: acc.to_vec(),
    })
    .map_err(Lnp22VeProverError::LatticeRing);
    acc.zeroize();
    res
}

/// Reconstructs `a_head = center_lift(u - A_{rest} · e_{rest} mod p) ∈ R^ν`.
pub(super) fn reconstruct_a_head<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &Lnp22VePublicParameters,
    e_rest: &[SignedPolynomial],
) -> Result<Vec<SignedPolynomial>, Lnp22VeProverError> {
    let ring = public_parameters.parameter_set().payload_ring();
    let a_rest_ntt = get_or_init_a_rest_ntt(ring_cap, public_parameters)?;
    let arest_erest = eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, a_rest_ntt, e_rest)?;
    let mut a_head = Vec::with_capacity(arest_erest.len());
    for (u_row, ae_row) in public_parameters
        .target_syndrome_u()
        .iter()
        .zip(arest_erest.iter())
    {
        let diff = ring_cap
            .sub_mod(
                RingSubModParams { ring: ring.clone() },
                RingSubModPayload {
                    lhs: u_row,
                    rhs: ae_row,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .difference;
        let lifted = ring_cap
            .center_lift(
                CenterLiftParams { ring: ring.clone() },
                CenterLiftPayload { polynomial: &diff },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .centered;
        a_head.push(lifted);
    }
    Ok(a_head)
}

/// Evaluates the exact signed polynomial vectors `(claim_kind, w_i)` across all active claims in `hint_relation`,
/// verifying every exact squared `L2` bound (`X29`).
pub(super) fn evaluate_and_verify_active_claim_vectors<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &Lnp22VePublicParameters,
    witness: &Lnp22VeDeliveryWitness,
) -> Result<Vec<EvaluatedActiveClaim>, Lnp22VeProverError> {
    let ps = public_parameters.parameter_set();
    let ring = ps.payload_ring();
    let bounds = ps.norm_bounds();
    let degree = CyclotomicDegree::Primary256;

    if !bool::from(ct_check_abs_bound(
        witness.a_head(),
        bounds.max_a_head_linf(),
    )) {
        return Err(Lnp22VeProverError::AHeadInfinityBoundExceeded {
            max_a_head_linf: bounds.max_a_head_linf(),
        });
    }
    let a_rest_ntt = get_or_init_a_rest_ntt(ring_cap, public_parameters)?;
    let arest_erest =
        eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, a_rest_ntt, witness.e_rest())?;
    for (row_index, ((ah, ae), u_target)) in witness
        .a_head()
        .iter()
        .zip(arest_erest.iter())
        .zip(public_parameters.target_syndrome_u().iter())
        .enumerate()
    {
        let ah_mod = embed_signed_rp(ring_cap, ring, ah)?;
        let sum = add_mod_rp(ring_cap, ring, &ah_mod, ae)?;
        if sum.coefficients() != u_target.coefficients() {
            return Err(Lnp22VeProverError::CredentialSyndromeMismatch { row_index });
        }
    }

    let mut full_e = Vec::with_capacity(ps.module_rank().saturating_add(ps.e_rest_len()));
    full_e.extend_from_slice(witness.a_head());
    full_e.extend_from_slice(witness.e_rest());
    if !bool::from(ct_check_abs_bound(&full_e, bounds.max_credential_linf())) {
        scrub_signed_polynomial_vec(&mut full_e);
        return Err(Lnp22VeProverError::CredentialNormBoundExceeded {
            max_linf: bounds.max_credential_linf(),
            max_l2_squared: bounds.max_credential_l2_squared(),
        });
    }

    let mut claims_out: Vec<EvaluatedActiveClaim> =
        Vec::with_capacity(ps.hint_invariant_kind().exact_norm_claim_count());
    claims_out.push(EvaluatedActiveClaim {
        claim_kind: Lnp22VeExactNormClaimKind::HeadSyndromeAHead,
        witness_vector: witness.a_head().to_vec(),
    });
    claims_out.push(EvaluatedActiveClaim {
        claim_kind: Lnp22VeExactNormClaimKind::FullCredentialVector,
        witness_vector: full_e.clone(),
    });

    match public_parameters.public_hint_relation() {
        Lnp22VePublicHintRelation::ErasedRzLinear { z_top, m2_hint } => {
            let mu0 = full_e.len().saturating_sub(2);
            let b1 = full_e
                .get(mu0)
                .cloned()
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
            let b2 = full_e
                .get(mu0.saturating_add(1))
                .cloned()
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;

            let mut phi1 = Vec::with_capacity(mu0);
            for (a_j, z_j) in full_e.iter().take(mu0).zip(z_top.iter()) {
                let two_a = signed_add_poly(ring_cap, a_j, a_j)?;
                let z_b1 = signed_mul_public_by_secret(ring_cap, z_j, &b1)?;
                phi1.push(signed_sub_poly(ring_cap, &two_a, &z_b1)?);
            }
            let m2_b1 = signed_mul_public_by_secret(ring_cap, m2_hint, &b1)?;
            let two_b2 = signed_add_poly(ring_cap, &b2, &b2)?;
            let phi2 = signed_sub_poly(ring_cap, &m2_b1, &two_b2)?;

            claims_out.push(EvaluatedActiveClaim {
                claim_kind: Lnp22VeExactNormClaimKind::ScalarHintB1,
                witness_vector: vec![b1],
            });
            claims_out.push(EvaluatedActiveClaim {
                claim_kind: Lnp22VeExactNormClaimKind::LinearInvariantPhi1,
                witness_vector: phi1,
            });
            claims_out.push(EvaluatedActiveClaim {
                claim_kind: Lnp22VeExactNormClaimKind::LinearInvariantPhi2,
                witness_vector: vec![phi2],
            });
        }
        Lnp22VePublicHintRelation::PlantedBezoutOrthogonal {
            d_pub,
            self_adjoint_gd,
        } => {
            let mut inner_de = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree,
                coefficients: vec![0_i64; RING_DEGREE_PRIMARY],
            })
            .map_err(Lnp22VeProverError::LatticeRing)?;
            for (d_j, e_j) in d_pub.iter().zip(full_e.iter()) {
                let d_conj = ring_cap
                    .signed_conjugate(
                        SignedConjugateParams { degree },
                        SignedConjugatePayload { polynomial: d_j },
                    )
                    .map_err(Lnp22VeProverError::LatticeRing)?
                    .conjugated;
                let term = signed_mul_public_by_secret(ring_cap, &d_conj, e_j)?;
                inner_de = signed_add_poly(ring_cap, &inner_de, &term)?;
            }
            let mut w_perp = Vec::with_capacity(full_e.len());
            for (d_j, e_j) in d_pub.iter().zip(full_e.iter()) {
                let gd_e = signed_mul_public_by_secret(ring_cap, self_adjoint_gd, e_j)?;
                let dj_ip = signed_mul_public_by_secret(ring_cap, d_j, &inner_de)?;
                w_perp.push(signed_sub_poly(ring_cap, &gd_e, &dj_ip)?);
            }
            scrub_signed_polynomial(&mut inner_de);
            claims_out.push(EvaluatedActiveClaim {
                claim_kind: Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp,
                witness_vector: w_perp,
            });
        }
    }
    scrub_signed_polynomial_vec(&mut full_e);

    let mut kem_coins = Vec::with_capacity(ps.nu_env().saturating_mul(2).saturating_add(1));
    kem_coins.extend_from_slice(witness.r_kem_0());
    kem_coins.extend_from_slice(witness.e_kem_0());
    kem_coins.push(witness.e_kem_1().clone());
    claims_out.push(EvaluatedActiveClaim {
        claim_kind: Lnp22VeExactNormClaimKind::EnvelopeKemCoins,
        witness_vector: kem_coins,
    });
    claims_out.push(EvaluatedActiveClaim {
        claim_kind: Lnp22VeExactNormClaimKind::StreamMaskNoise,
        witness_vector: witness.e_str().to_vec(),
    });

    let mut failed_claim: Option<(Lnp22VeExactNormClaimKind, u128)> = None;
    for entry in &claims_out {
        let max_l2_squared = ps
            .claim_bound_l2_squared(entry.claim_kind)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let norms = ring_cap
            .vector_norms(
                VectorNormsParams { degree },
                VectorNormsPayload {
                    polynomials: &entry.witness_vector,
                },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?;
        if norms.l2_norm_squared > max_l2_squared {
            failed_claim = Some((entry.claim_kind, max_l2_squared));
            break;
        }
    }
    if let Some((claim_kind, max_l2_squared)) = failed_claim {
        for mut entry in claims_out {
            scrub_signed_polynomial_vec(&mut entry.witness_vector);
        }
        if claim_kind == Lnp22VeExactNormClaimKind::FullCredentialVector {
            return Err(Lnp22VeProverError::CredentialNormBoundExceeded {
                max_linf: bounds.max_credential_linf(),
                max_l2_squared,
            });
        }
        return Err(Lnp22VeProverError::HintInvariantNormExceeded {
            claim_kind,
            max_l2_squared,
        });
    }

    Ok(claims_out)
}

/// Constant-time comparison of two `R_p` polynomials (`Choice(1)` iff identical).
fn ct_eq_rp_poly(lhs: &RingPolynomial, rhs: &RingPolynomial) -> Choice {
    if lhs.coefficients().len() != rhs.coefficients().len() {
        return Choice::from(0_u8);
    }
    let mut acc: u64 = 0;
    for (&a, &b) in lhs.coefficients().iter().zip(rhs.coefficients().iter()) {
        acc |= a ^ b;
    }
    acc.ct_eq(&0_u64)
}

/// Verifies in constant time that `(e_rest, s_eph, r_kem_0, e_kem_0, e_kem_1, e_str)` reproduces
/// `E_n = (u_{kem}, v_{kem}, ct_{pay})` on `prepared_statement`.
pub(super) fn verify_envelope_ciphertext_reproduction<R: ILatticeRingCapability>(
    ring_cap: &R,
    prepared_statement: &Lnp22VePreparedStatement,
    witness: &Lnp22VeDeliveryWitness,
) -> Result<(), Lnp22VeProverError> {
    let ps = prepared_statement.parameter_set();
    let ring = ps.payload_ring();
    let stmt_ntt = get_or_init_statement_rp_ntt(ring_cap, prepared_statement)?;

    let b0_r =
        eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.b0_rows, witness.r_kem_0())?;
    let mut ok_choice = Choice::from(1_u8);
    for ((b0_row, ek0), u_target) in b0_r
        .iter()
        .zip(witness.e_kem_0().iter())
        .zip(prepared_statement.u_kem().iter())
    {
        let ek0_mod = embed_signed_rp(ring_cap, ring, ek0)?;
        let u_calc = add_mod_rp(ring_cap, ring, b0_row, &ek0_mod)?;
        ok_choice &= ct_eq_rp_poly(&u_calc, u_target);
    }

    let tb_r =
        eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.tb_rows, witness.r_kem_0())?;
    let tb_ip = tb_r
        .first()
        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
    let ek1_mod = embed_signed_rp(ring_cap, ring, witness.e_kem_1())?;
    let mut m_eph = pack_base3_signed_polynomials(witness.s_eph())?;
    let m_eph_mod = embed_signed_rp(ring_cap, ring, &m_eph)?;
    scrub_signed_polynomial(&mut m_eph);
    let scaled_m = scale_mod_rp(ring_cap, ring, ps.kem_message_scale(), &m_eph_mod)?;
    let v_part = add_mod_rp(ring_cap, ring, tb_ip, &ek1_mod)?;
    let v_calc = add_mod_rp(ring_cap, ring, &v_part, &scaled_m)?;
    ok_choice &= ct_eq_rp_poly(&v_calc, prepared_statement.v_kem());

    let astr_s =
        eval_rp_ntt_matrix_times_signed_vec(ring_cap, ring, &stmt_ntt.astr_rows, witness.s_eph())?;
    for (((as_row, estr_i), erest_i), ct_target) in astr_s
        .iter()
        .zip(witness.e_str().iter())
        .zip(witness.e_rest().iter())
        .zip(prepared_statement.ct_pay().iter())
    {
        let estr_mod = embed_signed_rp(ring_cap, ring, estr_i)?;
        let erest_mod = embed_signed_rp(ring_cap, ring, erest_i)?;
        let scaled_erest = scale_mod_rp(ring_cap, ring, STREAM_PAYLOAD_SCALE, &erest_mod)?;
        let p1 = add_mod_rp(ring_cap, ring, as_row, &estr_mod)?;
        let ct_calc = add_mod_rp(ring_cap, ring, &p1, &scaled_erest)?;
        ok_choice &= ct_eq_rp_poly(&ct_calc, ct_target);
    }

    if !bool::from(ok_choice) {
        return Err(Lnp22VeProverError::EnvelopeCiphertextWitnessMismatch);
    }
    Ok(())
}
